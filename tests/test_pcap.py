from __future__ import annotations

import pytest

from app.pcap import ACK, DISCOVER, OFFER, REQUEST, PcapError, parse_pcap

from pcaputil import (
    bootp_message,
    dhcp_client_frame,
    dhcp_server_frame,
    pcap_file,
    udp_ipv4_frame,
)

CLIENT_MAC = "00:1b:3b:aa:01:41"
SERVER_ID = "10.10.1.1"


def _full_handshake_frames(base: float):
    """DISCOVER/OFFER/REQUEST/ACK for xid 0xA1000001, address 10.10.1.41."""
    discover = bootp_message(xid=0xA1000001, mac=CLIENT_MAC, msg_type=DISCOVER)
    offer = bootp_message(
        xid=0xA1000001, mac=CLIENT_MAC, msg_type=OFFER,
        yiaddr="10.10.1.41", server_id=SERVER_ID, lease_time=3600,
    )
    request = bootp_message(
        xid=0xA1000001, mac=CLIENT_MAC, msg_type=REQUEST,
        requested="10.10.1.41", server_id=SERVER_ID,
    )
    ack = bootp_message(
        xid=0xA1000001, mac=CLIENT_MAC, msg_type=ACK,
        yiaddr="10.10.1.41", server_id=SERVER_ID, lease_time=3600,
    )
    return [
        (base, dhcp_client_frame(mac=CLIENT_MAC, payload=discover)),
        (base + 0.1, dhcp_server_frame(mac=CLIENT_MAC, payload=offer)),
        (base + 0.2, dhcp_client_frame(mac=CLIENT_MAC, payload=request)),
        (base + 0.3, dhcp_server_frame(mac=CLIENT_MAC, payload=ack)),
    ]


def test_parse_full_handshake():
    messages, stats = parse_pcap(pcap_file(_full_handshake_frames(1_700_000_000.0)))
    assert stats.records == 4
    assert stats.dhcp_messages == 4
    assert [m.msg_type for m in messages] == [DISCOVER, OFFER, REQUEST, ACK]

    request = messages[2]
    assert request.xid == 0xA1000001
    assert request.chaddr == CLIENT_MAC
    assert request.requested_ip == "10.10.1.41"
    assert request.server_id == SERVER_ID
    assert request.lease_time is None

    ack = messages[3]
    assert ack.yiaddr == "10.10.1.41"
    assert ack.lease_time == 3600
    assert ack.ts == pytest.approx(1_700_000_000.3)


def test_big_endian_and_nanosecond_magics():
    frames = _full_handshake_frames(1_700_000_000.0)[:1]
    for kwargs in ({"endian": ">"}, {"nanosecond": True}, {"endian": ">", "nanosecond": True}):
        messages, stats = parse_pcap(pcap_file(frames, **kwargs))
        assert stats.records == 1
        assert messages[0].msg_type == DISCOVER
        assert messages[0].ts == pytest.approx(1_700_000_000.0, abs=1e-6)


def test_vlan_tagged_frame_is_unwrapped():
    discover = bootp_message(xid=7, mac=CLIENT_MAC, msg_type=DISCOVER)
    frame = dhcp_client_frame(mac=CLIENT_MAC, payload=discover, vlan=100)
    messages, stats = parse_pcap(pcap_file([(1_700_000_000.0, frame)]))
    assert stats.dhcp_messages == 1
    assert messages[0].xid == 7


def test_options_overloaded_into_file_field():
    # requested IP lives in the overloaded "file" field, not the main block.
    requested_opt = bytes([50, 4, 10, 10, 1, 41])
    request = bootp_message(
        xid=9, mac=CLIENT_MAC, msg_type=REQUEST,
        server_id=SERVER_ID, options_in_file=requested_opt,
    )
    frame = dhcp_client_frame(mac=CLIENT_MAC, payload=request)
    messages, _ = parse_pcap(pcap_file([(1_700_000_000.0, frame)]))
    assert messages[0].requested_ip == "10.10.1.41"
    assert messages[0].server_id == SERVER_ID


def test_rejects_pcapng_and_bad_magic_and_short_files():
    with pytest.raises(PcapError, match="pcapng"):
        parse_pcap(b"\x0a\x0d\x0d\x0a" + b"\x00" * 40)
    with pytest.raises(PcapError, match="magic"):
        parse_pcap(b"\xde\xad\xbe\xef" + b"\x00" * 40)
    with pytest.raises(PcapError, match="too short"):
        parse_pcap(b"\xa1\xb2\xc3\xd4")


def test_rejects_non_ethernet_linktype():
    data = pcap_file([], linktype=113)  # Linux cooked capture
    with pytest.raises(PcapError, match="link type 113"):
        parse_pcap(data)


def test_truncated_tail_record_is_counted_not_fatal():
    frames = _full_handshake_frames(1_700_000_000.0)
    good = pcap_file(frames[:1])
    truncated = good + b"\x00" * 10  # less than a record header
    messages, stats = parse_pcap(truncated)
    assert stats.records == 1
    assert stats.truncated_records == 1
    assert len(messages) == 1

    # A record header promising more bytes than the file holds.
    cut = pcap_file(frames)
    messages, stats = parse_pcap(cut[:-5])
    assert stats.truncated_records == 1
    assert stats.records == 3


def test_non_dhcp_traffic_and_fragments_are_skipped():
    dns_like = udp_ipv4_frame(
        src_mac=CLIENT_MAC, dst_mac="02:00:00:00:00:01",
        src_ip="10.10.1.41", dst_ip="10.10.1.1",
        sport=53000, dport=53, payload=b"\x00" * 12,
    )
    discover = bootp_message(xid=5, mac=CLIENT_MAC, msg_type=DISCOVER)
    fragmented = dhcp_client_frame(mac=CLIENT_MAC, payload=discover, fragmented=True)
    messages, stats = parse_pcap(
        pcap_file([(1_700_000_000.0, dns_like), (1_700_000_001.0, fragmented)])
    )
    assert messages == []
    assert stats.non_dhcp_udp == 1
    assert stats.fragmented_ip == 1


def test_bootp_without_dhcp_cookie_is_ignored():
    payload = bootp_message(xid=5, mac=CLIENT_MAC, msg_type=DISCOVER)
    # Corrupt the magic cookie.
    bad = payload[:236] + b"\x00\x00\x00\x00" + payload[240:]
    frame = dhcp_client_frame(mac=CLIENT_MAC, payload=bad)
    messages, stats = parse_pcap(pcap_file([(1_700_000_000.0, frame)]))
    assert messages == []
    assert stats.non_dhcp_udp == 1
