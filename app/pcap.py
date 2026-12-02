"""Parsing of classic Ethernet PCAP captures for DHCPv4 evidence.

Only the classic libpcap container (the ``0xa1b2c3d4`` magic family, micro-
or nanosecond resolution, either byte order) with linktype 1 (Ethernet) is
accepted; pcapng and other link types are rejected with a clear error.  From
each frame we extract DHCPv4 (BOOTP) messages exchanged between UDP ports 67
and 68 -- everything else is counted and skipped.  Single and double 802.1Q
VLAN tags are unwrapped.  No third-party dependencies: the formats are simple
enough to decode with :mod:`struct`.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

# DHCP message types (option 53).
DISCOVER = 1
OFFER = 2
REQUEST = 3
DECLINE = 4
ACK = 5
NAK = 6
RELEASE = 7
INFORM = 8

MSG_TYPE_NAMES = {
    DISCOVER: "discover",
    OFFER: "offer",
    REQUEST: "request",
    DECLINE: "decline",
    ACK: "ack",
    NAK: "nak",
    RELEASE: "release",
    INFORM: "inform",
}

# DHCP option codes we care about.
OPT_REQUESTED_IP = 50
OPT_LEASE_TIME = 51
OPT_OVERLOAD = 52
OPT_MSG_TYPE = 53
OPT_SERVER_ID = 54

_LINKTYPE_ETHERNET = 1
_MAGICS = {
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
}
_PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
_GLOBAL_HEADER_LEN = 24
_RECORD_HEADER_LEN = 16
_BOOTP_FIXED_LEN = 236  # up to and including the "file" field
_DHCP_COOKIE = b"\x63\x82\x53\x63"
_ETHERTYPE_IPV4 = 0x0800
_VLAN_ETHERTYPES = (0x8100, 0x88A8)
_IPPROTO_UDP = 17
_DHCP_PORTS = frozenset((67, 68))


class PcapError(ValueError):
    """The uploaded capture is not a usable classic Ethernet PCAP."""


@dataclass(frozen=True)
class DhcpMessage:
    """One DHCPv4 message lifted out of a capture, times in UTC epoch seconds."""

    ts: float
    xid: int
    chaddr: str  # client hardware address, "aa:bb:cc:dd:ee:ff"
    msg_type: int
    ciaddr: str
    yiaddr: str
    requested_ip: str | None  # option 50
    server_id: str | None  # option 54
    lease_time: int | None  # option 51, seconds


@dataclass
class PcapStats:
    """Counters describing what the parser saw, for operator transparency."""

    records: int = 0  # fully read pcap records
    truncated_records: int = 0  # records cut short at the end of the file
    non_ipv4_frames: int = 0
    fragmented_ip: int = 0  # IP fragments are skipped (DHCP does not fragment)
    non_dhcp_udp: int = 0  # UDP not between ports 67/68, or not BOOTP
    dhcp_messages: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "records": self.records,
            "truncated_records": self.truncated_records,
            "non_ipv4_frames": self.non_ipv4_frames,
            "fragmented_ip": self.fragmented_ip,
            "non_dhcp_udp": self.non_dhcp_udp,
            "dhcp_messages": self.dhcp_messages,
        }


def parse_pcap(data: bytes) -> tuple[list[DhcpMessage], PcapStats]:
    """Parse a classic pcap byte string into DHCP messages plus statistics.

    Raises :class:`PcapError` when the container itself is unusable.  Damage
    inside individual frames only affects those frames (see ``PcapStats``).
    """
    if len(data) < _GLOBAL_HEADER_LEN:
        raise PcapError("file too short for a pcap global header")
    magic = data[:4]
    if magic == _PCAPNG_MAGIC:
        raise PcapError("pcapng is not supported; export a classic pcap capture")
    if magic not in _MAGICS:
        raise PcapError(f"unrecognized pcap magic 0x{magic.hex()}; expected a classic pcap file")
    endian, ts_divisor = _MAGICS[magic]

    _vmaj, _vmin, _tz, _sig, _snaplen, network = struct.unpack_from(
        endian + "HHIIII", data, 4
    )
    linktype = network & 0xFFFF
    if linktype != _LINKTYPE_ETHERNET:
        raise PcapError(f"unsupported link type {linktype}; only Ethernet (1) is accepted")

    messages: list[DhcpMessage] = []
    stats = PcapStats()
    offset = _GLOBAL_HEADER_LEN
    while True:
        remaining = len(data) - offset
        if remaining == 0:
            break
        if remaining < _RECORD_HEADER_LEN:
            stats.truncated_records += 1
            break
        ts_sec, ts_frac, incl_len, _orig_len = struct.unpack_from(
            endian + "IIII", data, offset
        )
        offset += _RECORD_HEADER_LEN
        frame = data[offset : offset + incl_len]
        if len(frame) < incl_len:
            stats.truncated_records += 1
            break
        offset += incl_len
        stats.records += 1
        message = _frame_to_dhcp(frame, ts_sec + ts_frac / ts_divisor, stats)
        if message is not None:
            messages.append(message)
    return messages, stats


def _frame_to_dhcp(frame: bytes, ts: float, stats: PcapStats) -> DhcpMessage | None:
    if len(frame) < 14:
        stats.non_ipv4_frames += 1
        return None
    eth_type = struct.unpack_from("!H", frame, 12)[0]
    offset = 14
    # Unwrap up to two 802.1Q (QinQ) tags.
    for _ in range(2):
        if eth_type not in _VLAN_ETHERTYPES:
            break
        if len(frame) < offset + 4:
            stats.non_ipv4_frames += 1
            return None
        eth_type = struct.unpack_from("!H", frame, offset + 2)[0]
        offset += 4
    if eth_type != _ETHERTYPE_IPV4:
        stats.non_ipv4_frames += 1
        return None

    if len(frame) < offset + 20:
        stats.non_ipv4_frames += 1
        return None
    version_ihl = frame[offset]
    if version_ihl >> 4 != 4:
        stats.non_ipv4_frames += 1
        return None
    ihl = (version_ihl & 0x0F) * 4
    total_len = struct.unpack_from("!H", frame, offset + 2)[0]
    if ihl < 20 or total_len < ihl + 8:
        stats.non_ipv4_frames += 1
        return None
    flags_frag = struct.unpack_from("!H", frame, offset + 6)[0]
    if flags_frag & 0x3FFF:  # MF set or non-zero fragment offset
        stats.fragmented_ip += 1
        return None
    if frame[offset + 9] != _IPPROTO_UDP:
        stats.non_dhcp_udp += 1
        return None
    ip_end = min(offset + total_len, len(frame))

    udp_offset = offset + ihl
    if ip_end < udp_offset + 8:
        stats.non_dhcp_udp += 1
        return None
    src_port, dst_port, udp_len = struct.unpack_from("!HHH", frame, udp_offset)
    if _DHCP_PORTS != frozenset((src_port, dst_port)):
        stats.non_dhcp_udp += 1
        return None
    payload_end = ip_end if udp_len < 8 else min(udp_offset + udp_len, ip_end)
    payload = frame[udp_offset + 8 : payload_end]

    message = _parse_bootp(payload, ts)
    if message is None:
        stats.non_dhcp_udp += 1
    else:
        stats.dhcp_messages += 1
    return message


def _ipv4_text(buf: bytes, offset: int) -> str:
    return ".".join(str(b) for b in buf[offset : offset + 4])


def _parse_bootp(payload: bytes, ts: float) -> DhcpMessage | None:
    if len(payload) < _BOOTP_FIXED_LEN + len(_DHCP_COOKIE):
        return None
    if payload[_BOOTP_FIXED_LEN : _BOOTP_FIXED_LEN + 4] != _DHCP_COOKIE:
        return None

    xid = struct.unpack_from("!I", payload, 4)[0]
    ciaddr = _ipv4_text(payload, 12)
    yiaddr = _ipv4_text(payload, 16)
    # chaddr is 16 bytes at offset 28; Ethernet clients use the first 6.
    chaddr = ":".join(f"{b:02x}" for b in payload[28:34])
    sname_field = payload[44:108]
    file_field = payload[108:236]

    options = _parse_options(payload[_BOOTP_FIXED_LEN + 4 :])
    # Option 52: options may continue in the "file" and/or "sname" fields.
    overload = _first(options, OPT_OVERLOAD)
    if overload:
        if overload[0] & 0x01:
            _merge_options(options, _parse_options(file_field))
        if overload[0] & 0x02:
            _merge_options(options, _parse_options(sname_field))

    msg_type_raw = _first(options, OPT_MSG_TYPE)
    if msg_type_raw is None or len(msg_type_raw) != 1:
        return None  # BOOTP but not DHCP

    requested_ip = None
    raw = _first(options, OPT_REQUESTED_IP)
    if raw is not None and len(raw) == 4:
        requested_ip = _ipv4_text(raw, 0)

    server_id = None
    raw = _first(options, OPT_SERVER_ID)
    if raw is not None and len(raw) == 4:
        server_id = _ipv4_text(raw, 0)

    lease_time = None
    raw = _first(options, OPT_LEASE_TIME)
    if raw is not None and len(raw) == 4:
        lease_time = struct.unpack_from("!I", raw, 0)[0]

    return DhcpMessage(
        ts=ts,
        xid=xid,
        chaddr=chaddr,
        msg_type=msg_type_raw[0],
        ciaddr=ciaddr,
        yiaddr=yiaddr,
        requested_ip=requested_ip,
        server_id=server_id,
        lease_time=lease_time,
    )


def _parse_options(buf: bytes) -> dict[int, list[bytes]]:
    """Decode a DHCP options block; tolerant of truncation and padding."""
    options: dict[int, list[bytes]] = {}
    index = 0
    while index < len(buf):
        code = buf[index]
        if code == 0:  # pad
            index += 1
            continue
        if code == 255:  # end
            break
        if index + 2 > len(buf):
            break
        length = buf[index + 1]
        start = index + 2
        end = start + length
        if end > len(buf):
            break  # truncated option: give up on the rest of the block
        options.setdefault(code, []).append(buf[start:end])
        index = end
    return options


def _first(options: dict[int, list[bytes]], code: int) -> bytes | None:
    values = options.get(code)
    return values[0] if values else None


def _merge_options(base: dict[int, list[bytes]], extra: dict[int, list[bytes]]) -> None:
    """Fill in options missing from ``base`` (overloaded fields never override)."""
    for code, values in extra.items():
        base.setdefault(code, values)
