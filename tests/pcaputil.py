"""Byte-level builders for classic pcap files and DHCPv4 messages.

Shared by the parser/review/API tests; kept dependency-free on purpose so
the tests exercise exactly the wire formats the service accepts.
"""

from __future__ import annotations

import struct

# DHCP message types.
DISCOVER = 1
OFFER = 2
REQUEST = 3
DECLINE = 4
ACK = 5
NAK = 6
RELEASE = 7
INFORM = 8

CLIENT_PORT = 68
SERVER_PORT = 67


def mac_bytes(text: str) -> bytes:
    return bytes(int(part, 16) for part in text.split(":"))


def ip_bytes(text: str) -> bytes:
    return bytes(int(part) for part in text.split("."))


def bootp_message(
    *,
    xid: int,
    mac: str,
    msg_type: int,
    ciaddr: str = "0.0.0.0",
    yiaddr: str = "0.0.0.0",
    requested: str | None = None,
    server_id: str | None = None,
    lease_time: int | None = None,
    hostname: str | None = None,
    extra_options: bytes = b"",
    options_in_file: bytes = b"",
) -> bytes:
    """Build a BOOTP/DHCP payload (fixed fields + cookie + options)."""
    is_client = msg_type in (DISCOVER, REQUEST, DECLINE, RELEASE, INFORM)
    fixed = struct.pack("!BBBBIHH", 1 if is_client else 2, 1, 6, 0, xid, 0, 0)
    fixed += ip_bytes(ciaddr)
    fixed += ip_bytes(yiaddr)
    fixed += b"\x00" * 8  # siaddr + giaddr
    fixed += mac_bytes(mac).ljust(16, b"\x00")  # chaddr
    fixed += b"\x00" * 64  # sname
    file_field = bytearray(128)
    if options_in_file:
        # Options overloaded into the "file" field, terminated by 255.
        blob = options_in_file + b"\xff"
        file_field[: len(blob)] = blob
        extra_options = bytes([52, 1, 1]) + extra_options  # overload: file
    fixed += bytes(file_field)

    options = bytes([53, 1, msg_type])
    if requested is not None:
        options += bytes([50, 4]) + ip_bytes(requested)
    if server_id is not None:
        options += bytes([54, 4]) + ip_bytes(server_id)
    if lease_time is not None:
        options += bytes([51, 4]) + struct.pack("!I", lease_time)
    if hostname is not None:
        encoded = hostname.encode()
        options += bytes([12, len(encoded)]) + encoded
    options += extra_options
    options += b"\xff"
    return fixed + b"\x63\x82\x53\x63" + options


def udp_ipv4_frame(
    *,
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    payload: bytes,
    vlan: int | None = None,
    fragmented: bool = False,
) -> bytes:
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    flags_frag = 0x2000 if fragmented else 0
    ip_header = struct.pack(
        "!BBHHHBBH", 0x45, 0, 20 + len(udp), 0, flags_frag, 64, 17, 0
    ) + ip_bytes(src_ip) + ip_bytes(dst_ip)
    frame = mac_bytes(dst_mac) + mac_bytes(src_mac)
    if vlan is not None:
        frame += struct.pack("!HH", 0x8100, vlan)
    return frame + b"\x08\x00" + ip_header + udp


def dhcp_client_frame(*, mac: str, payload: bytes, server_mac: str = "02:00:00:00:00:01", server_ip: str = "10.10.1.1", **kw) -> bytes:
    return udp_ipv4_frame(
        src_mac=mac,
        dst_mac="ff:ff:ff:ff:ff:ff",
        src_ip="0.0.0.0",
        dst_ip="255.255.255.255",
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        payload=payload,
        **kw,
    )


def dhcp_server_frame(*, mac: str, payload: bytes, server_mac: str = "02:00:00:00:00:01", server_ip: str = "10.10.1.1", **kw) -> bytes:
    return udp_ipv4_frame(
        src_mac=server_mac,
        dst_mac="ff:ff:ff:ff:ff:ff",
        src_ip=server_ip,
        dst_ip="255.255.255.255",
        sport=SERVER_PORT,
        dport=CLIENT_PORT,
        payload=payload,
        **kw,
    )


def pcap_file(
    frames: list[tuple[float, bytes]],
    *,
    endian: str = "<",
    nanosecond: bool = False,
    linktype: int = 1,
    tail_garbage: bytes = b"",
) -> bytes:
    """Assemble a classic pcap byte string from ``(timestamp, frame)`` pairs."""
    # The magic integer is the same for both byte orders; only the packing
    # (and thus the on-disk byte sequence) differs.
    magic = 0xA1B23C4D if nanosecond else 0xA1B2C3D4
    out = struct.pack(endian + "IHHIIII", magic, 2, 4, 0, 0, 65535, linktype)
    divisor = 1_000_000_000 if nanosecond else 1_000_000
    for ts, frame in frames:
        sec = int(ts)
        frac = int(round((ts - sec) * divisor))
        out += struct.pack(endian + "IIII", sec, frac, len(frame), len(frame))
        out += frame
    return out + tail_garbage
