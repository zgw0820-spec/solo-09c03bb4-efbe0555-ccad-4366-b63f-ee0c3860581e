"""Generate the trial-run DHCPv4 install capture ``samples/seg1-install.pcap``.

The capture is a classic Ethernet pcap built from hand-assembled bytes (no
scapy dependency).  Timestamps are relative to "now" so the granted lease
windows always cover the moment the trial imports its lease snapshot.

Covered scenarios, all inside seg1 (10.10.1.0/24), server 10.10.1.1:

* xid A1000001  full DISCOVER/OFFER/REQUEST/ACK with retransmissions;
  the lease snapshot records the same IP+MAC        -> confirmed / match
* xid A1000002  confirmed, but the snapshot records a different MAC for the
  assigned IP                                       -> confirmed / mac_mismatch
* xid A1000003  confirmed, but the snapshot has no lease for the IP
                                                    -> confirmed / missing_lease
* xid A1000004  REQUEST retransmitted, no ACK in the capture   -> pending
* xid A1000005  an ACK whose REQUEST was never captured        -> pending
* xid A1000006  ACK assigns a different address than requested -> pending
* xid A1000007  the server answers the REQUEST with a NAK      -> pending
* plus a unicast renewal REQUEST and a RELEASE, which are not first address
  selection and are only counted as ignored evidence.
"""

from __future__ import annotations

import struct
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"

DISCOVER, OFFER, REQUEST, ACK, NAK, RELEASE = 1, 2, 3, 5, 6, 7
SERVER_ID = "10.10.1.1"
SERVER_MAC = "02:00:00:00:00:01"


def mac_bytes(text: str) -> bytes:
    return bytes(int(part, 16) for part in text.split(":"))


def ip_bytes(text: str) -> bytes:
    return bytes(int(part) for part in text.split("."))


def bootp(
    msg_type: int,
    *,
    xid: int,
    mac: str,
    yiaddr: str = "0.0.0.0",
    ciaddr: str = "0.0.0.0",
    requested: str | None = None,
    server_id: str | None = None,
    lease_time: int | None = None,
    hostname: str | None = None,
) -> bytes:
    is_client = msg_type in (DISCOVER, REQUEST, RELEASE)
    fixed = struct.pack("!BBBBIHH", 1 if is_client else 2, 1, 6, 0, xid, 0, 0)
    fixed += ip_bytes(ciaddr) + ip_bytes(yiaddr) + b"\x00" * 8
    fixed += mac_bytes(mac).ljust(16, b"\x00")
    fixed += b"\x00" * 64 + b"\x00" * 128  # sname + file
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
    options += b"\xff"
    return fixed + b"\x63\x82\x53\x63" + options


def frame(payload: bytes, *, src_mac: str, src_ip: str, dst_ip: str, sport: int, dport: int) -> bytes:
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip_header = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0)
    ip_header += ip_bytes(src_ip) + ip_bytes(dst_ip)
    return mac_bytes("ff:ff:ff:ff:ff:ff") + mac_bytes(src_mac) + b"\x08\x00" + ip_header + udp


def from_client(payload: bytes, mac: str, src_ip: str = "0.0.0.0") -> bytes:
    return frame(payload, src_mac=mac, src_ip=src_ip, dst_ip="255.255.255.255", sport=68, dport=67)


def from_server(payload: bytes) -> bytes:
    return frame(payload, src_mac=SERVER_MAC, src_ip=SERVER_ID, dst_ip="255.255.255.255", sport=67, dport=68)


def pcap(records: list[tuple[float, bytes]]) -> bytes:
    out = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for ts, data in records:
        sec = int(ts)
        usec = int(round((ts - sec) * 1_000_000))
        out += struct.pack("<IIII", sec, usec, len(data), len(data)) + data
    return out


def main() -> None:
    SAMPLES.mkdir(parents=True, exist_ok=True)
    base = time.time() - 30.0  # handshake finished ~30s ago
    records: list[tuple[float, bytes]] = []
    t = base

    def add(payload: bytes, *, server: bool = False, mac: str = "00:00:00:00:00:00", src_ip: str = "0.0.0.0") -> None:
        nonlocal t
        records.append((t, from_server(payload) if server else from_client(payload, mac, src_ip)))
        t += 0.4

    # 1) install-node-41: full handshake with retransmissions -> match.
    mac1 = "00:1b:3b:aa:01:41"
    add(bootp(DISCOVER, xid=0xA1000001, mac=mac1, hostname="install-node-41"), mac=mac1)
    add(bootp(DISCOVER, xid=0xA1000001, mac=mac1, hostname="install-node-41"), mac=mac1)  # retransmit
    add(bootp(OFFER, xid=0xA1000001, mac=mac1, yiaddr="10.10.1.41", server_id=SERVER_ID, lease_time=3600), server=True)
    add(bootp(REQUEST, xid=0xA1000001, mac=mac1, requested="10.10.1.41", server_id=SERVER_ID), mac=mac1)
    add(bootp(REQUEST, xid=0xA1000001, mac=mac1, requested="10.10.1.41", server_id=SERVER_ID), mac=mac1)  # retransmit
    add(bootp(ACK, xid=0xA1000001, mac=mac1, yiaddr="10.10.1.41", server_id=SERVER_ID, lease_time=3600), server=True)

    # 2) install-node-42: confirmed, snapshot will name a different MAC.
    mac2 = "00:1b:3b:aa:01:42"
    add(bootp(DISCOVER, xid=0xA1000002, mac=mac2), mac=mac2)
    add(bootp(OFFER, xid=0xA1000002, mac=mac2, yiaddr="10.10.1.42", server_id=SERVER_ID, lease_time=3600), server=True)
    add(bootp(REQUEST, xid=0xA1000002, mac=mac2, requested="10.10.1.42", server_id=SERVER_ID), mac=mac2)
    add(bootp(ACK, xid=0xA1000002, mac=mac2, yiaddr="10.10.1.42", server_id=SERVER_ID, lease_time=3600), server=True)

    # 3) install-node-43: confirmed, snapshot has no lease for 10.10.1.43.
    mac3 = "00:1b:3b:aa:01:43"
    add(bootp(DISCOVER, xid=0xA1000003, mac=mac3), mac=mac3)
    add(bootp(OFFER, xid=0xA1000003, mac=mac3, yiaddr="10.10.1.43", server_id=SERVER_ID, lease_time=3600), server=True)
    add(bootp(REQUEST, xid=0xA1000003, mac=mac3, requested="10.10.1.43", server_id=SERVER_ID), mac=mac3)
    add(bootp(ACK, xid=0xA1000003, mac=mac3, yiaddr="10.10.1.43", server_id=SERVER_ID, lease_time=3600), server=True)

    # 4) REQUEST retransmitted twice, ACK never captured -> pending.
    mac4 = "00:1b:3b:aa:01:44"
    add(bootp(DISCOVER, xid=0xA1000004, mac=mac4), mac=mac4)
    add(bootp(REQUEST, xid=0xA1000004, mac=mac4, requested="10.10.1.44", server_id=SERVER_ID), mac=mac4)
    add(bootp(REQUEST, xid=0xA1000004, mac=mac4, requested="10.10.1.44", server_id=SERVER_ID), mac=mac4)

    # 5) Orphan ACK (capture started mid-exchange) -> pending.
    add(bootp(ACK, xid=0xA1000005, mac="00:1b:3b:aa:01:45", yiaddr="10.10.1.45", server_id=SERVER_ID, lease_time=3600), server=True)

    # 6) ACK assigns a different address than requested -> pending.
    mac6 = "00:1b:3b:aa:01:46"
    add(bootp(REQUEST, xid=0xA1000006, mac=mac6, requested="10.10.1.46", server_id=SERVER_ID), mac=mac6)
    add(bootp(ACK, xid=0xA1000006, mac=mac6, yiaddr="10.10.1.66", server_id=SERVER_ID, lease_time=3600), server=True)

    # 7) Server NAKs the REQUEST -> pending.
    mac7 = "00:1b:3b:aa:01:47"
    add(bootp(REQUEST, xid=0xA1000007, mac=mac7, requested="10.10.1.47", server_id=SERVER_ID), mac=mac7)
    add(bootp(NAK, xid=0xA1000007, mac=mac7, server_id=SERVER_ID), server=True)

    # 8) Not first address selection: unicast renewal + release (ignored).
    mac8 = "00:1b:3b:aa:01:21"
    add(bootp(REQUEST, xid=0xA1000008, mac=mac8, ciaddr="10.10.1.21"), mac=mac8, src_ip="10.10.1.21")
    add(bootp(RELEASE, xid=0xA1000009, mac=mac8, ciaddr="10.10.1.21"), mac=mac8, src_ip="10.10.1.21")

    path = SAMPLES / "seg1-install.pcap"
    path.write_bytes(pcap(records))
    print(f"wrote {path} ({len(records)} packets)")


if __name__ == "__main__":
    main()
