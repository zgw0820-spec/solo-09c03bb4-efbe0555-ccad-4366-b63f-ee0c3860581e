"""Generate trial-run dnsmasq lease files under ``samples/``.

Expiry timestamps are generated relative to "now" so the trial always has
live leases.  One hostname (``laptop-7``) intentionally appears in both
segments to demonstrate conflict suspension, and one lease has no hostname.
"""

from __future__ import annotations

import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"


def line(expires_in: int | None, mac: str, ip: str, host: str, client_id: str = "*") -> str:
    expiry = int(time.time()) + expires_in if expires_in is not None else 0
    return f"{expiry} {mac} {ip} {host} {client_id}\n"


def main() -> None:
    SAMPLES.mkdir(parents=True, exist_ok=True)

    seg1 = [
        line(3600, "00:1b:3b:aa:01:01", "10.10.1.21", "inspect-bench-1"),
        line(1800, "00:1b:3b:aa:01:02", "10.10.1.22", "inspect-bench-2"),
        line(600, "00:1b:3b:aa:01:03", "10.10.1.23", "scope-cart-3"),
        # dnsmasq records "*" when the client did not send a hostname.
        line(900, "00:1b:3b:aa:01:04", "10.10.1.24", "*"),
        # Static / BOOTP-style reservation: expiry 0 means it never expires.
        line(None, "00:1b:3b:aa:01:05", "10.10.1.10", "fixed-jig-10"),
        # Deliberate duplicate hostname: laptop-7 also exists in seg2.
        line(1200, "00:1b:3b:aa:01:06", "10.10.1.30", "laptop-7"),
        # Matches the confirmed allocation in samples/seg1-install.pcap.
        line(3600, "00:1b:3b:aa:01:41", "10.10.1.41", "install-node-41"),
        # The pcap client for 10.10.1.42 is 00:1b:3b:aa:01:42 -> MAC mismatch.
        line(3600, "00:1b:3b:aa:01:99", "10.10.1.42", "install-node-42"),
        # 10.10.1.43 is deliberately absent -> "missing lease" in the review.
    ]
    seg2 = [
        line(2400, "00:1b:3b:bb:02:01", "10.10.2.21", "inspect-bench-4"),
        line(7200, "00:1b:3b:bb:02:02", "10.10.2.22", "relay-tester-5"),
        line(45, "00:1b:3b:bb:02:03", "10.10.2.23", "short-dhcp-6"),
        line(1500, "00:1b:3b:bb:02:04", "10.10.2.30", "laptop-7"),
    ]

    (SAMPLES / "seg1.leases").write_text("".join(seg1), encoding="utf-8")
    (SAMPLES / "seg2.leases").write_text("".join(seg2), encoding="utf-8")

    # Invalid uploads: one wrong-segment address, one malformed line.
    bad = [
        line(3600, "00:1b:3b:cc:03:01", "10.10.2.99", "wrong-segment-host"),
        "this-is-not-a-lease-line\n",
    ]
    (SAMPLES / "seg1-bad.leases").write_text("".join(bad), encoding="utf-8")
    print(f"wrote samples to {SAMPLES}")


if __name__ == "__main__":
    main()
