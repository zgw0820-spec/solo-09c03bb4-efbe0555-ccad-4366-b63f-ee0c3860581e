"""Runtime configuration, driven by environment variables.

Two DHCP segments are configured as ``SEG1_CIDR`` / ``SEG2_CIDR``.  The
segment id used in the HTTP API (``seg1`` / ``seg2``) is derived from the
prefix of those variable names, so validation of uploaded lease files can
reject addresses that do not belong to the segment they are uploaded to.
"""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass


class ConfigError(RuntimeError):
    """Raised when required configuration is missing or malformed."""


def _norm_domain(value: str) -> str:
    domain = value.strip().strip(".")
    if not domain:
        raise ConfigError("DNS_DOMAIN must not be empty")
    # Validate every label.
    for label in domain.split("."):
        if not label or len(label) > 63:
            raise ConfigError(f"invalid DNS domain label: {label!r}")
        if not all(c.isalnum() or c == "-" for c in label):
            raise ConfigError(f"invalid DNS domain label: {label!r}")
    return domain.lower()


def _norm_host(value: str, default: str) -> str:
    host = value.strip().rstrip(".") or default
    return host.lower()


@dataclass(frozen=True)
class Settings:
    domain: str
    segments: dict[str, ipaddress.IPv4Network]
    data_dir: str
    ttl_max: int
    listen_host: str
    listen_port: int
    poll_interval: float
    pcap_max_bytes: int = 64 * 1024 * 1024

    def segment_label(self, segment: str) -> str:
        return segment.removeprefix("seg")

    def check_ip_in_segment(self, segment: str, ip: ipaddress.IPv4Address) -> None:
        network = self.segments[segment]
        if ip not in network:
            raise ConfigError(
                f"address {ip} does not belong to {segment} network {network}"
            )


def load_settings(env: dict[str, str] | None = None) -> Settings:
    env = os.environ if env is None else env

    domain = _norm_domain(env.get("DNS_DOMAIN", "intranet.local"))

    segments: dict[str, ipaddress.IPv4Network] = {}
    for seg in ("seg1", "seg2"):
        raw = env.get(f"{seg.upper()}_CIDR")
        if not raw:
            raise ConfigError(f"{seg.upper()}_CIDR is required, e.g. 10.10.1.0/24")
        try:
            network = ipaddress.ip_network(raw.strip(), strict=False)
        except ValueError as exc:
            raise ConfigError(f"{seg.upper()}_CIDR invalid: {raw!r} ({exc})") from exc
        if not isinstance(network, ipaddress.IPv4Network):
            raise ConfigError(f"{seg.upper()}_CIDR must be IPv4, got {raw!r}")
        segments[seg] = network

    if segments["seg1"].overlaps(segments["seg2"]):
        raise ConfigError(
            f"SEG1_CIDR {segments['seg1']} and SEG2_CIDR {segments['seg2']} overlap"
        )

    ttl_max = int(env.get("DNS_TTL_MAX", "300"))
    if ttl_max < 1:
        raise ConfigError("DNS_TTL_MAX must be >= 1")

    poll_interval = float(env.get("DNS_POLL_INTERVAL", "0.5"))
    if poll_interval <= 0:
        raise ConfigError("DNS_POLL_INTERVAL must be > 0")

    pcap_max_bytes = int(env.get("PCAP_MAX_BYTES", str(64 * 1024 * 1024)))
    if pcap_max_bytes < 1024:
        raise ConfigError("PCAP_MAX_BYTES must be >= 1024")

    return Settings(
        domain=domain,
        segments=segments,
        data_dir=env.get("DNS_DATA_DIR", "/data"),
        ttl_max=ttl_max,
        listen_host=_norm_host(env.get("DNS_LISTEN_HOST", env.get("DNS_BIND", "0.0.0.0")), "0.0.0.0"),
        listen_port=int(env.get("DNS_LISTEN_PORT", "53")),
        poll_interval=poll_interval,
        pcap_max_bytes=pcap_max_bytes,
    )
