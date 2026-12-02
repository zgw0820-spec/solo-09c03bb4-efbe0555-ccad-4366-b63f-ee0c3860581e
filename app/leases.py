"""Parsing and validation of full dnsmasq IPv4 lease files.

A dnsmasq lease line has five space-separated fields::

    <expiry-epoch> <mac> <ip> <hostname|*> <client-id|*>

Only IPv4 lease files are accepted.  A whole file is validated as one unit:
any malformed line makes the entire upload invalid, so the caller can keep
serving the previous good file for that segment.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Final

from .config import ConfigError, Settings

# dnsmasq hostname rules are loose; we additionally accept underscores which
# appear in real device names.  Length is bounded by DNS wire limits.
_HOSTNAME_RE = re.compile(r"^(?=.{1,63}$)[A-Za-z0-9_](?:[A-Za-z0-9_\-]*[A-Za-z0-9_])?$")
_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$")

MIN_FIELDS: Final = 4
MAX_FIELDS: Final = 5


class LeaseFileError(ValueError):
    """The uploaded lease file is invalid; the previous snapshot is kept."""

    def __init__(self, message: str, line_no: int | None = None) -> None:
        if line_no is not None:
            message = f"line {line_no}: {message}"
        super().__init__(message)
        self.line_no = line_no


@dataclass(frozen=True)
class Lease:
    """One parsed, validated lease record."""

    expiry: int  # absolute Unix epoch; 0 means a static/BOOTP lease without expiry
    mac: str
    ip: ipaddress.IPv4Address
    hostname: str | None  # None when dnsmasq recorded "*" (no hostname known)
    client_id: str | None
    raw_line: str

    @property
    def has_name(self) -> bool:
        return self.hostname is not None

    def remaining(self, now: float) -> int | None:
        """Remaining lifetime in whole seconds; ``None`` for non-expiring leases."""
        if self.expiry == 0:
            return None
        return int(self.expiry - now)

    def is_active(self, now: float) -> bool:
        return self.expiry == 0 or self.expiry > now

    def to_dict(self) -> dict[str, object]:
        return {
            "expiry": self.expiry,
            "mac": self.mac,
            "ip": str(self.ip),
            "hostname": self.hostname,
            "client_id": self.client_id,
        }


def _validate_hostname(token: str, line_no: int) -> str | None:
    if token == "*":
        return None
    if not _HOSTNAME_RE.match(token):
        raise LeaseFileError(f"invalid hostname {token!r}", line_no)
    return token.lower()


def parse_lease_file(content: str, settings: Settings, segment: str) -> list[Lease]:
    """Parse a complete lease file and validate every line.

    Raises :class:`LeaseFileError` on the first problem.  Empty lines and
    comment lines starting with ``#`` are ignored.
    """
    if segment not in settings.segments:
        raise ConfigError(f"unknown segment {segment!r}")

    text = content.replace("\r\n", "\n").replace("\r", "\n")
    leases: list[Lease] = []
    seen_ips: set[ipaddress.IPv4Address] = set()

    for line_no, raw in enumerate(text.split("\n"), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue

        fields = line.split()
        if not MIN_FIELDS <= len(fields) <= MAX_FIELDS:
            raise LeaseFileError(
                f"expected {MIN_FIELDS}-{MAX_FIELDS} fields, got {len(fields)}", line_no
            )

        expiry_tok, mac_tok, ip_tok, host_tok, *rest = fields
        client_tok = rest[0] if rest else "*"

        try:
            expiry = int(expiry_tok)
        except ValueError as exc:
            raise LeaseFileError(f"invalid expiry {expiry_tok!r}", line_no) from exc
        if expiry < 0:
            raise LeaseFileError(f"negative expiry {expiry}", line_no)

        if not _MAC_RE.match(mac_tok):
            raise LeaseFileError(f"invalid MAC address {mac_tok!r}", line_no)

        try:
            ip = ipaddress.ip_address(ip_tok)
        except ValueError as exc:
            raise LeaseFileError(f"invalid IP address {ip_tok!r}", line_no) from exc
        if not isinstance(ip, ipaddress.IPv4Address):
            raise LeaseFileError(f"only IPv4 leases are supported, got {ip_tok!r}", line_no)
        try:
            settings.check_ip_in_segment(segment, ip)
        except ConfigError as exc:
            raise LeaseFileError(str(exc), line_no) from exc
        if ip in seen_ips:
            raise LeaseFileError(f"duplicate lease for {ip} within the file", line_no)
        seen_ips.add(ip)

        hostname = _validate_hostname(host_tok, line_no)

        leases.append(
            Lease(
                expiry=expiry,
                mac=mac_tok.lower(),
                ip=ip,
                hostname=hostname,
                client_id=None if client_tok == "*" else client_tok,
                raw_line=line,
            )
        )

    return leases
