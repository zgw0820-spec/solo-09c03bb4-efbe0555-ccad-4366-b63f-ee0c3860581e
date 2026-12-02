"""In-memory DNS view built from the latest per-segment snapshots.

The view is rebuilt from snapshots on every (poll tick of the) DNS server,
so lease expiry, conflict suspension and recovery need no background job:

* expired leases are simply filtered out at view-build time;
* a hostname shared by **multiple active** leases is suspended for forward
  resolution, and every address involved is suspended for reverse resolution;
* when only one active lease for that hostname remains, both directions work
  again automatically.

All view objects are immutable; the DNS handler swaps the whole view
atomically, which is what keeps answers consistent while imports happen.
"""

from __future__ import annotations

import ipaddress
import time
from dataclasses import dataclass
from typing import NamedTuple

from .config import Settings
from .leases import Lease
from .storage import SegmentSnapshot


class NameAnswer(NamedTuple):
    ip: ipaddress.IPv4Address
    ttl: int
    segment: str


class PtrAnswer(NamedTuple):
    name: str  # fully qualified, trailing dot
    ttl: int
    segment: str


@dataclass(frozen=True)
class DnsView:
    domain: str
    names: dict[str, list[NameAnswer]]
    ptrs: dict[ipaddress.IPv4Address, PtrAnswer]
    suspended_names: frozenset[str]
    suspended_ips: frozenset[ipaddress.IPv4Address]
    generated_at: float

    def lookup_a(self, qname: str) -> list[NameAnswer] | None:
        """Return A answers for ``qname`` (FQDN with or without trailing dot).

        Returns ``None`` for unknown or suspended names (NXDOMAIN semantics).
        """
        bare = self._strip_domain(qname)
        if bare is None:
            return None
        answers = self.names.get(bare)
        if not answers or bare in self.suspended_names:
            return None
        return answers

    def lookup_ptr(self, ip: ipaddress.IPv4Address) -> PtrAnswer | None:
        if ip in self.suspended_ips:
            return None
        return self.ptrs.get(ip)

    def _strip_domain(self, qname: str) -> str | None:
        name = qname.rstrip(".").lower()
        suffix = self.domain.lower()
        if name == suffix:
            return None
        if name.endswith("." + suffix):
            label = name[: -(len(suffix) + 1)]
        else:
            # Also accept bare hostnames for convenience of LAN tooling.
            label = name
        if "." in label or not label:
            return None
        return label


def _ttl_for(lease: Lease, now: float, ttl_max: int) -> int:
    remaining = lease.remaining(now)
    if remaining is None:  # static / BOOTP lease, no expiry
        return ttl_max
    if remaining <= 0:
        return 0
    return min(remaining, ttl_max)


def build_view(
    settings: Settings,
    snapshots: dict[str, SegmentSnapshot],
    now: float | None = None,
) -> DnsView:
    """Construct an immutable view from the newest snapshots of both segments."""
    now = time.time() if now is None else now

    active: list[tuple[str, Lease]] = []
    for segment, snapshot in snapshots.items():
        for lease in snapshot.leases:
            if lease.is_active(now):
                active.append((segment, lease))

    # Group active leases by hostname (leases without a hostname are skipped
    # for forward resolution but still participate in PTR below).
    by_name: dict[str, list[tuple[str, Lease]]] = {}
    for segment, lease in active:
        if lease.has_name:
            by_name.setdefault(lease.hostname, []).append((segment, lease))

    names: dict[str, list[NameAnswer]] = {}
    ptrs: dict[ipaddress.IPv4Address, PtrAnswer] = {}
    suspended_names: set[str] = set()
    suspended_ips: set[ipaddress.IPv4Address] = set()

    for hostname, entries in by_name.items():
        answers = [
            NameAnswer(ip=lease.ip, ttl=_ttl_for(lease, now, settings.ttl_max), segment=segment)
            for segment, lease in entries
        ]
        names[hostname] = answers
        if len(entries) > 1:
            # Duplicate hostname across active leases: suspend forward answers
            # for the name and reverse answers for every address involved.
            suspended_names.add(hostname)
            for _, lease in entries:
                suspended_ips.add(lease.ip)

    fqdn_suffix = settings.domain + "."
    for segment, lease in active:
        if not lease.has_name:
            continue  # dnsmasq "*": no name -> no PTR can be offered
        if lease.ip in suspended_ips:
            continue
        ttl = _ttl_for(lease, now, settings.ttl_max)
        ptrs[lease.ip] = PtrAnswer(name=f"{lease.hostname}.{fqdn_suffix}", ttl=ttl, segment=segment)

    return DnsView(
        domain=settings.domain,
        names=names,
        ptrs=ptrs,
        suspended_names=frozenset(suspended_names),
        suspended_ips=frozenset(suspended_ips),
        generated_at=now,
    )


def empty_view(settings: Settings) -> DnsView:
    return DnsView(
        domain=settings.domain,
        names={},
        ptrs={},
        suspended_names=frozenset(),
        suspended_ips=frozenset(),
        generated_at=time.time(),
    )
