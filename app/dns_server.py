"""Authoritative UDP DNS server built on dnslib.

The server holds one immutable :class:`~app.resolver.DnsView` at a time and
hot-swaps it when snapshot files change on the shared volume, so queries are
answered normally throughout an import.

Answers:
    * A    ``<host>.<domain>`` -> active lease address(es), TTL capped at the
      shortest remaining lease lifetime;
    * PTR  ``in-addr.arpa``     -> FQDN of the sole active lease for the IP;
    * SOA/NS for the zone apex  -> minimal authoritative data;
    * anything else            -> NXDOMAIN (no data, no recursion offered).
"""

from __future__ import annotations

import ipaddress
import logging
import threading
import time

from dnslib import A, NS, PTR, QTYPE, RCODE, RR, SOA, DNSRecord
from dnslib.server import BaseResolver, DNSServer

from .config import Settings
from .resolver import DnsView, build_view, empty_view
from .storage import LeaseStore

LOGGER = logging.getLogger("dns.service")
IN_ADDR_ARPA = "in-addr.arpa"


def ptr_name_for(ip: ipaddress.IPv4Address) -> str:
    return ".".join(reversed(str(ip).split("."))) + "." + IN_ADDR_ARPA


def ip_from_ptr_name(qname: str) -> ipaddress.IPv4Address | None:
    name = qname.lower().rstrip(".")
    if not name.endswith(IN_ADDR_ARPA):
        return None
    labels = name[: -len(IN_ADDR_ARPA)].rstrip(".").split(".")
    if len(labels) != 4 or any(not lab.isdigit() for lab in labels):
        return None
    try:
        return ipaddress.ip_address(".".join(reversed(labels)))
    except ValueError:
        return None


class LeaseDnsResolver(BaseResolver):
    def __init__(self, settings: Settings, store: LeaseStore) -> None:
        self._settings = settings
        self._store = store
        self._view: DnsView = empty_view(settings)
        self._lock = threading.Lock()
        self._stop = threading.Event()

    @property
    def view(self) -> DnsView:
        with self._lock:
            return self._view

    def reload(self) -> DnsView:
        """Rebuild the view from disk and atomically swap it in."""
        snapshots = self._store.load_all()
        view = build_view(self._settings, snapshots)
        with self._lock:
            self._view = view
        return view

    def run_reloader(self) -> None:
        """Poll the shared volume until :meth:`shutdown` is called."""
        while not self._stop.wait(self._settings.poll_interval):
            try:
                self.reload()
            except Exception:  # a corrupt/partial file must never kill the DNS loop
                LOGGER.exception("snapshot reload failed; keeping previous view")

    def shutdown(self) -> None:
        self._stop.set()

    # ------------------------------------------------------------------ #
    # dnslib entry point
    # ------------------------------------------------------------------ #
    def resolve(self, request: DNSRecord, handler) -> DNSRecord:
        reply = request.reply()
        view = self.view
        question = request.q
        qname = str(question.qname).lower()
        qtype = question.qtype

        if qtype == QTYPE.A:
            self._answer_a(reply, qname, view)
        elif qtype == QTYPE.PTR:
            self._answer_ptr(reply, qname, view)
        elif qtype in (QTYPE.SOA, QTYPE.NS):
            self._answer_zone_apex(reply, qname, qtype, view)
        else:
            # Authoritative server with no data for the name/type.
            reply.header.rcode = RCODE.NXDOMAIN

        # We are authoritative for the zone; never claim recursion support.
        reply.header.aa = 1
        reply.header.ra = 0
        return reply

    def _answer_a(self, reply: DNSRecord, qname: str, view: DnsView) -> None:
        answers = view.lookup_a(qname)
        if not answers:
            reply.header.rcode = RCODE.NXDOMAIN
            return
        for answer in answers:
            reply.add_answer(
                RR(rname=qname, rtype=QTYPE.A, ttl=answer.ttl, rdata=A(str(answer.ip)))
            )

    def _answer_ptr(self, reply: DNSRecord, qname: str, view: DnsView) -> None:
        ip = ip_from_ptr_name(qname)
        if ip is None:
            reply.header.rcode = RCODE.NXDOMAIN
            return
        answer = view.lookup_ptr(ip)
        if answer is None:
            reply.header.rcode = RCODE.NXDOMAIN
            return
        reply.add_answer(
            RR(rname=qname, rtype=QTYPE.PTR, ttl=answer.ttl, rdata=PTR(answer.name))
        )

    def _answer_zone_apex(self, reply: DNSRecord, qname: str, qtype: int, view: DnsView) -> None:
        apex = view.domain + "."
        if qname != apex:
            reply.header.rcode = RCODE.NXDOMAIN
            return
        ttl = self._settings.ttl_max
        if qtype == QTYPE.SOA:
            reply.add_answer(
                RR(
                    rname=apex,
                    rtype=QTYPE.SOA,
                    ttl=ttl,
                    rdata=SOA(
                        mname=f"ns1.{apex}",
                        rname=f"admin.{apex}",
                        times=(int(time.time()), 3600, 900, 86400, 60),
                    ),
                )
            )
        else:
            reply.add_answer(RR(rname=apex, rtype=QTYPE.NS, ttl=ttl, rdata=NS(f"ns1.{apex}")))


def create_server(settings: Settings) -> tuple[DNSServer, LeaseDnsResolver]:
    store = LeaseStore(settings.data_dir, tuple(settings.segments))
    resolver = LeaseDnsResolver(settings, store)
    resolver.reload()  # serve whatever exists on disk immediately
    server = DNSServer(
        resolver,
        port=settings.listen_port,
        address=settings.listen_host,
        tcp=False,
    )
    return server, resolver
