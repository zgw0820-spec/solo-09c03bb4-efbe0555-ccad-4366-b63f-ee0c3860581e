from __future__ import annotations

import socket
import threading
import time

import pytest
from dnslib import QTYPE, RCODE, DNSRecord
from dnslib.server import DNSServer, DNSLogger

from app.dns_server import LeaseDnsResolver, ip_from_ptr_name, ptr_name_for
from app.leases import Lease
from app.storage import LeaseStore, SegmentSnapshot

import ipaddress


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def make_lease(host, ip, seconds, mac):
    return Lease(
        expiry=int(time.time()) + seconds if seconds is not None else 0,
        mac=mac,
        ip=ipaddress.ip_address(ip),
        hostname=host,
        client_id=None,
        raw_line="",
    )


def save(store: LeaseStore, segment: str, leases: list[Lease]) -> None:
    store.save_snapshot(
        SegmentSnapshot(segment=segment, leases=leases, updated_at=time.time())
    )


@pytest.fixture
def server(settings):
    store = LeaseStore(settings.data_dir, tuple(settings.segments))
    resolver = LeaseDnsResolver(settings, store)
    port = free_udp_port()
    dns = DNSServer(
        resolver,
        port=port,
        address="127.0.0.1",
        tcp=False,
        logger=DNSLogger("-request,-reply,-truncated,-error", prefix=False),
    )
    dns.start_thread()
    # Wait until the socket answers.
    deadline = time.time() + 3
    while time.time() < deadline:
        try:
            DNSRecord.question("probe.intranet.local", qtype="A").send("127.0.0.1", port, timeout=1)
            break
        except OSError:
            time.sleep(0.05)
    yield dns, resolver, store, port
    dns.stop()
    resolver.shutdown()


def query(port: int, name: str, qtype: str) -> DNSRecord:
    raw = DNSRecord.question(name, qtype=qtype).send("127.0.0.1", port, timeout=2)
    return DNSRecord.parse(raw)


def test_nxdomain_before_any_import_is_authoritative(server):
    _, _, _, port = server
    reply = query(port, "nobody.intranet.local", "A")
    assert reply.header.rcode == RCODE.NXDOMAIN
    assert reply.header.aa == 1
    assert reply.header.ra == 0


def test_a_and_ptr_after_import_with_hot_reload(server):
    dns, resolver, store, port = server
    save(store, "seg1", [make_lease("bench-1", "10.10.1.21", 1000, "00:1b:3b:aa:01:01")])
    save(store, "seg2", [make_lease("bench-2", "10.10.2.22", 2000, "00:1b:3b:bb:02:02")])
    resolver.reload()

    reply = query(port, "bench-1.intranet.local", "A")
    assert reply.header.rcode == RCODE.NOERROR
    assert len(reply.rr) == 1
    assert str(reply.rr[0].rdata) == "10.10.1.21"
    assert reply.rr[0].ttl <= 1000

    reply2 = query(port, "bench-2.intranet.local", "A")
    assert str(reply2.rr[0].rdata) == "10.10.2.22"

    ptr = query(port, ptr_name_for(ipaddress.ip_address("10.10.1.21")), "PTR")
    assert ptr.header.rcode == RCODE.NOERROR
    assert str(ptr.rr[0].rdata) == "bench-1.intranet.local."


def test_ttl_cannot_exceed_remaining_lease_time(server):
    dns, resolver, store, port = server
    save(store, "seg1", [make_lease("short", "10.10.1.77", 30, "00:1b:3b:aa:01:77")])
    resolver.reload()
    reply = query(port, "short.intranet.local", "A")
    assert reply.rr[0].ttl <= 30
    assert reply.rr[0].ttl > 0


def test_duplicate_hostname_suspends_both_directions_and_recovers(server):
    dns, resolver, store, port = server
    save(store, "seg1", [make_lease("laptop-7", "10.10.1.30", 500, "00:1b:3b:aa:01:30")])
    save(store, "seg2", [make_lease("laptop-7", "10.10.2.30", 500, "00:1b:3b:bb:02:30")])
    resolver.reload()

    assert query(port, "laptop-7.intranet.local", "A").header.rcode == RCODE.NXDOMAIN
    assert query(port, "30.1.10.10.in-addr.arpa", "PTR").header.rcode == RCODE.NXDOMAIN
    assert query(port, "30.2.10.10.in-addr.arpa", "PTR").header.rcode == RCODE.NXDOMAIN

    # Recovery: seg1's conflicting lease removed on next full import.
    save(store, "seg1", [])
    resolver.reload()
    a = query(port, "laptop-7.intranet.local", "A")
    assert a.header.rcode == RCODE.NOERROR
    assert str(a.rr[0].rdata) == "10.10.2.30"
    ptr = query(port, "30.2.10.10.in-addr.arpa", "PTR")
    assert str(ptr.rr[0].rdata) == "laptop-7.intranet.local."


def test_expiry_without_new_upload_stops_serving_old_binding(server):
    dns, resolver, store, port = server
    save(store, "seg2", [make_lease("dying", "10.10.2.23", 1, "00:1b:3b:bb:02:23")])
    resolver.reload()
    assert query(port, "dying.intranet.local", "A").header.rcode == RCODE.NOERROR

    time.sleep(1.2)
    resolver.reload()  # what the polling thread does on each tick
    assert query(port, "dying.intranet.local", "A").header.rcode == RCODE.NXDOMAIN
    assert query(port, "23.2.10.10.in-addr.arpa", "PTR").header.rcode == RCODE.NXDOMAIN


def test_poller_picks_up_changes_automatically(settings, server):
    dns, resolver, store, port = server
    save(store, "seg1", [make_lease("polled", "10.10.1.44", 500, "00:1b:3b:aa:01:44")])
    thread = threading.Thread(target=resolver.run_reloader, daemon=True)
    thread.start()
    try:
        deadline = time.time() + 5
        while time.time() < deadline:
            reply = query(port, "polled.intranet.local", "A")
            if reply.header.rcode == RCODE.NOERROR:
                break
            time.sleep(0.05)
        assert reply.header.rcode == RCODE.NOERROR
    finally:
        resolver.shutdown()
        thread.join(timeout=2)


def test_soa_and_ns_at_zone_apex(server):
    _, _, _, port = server
    soa = query(port, "intranet.local", "SOA")
    assert soa.header.rcode == RCODE.NOERROR and soa.rr[0].rtype == QTYPE.SOA
    ns = query(port, "intranet.local", "NS")
    assert ns.header.rcode == RCODE.NOERROR and ns.rr[0].rtype == QTYPE.NS


def test_answers_keep_coming_during_concurrent_imports(server):
    """Simultaneous snapshot writes must never produce broken/partial answers."""
    dns, resolver, store, port = server
    save(store, "seg1", [make_lease("stable", "10.10.1.50", 500, "00:1b:3b:aa:01:50")])
    resolver.reload()

    stop = threading.Event()
    errors = []

    def importer():
        n = 0
        while not stop.is_set():
            leases = [
                make_lease("stable", "10.10.1.50", 500, "00:1b:3b:aa:01:50"),
                make_lease(f"moving-{n % 5}", "10.10.1.60", 100, "00:1b:3b:aa:01:60"),
            ]
            save(store, "seg1", leases)
            resolver.reload()
            n += 1

    def querier():
        while not stop.is_set():
            try:
                reply = query(port, "stable.intranet.local", "A")
                if reply.header.rcode != RCODE.NOERROR or str(reply.rr[0].rdata) != "10.10.1.50":
                    errors.append("stable answer changed during import")
                    return
            except Exception as exc:  # noqa: BLE001
                errors.append(repr(exc))
                return

    workers = [threading.Thread(target=importer), threading.Thread(target=querier)]
    for worker in workers:
        worker.start()
    time.sleep(1.5)
    stop.set()
    for worker in workers:
        worker.join(timeout=3)
    assert errors == []


def test_malformed_ptr_name_returns_nxdomain(server):
    _, _, _, port = server
    assert query(port, "1.2.3.in-addr.arpa", "PTR").header.rcode == RCODE.NXDOMAIN
    assert ip_from_ptr_name("example.com.") is None
    assert ip_from_ptr_name("30.1.10.10.in-addr.arpa") == ipaddress.ip_address("10.10.1.30")
