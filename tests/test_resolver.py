from __future__ import annotations

import ipaddress

from app.leases import Lease
from app.resolver import build_view, empty_view


def lease(expiry, mac, ip, host, client_id="*"):
    return Lease(
        expiry=expiry,
        mac=mac,
        ip=ipaddress.ip_address(ip),
        hostname=None if host == "*" else host,
        client_id=None if client_id == "*" else client_id,
        raw_line="",
    )


def snapshot(segment, leases):
    from app.storage import SegmentSnapshot

    return SegmentSnapshot(segment=segment, leases=leases, updated_at=0.0)


NOW = 1_000_000.0


def test_forward_and_reverse_lookup_both_segments(settings):
    snaps = {
        "seg1": snapshot("seg1", [lease(NOW + 1000, "aa", "10.10.1.21", "bench-1")]),
        "seg2": snapshot("seg2", [lease(NOW + 2000, "bb", "10.10.2.22", "bench-2")]),
    }
    view = build_view(settings, snaps, now=NOW)

    a1 = view.lookup_a("bench-1.intranet.local")
    assert a1 and a1[0].ip == ipaddress.ip_address("10.10.1.21")
    a2 = view.lookup_a("bench-2.intranet.local.")  # trailing dot tolerated
    assert a2 and a2[0].ip == ipaddress.ip_address("10.10.2.22")

    ptr1 = view.lookup_ptr(ipaddress.ip_address("10.10.1.21"))
    assert ptr1 and ptr1.name == "bench-1.intranet.local."
    ptr2 = view.lookup_ptr(ipaddress.ip_address("10.10.2.22"))
    assert ptr2 and ptr2.name == "bench-2.intranet.local."


def test_ttl_is_capped_at_remaining_lease_time(settings):
    snaps = {
        "seg1": snapshot(
            "seg1",
            [
                lease(NOW + 50, "aa", "10.10.1.21", "short"),   # remaining 50 < ttl_max 300
                lease(NOW + 9999, "bb", "10.10.1.22", "long"),  # capped at ttl_max
                lease(0, "cc", "10.10.1.10", "fixed"),          # never expires
            ],
        )
    }
    view = build_view(settings, snaps, now=NOW)
    assert view.lookup_a("short.intranet.local")[0].ttl == 50
    assert view.lookup_a("long.intranet.local")[0].ttl == 300
    assert view.lookup_a("fixed.intranet.local")[0].ttl == 300


def test_expired_lease_disappears_without_new_upload(settings):
    snaps = {
        "seg1": snapshot(
            "seg1",
            [
                lease(NOW - 1, "aa", "10.10.1.21", "gone"),       # just expired
                lease(NOW + 100, "bb", "10.10.1.22", "alive"),
            ],
        )
    }
    view = build_view(settings, snaps, now=NOW)
    assert view.lookup_a("gone.intranet.local") is None
    assert view.lookup_ptr(ipaddress.ip_address("10.10.1.21")) is None
    assert view.lookup_a("alive.intranet.local") is not None


def test_duplicate_hostname_suspends_forward_and_all_reverse(settings):
    snaps = {
        "seg1": snapshot("seg1", [lease(NOW + 100, "aa", "10.10.1.30", "laptop-7")]),
        "seg2": snapshot("seg2", [lease(NOW + 200, "bb", "10.10.2.30", "laptop-7")]),
    }
    view = build_view(settings, snaps, now=NOW)
    assert "laptop-7" in view.suspended_names
    assert view.lookup_a("laptop-7.intranet.local") is None
    assert view.lookup_ptr(ipaddress.ip_address("10.10.1.30")) is None
    assert view.lookup_ptr(ipaddress.ip_address("10.10.2.30")) is None


def test_recovery_when_only_one_active_lease_remains(settings):
    # Same duplicate scenario, but one of the two leases has expired.
    snaps = {
        "seg1": snapshot("seg1", [lease(NOW - 5, "aa", "10.10.1.30", "laptop-7")]),
        "seg2": snapshot("seg2", [lease(NOW + 200, "bb", "10.10.2.30", "laptop-7")]),
    }
    view = build_view(settings, snaps, now=NOW)
    assert "laptop-7" not in view.suspended_names
    answers = view.lookup_a("laptop-7.intranet.local")
    assert answers and answers[0].ip == ipaddress.ip_address("10.10.2.30")
    ptr = view.lookup_ptr(ipaddress.ip_address("10.10.2.30"))
    assert ptr and ptr.name == "laptop-7.intranet.local."
    # The expired address stays unanswered.
    assert view.lookup_ptr(ipaddress.ip_address("10.10.1.30")) is None


def test_lease_without_hostname_has_no_ptr_but_keeps_others(settings):
    snaps = {
        "seg1": snapshot(
            "seg1",
            [
                lease(NOW + 100, "aa", "10.10.1.24", "*"),
                lease(NOW + 100, "bb", "10.10.1.21", "bench-1"),
            ],
        )
    }
    view = build_view(settings, snaps, now=NOW)
    assert view.lookup_ptr(ipaddress.ip_address("10.10.1.24")) is None
    assert view.lookup_ptr(ipaddress.ip_address("10.10.1.21")) is not None


def test_names_outside_zone_and_unknown_names_unanswered(settings):
    snaps = {"seg1": snapshot("seg1", [lease(NOW + 100, "aa", "10.10.1.21", "bench-1")])}
    view = build_view(settings, snaps, now=NOW)
    assert view.lookup_a("bench-1.other.example") is None
    assert view.lookup_a("nope.intranet.local") is None
    assert view.lookup_ptr(ipaddress.ip_address("8.8.8.8")) is None


def test_empty_view(settings):
    view = empty_view(settings)
    assert view.lookup_a("anything.intranet.local") is None
    assert view.lookup_ptr(ipaddress.ip_address("10.10.1.1")) is None
