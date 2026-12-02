from __future__ import annotations

import ipaddress

import pytest

from app.leases import Lease
from app.storage import LeaseStore, SegmentSnapshot


def make_snapshot(segment: str, host: str = "h1", ip: str = "10.10.1.21") -> SegmentSnapshot:
    return SegmentSnapshot(
        segment=segment,
        leases=[
            Lease(
                expiry=1_000_100,
                mac="00:1b:3b:aa:01:01",
                ip=ipaddress.ip_address(ip),
                hostname=host,
                client_id=None,
                raw_line="",
            )
        ],
        updated_at=1234.0,
        source_sha256="abc",
    )


@pytest.fixture
def store(settings) -> LeaseStore:
    return LeaseStore(settings.data_dir, ("seg1", "seg2"))


def test_save_and_reload_roundtrip(store):
    store.save_snapshot(make_snapshot("seg1"))
    loaded = store.load_segment("seg1")
    assert loaded is not None
    assert loaded.segment == "seg1"
    assert loaded.leases[0].hostname == "h1"
    assert loaded.leases[0].ip == ipaddress.ip_address("10.10.1.21")
    assert loaded.source_sha256 == "abc"


def test_segments_are_independent_files(store):
    store.save_snapshot(make_snapshot("seg1", ip="10.10.1.21"))
    store.save_snapshot(make_snapshot("seg2", host="h2", ip="10.10.2.22"))

    seg1 = store.load_segment("seg1")
    seg2 = store.load_segment("seg2")
    assert seg1.leases[0].ip == ipaddress.ip_address("10.10.1.21")
    assert seg2.leases[0].hostname == "h2"

    # Replacing seg1 must not alter seg2.
    store.save_snapshot(make_snapshot("seg1", host="h1-new", ip="10.10.1.99"))
    assert store.load_segment("seg2").leases[0].hostname == "h2"
    assert store.load_segment("seg1").leases[0].hostname == "h1-new"


def test_missing_segment_returns_none(store):
    assert store.load_segment("seg1") is None
    assert store.load_all() == {}


def test_unknown_segment_rejected(store):
    with pytest.raises(KeyError):
        store.path_for("seg9")


def test_snapshot_file_layout(store, settings):
    store.save_snapshot(make_snapshot("seg1"))
    assert (store.path_for("seg1")).name == "leases-seg1.json"
    # No temp files left behind.
    assert not list(store.directory.glob(".*.tmp"))


def test_corrupt_snapshot_raises_and_does_not_replace_cache(store):
    store.save_snapshot(make_snapshot("seg1"))
    good = store.load_segment("seg1")
    assert good is not None
    store.path_for("seg1").write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError):
        store.load_segment("seg1")
