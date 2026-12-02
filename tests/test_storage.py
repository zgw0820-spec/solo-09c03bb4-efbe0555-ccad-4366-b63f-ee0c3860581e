from __future__ import annotations

import ipaddress

import pytest

from app.leases import Lease
from app.storage import LeaseStore, ReviewStore, SegmentSnapshot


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


def test_captured_at_roundtrip(store):
    store.save_snapshot(make_snapshot("seg1"))
    assert store.load_segment("seg1").captured_at is None  # default: no capture time

    snapshot = make_snapshot("seg1")
    snapshot.captured_at = 1_780_000_000.5
    store.save_snapshot(snapshot)
    assert store.load_segment("seg1").captured_at == 1_780_000_000.5


def test_snapshot_file_without_captured_at_field_loads_as_none(store):
    # Files written before capture times existed must keep loading.
    store.path_for("seg1").write_text(
        '{"version": 1, "segment": "seg1", "updated_at": 7.0, "source_sha256": "x",'
        ' "leases": []}',
        encoding="utf-8",
    )
    loaded = store.load_segment("seg1")
    assert loaded is not None
    assert loaded.captured_at is None


# --------------------------------------------------------------------- #
# ReviewStore
# --------------------------------------------------------------------- #


@pytest.fixture
def reviews(settings) -> ReviewStore:
    return ReviewStore(settings.data_dir)


def review_record(review_id: str, segment: str = "seg1", uploaded_at: float = 100.0) -> dict:
    return {
        "version": 1,
        "review_id": review_id,
        "segment": segment,
        "uploaded_at": uploaded_at,
        "source_sha256": "ab" * 32,
        "pcap_stats": {"records": 4},
        "summary": {"confirmed": 1, "pending": 2},
        "transactions": [],
    }


def test_review_save_load_roundtrip(reviews):
    record = review_record("20261202T080000Z-seg1-abcd1234ef")
    reviews.save(record)
    loaded = reviews.load(record["review_id"])
    assert loaded == record
    # Atomic write: no temp files left behind.
    assert not list(reviews.directory.glob(".*.tmp"))


def test_review_load_unknown_or_malformed_id_returns_none(reviews):
    assert reviews.load("20261202T080000Z-seg1-0000000000") is None
    assert reviews.load("../secrets") is None
    assert reviews.load("..") is None
    assert reviews.load("a/b") is None


def test_review_listing_orders_and_filters(reviews):
    reviews.save(review_record("20261202T080002Z-seg1-bbbbbbbbbbbb", uploaded_at=200.0))
    reviews.save(review_record("20261202T080001Z-seg2-aaaaaaaaaaaa", segment="seg2", uploaded_at=150.0))
    reviews.save(review_record("20261202T080000Z-seg1-cccccccccccc", uploaded_at=100.0))

    everything = reviews.list()
    assert [item["uploaded_at"] for item in everything] == [100.0, 150.0, 200.0]
    assert everything[0]["confirmed"] == 1
    assert everything[0]["pending"] == 2

    seg1_only = reviews.list("seg1")
    assert len(seg1_only) == 2
    assert all(item["segment"] == "seg1" for item in seg1_only)


def test_review_listing_survives_corrupt_file(reviews):
    reviews.save(review_record("20261202T080000Z-seg1-abcd1234ef"))
    (reviews.directory / "broken.json").write_text("{not json", encoding="utf-8")
    assert len(reviews.list()) == 1
