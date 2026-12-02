from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

from app import api
from app.storage import LeaseStore


@pytest.fixture
def client(settings, monkeypatch):
    monkeypatch.setattr(api, "SETTINGS", settings)
    store = LeaseStore(settings.data_dir, tuple(settings.segments))
    monkeypatch.setattr(api, "STORE", store)
    with TestClient(api.app) as test_client:
        yield test_client


def lease_line(host: str, ip: str, seconds: int = 1000, mac: str = "00:1b:3b:aa:01:01") -> str:
    return f"{int(time.time()) + seconds} {mac} {ip} {host} *\n"


def test_health_and_empty_segments(client):
    assert client.get("/health").json() == {"status": "ok"}
    body = client.get("/segments").json()
    assert body["domain"] == "intranet.local"
    assert {s["segment"] for s in body["segments"]} == {"seg1", "seg2"}
    assert all(s["imported"] is False for s in body["segments"])


def test_import_both_segments_and_read_back(client):
    r1 = client.put(
        "/segments/seg1/leases",
        content=lease_line("bench-1", "10.10.1.21"),
        headers={"Content-Type": "text/plain"},
    )
    assert r1.status_code == 200, r1.text
    summary = r1.json()
    assert summary["accepted_leases"] == 1
    assert summary["active_leases"] == 1
    assert len(summary["source_sha256"]) == 64

    r2 = client.put(
        "/segments/seg2/leases",
        content=lease_line("bench-2", "10.10.2.22", mac="00:1b:3b:bb:02:02"),
    )
    assert r2.status_code == 200

    seg1 = client.get("/segments/seg1/leases").json()
    seg2 = client.get("/segments/seg2/leases").json()
    assert seg1["leases"][0]["hostname"] == "bench-1"
    assert seg2["leases"][0]["ip"] == "10.10.2.22"


def test_invalid_file_rejected_and_previous_snapshot_kept(client):
    good = lease_line("bench-1", "10.10.1.21")
    assert client.put("/segments/seg1/leases", content=good).status_code == 200

    bad = lease_line("wrong", "10.10.2.99")  # address not in seg1
    resp = client.put("/segments/seg1/leases", content=bad)
    assert resp.status_code == 400
    assert "does not belong" in resp.json()["detail"]

    kept = client.get("/segments/seg1/leases").json()
    assert kept["leases"][0]["hostname"] == "bench-1"

    # Malformed syntax is also rejected.
    resp2 = client.put("/segments/seg1/leases", content="nonsense\n")
    assert resp2.status_code == 400
    assert client.get("/segments/seg1/leases").json()["leases"][0]["hostname"] == "bench-1"


def test_importing_one_segment_does_not_touch_the_other(client):
    client.put("/segments/seg1/leases", content=lease_line("bench-1", "10.10.1.21"))
    client.put("/segments/seg2/leases", content=lease_line("bench-2", "10.10.2.22", mac="00:1b:3b:bb:02:02"))
    client.put(
        "/segments/seg1/leases",
        content=lease_line("bench-1-new", "10.10.1.99"),
    )
    assert client.get("/segments/seg2/leases").json()["leases"][0]["hostname"] == "bench-2"
    assert client.get("/segments/seg1/leases").json()["leases"][0]["hostname"] == "bench-1-new"


def test_empty_body_rejected(client):
    resp = client.put("/segments/seg1/leases", content=b"")
    assert resp.status_code == 400


def test_unknown_segment_404(client):
    assert client.get("/segments/seg9").status_code == 404
    assert client.put("/segments/seg9/leases", content=b"x").status_code == 404


def test_non_utf8_body_rejected(client):
    resp = client.put(
        "/segments/seg1/leases",
        content=b"\xff\xfe\x00bad",
    )
    assert resp.status_code == 400


def test_full_file_replacement_semantics(client):
    client.put(
        "/segments/seg1/leases",
        content=lease_line("old-1", "10.10.1.21") + lease_line("old-2", "10.10.1.22", mac="00:1b:3b:aa:01:02"),
    )
    assert len(client.get("/segments/seg1/leases").json()["leases"]) == 2

    # New full file with a single lease must replace, not append.
    client.put(
        "/segments/seg1/leases",
        content=lease_line("only", "10.10.1.23", mac="00:1b:3b:aa:01:03"),
    )
    leases = client.get("/segments/seg1/leases").json()["leases"]
    assert len(leases) == 1
    assert leases[0]["hostname"] == "only"
