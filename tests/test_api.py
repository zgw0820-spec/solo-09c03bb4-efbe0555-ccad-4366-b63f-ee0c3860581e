from __future__ import annotations

import dataclasses
import time
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from app import api
from app.storage import LeaseStore, ReviewStore

from pcaputil import (
    ACK,
    DISCOVER,
    REQUEST,
    bootp_message,
    dhcp_client_frame,
    dhcp_server_frame,
    pcap_file,
)


@pytest.fixture
def client(settings, monkeypatch):
    monkeypatch.setattr(api, "SETTINGS", settings)
    store = LeaseStore(settings.data_dir, tuple(settings.segments))
    monkeypatch.setattr(api, "STORE", store)
    monkeypatch.setattr(api, "REVIEW_STORE", ReviewStore(settings.data_dir))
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


# --------------------------------------------------------------------- #
# captured_at on lease imports
# --------------------------------------------------------------------- #


def test_import_with_captured_at(client):
    resp = client.put(
        "/segments/seg1/leases?captured_at=2026-12-02T08:30:00Z",
        content=lease_line("bench-1", "10.10.1.21"),
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["captured_at_iso"] == "2026-12-02T08:30:00Z"
    expected = datetime(2026, 12, 2, 8, 30, tzinfo=timezone.utc).timestamp()
    assert body["captured_at"] == pytest.approx(expected, abs=1)

    status = client.get("/segments/seg1").json()
    assert status["captured_at_iso"] == "2026-12-02T08:30:00Z"
    listing = client.get("/segments/seg1/leases").json()
    assert listing["captured_at_iso"] == "2026-12-02T08:30:00Z"


def test_import_with_offset_captured_at_is_normalized_to_utc(client):
    resp = client.put(
        "/segments/seg1/leases",
        params={"captured_at": "2026-12-02T10:30:00+02:00"},
        content=lease_line("bench-1", "10.10.1.21"),
    )
    assert resp.status_code == 200
    assert resp.json()["captured_at_iso"] == "2026-12-02T08:30:00Z"


def test_import_with_bad_captured_at_rejected(client):
    for bad in ("2026-12-02 08:30:00", "not-a-time", "2026-12-02T08:30:00"):
        resp = client.put(
            "/segments/seg1/leases",
            params={"captured_at": bad},
            content=lease_line("bench-1", "10.10.1.21"),
        )
        assert resp.status_code == 400, bad
    # The last one lacked a UTC offset; nothing was imported at all.
    assert client.get("/segments/seg1").json()["imported"] is False


def test_import_without_captured_at_keeps_null(client):
    resp = client.put("/segments/seg1/leases", content=lease_line("bench-1", "10.10.1.21"))
    assert resp.status_code == 200
    assert resp.json()["captured_at"] is None
    assert client.get("/segments/seg1").json()["captured_at"] is None


# --------------------------------------------------------------------- #
# PCAP review endpoints
# --------------------------------------------------------------------- #

PCAP_MAC = "00:1b:3b:aa:01:41"
PCAP_IP = "10.10.1.41"
PCAP_SERVER = "10.10.1.1"


def install_pcap() -> bytes:
    """One retransmitted first-allocation handshake, ACK 10s ago, 1h lease."""
    base = time.time() - 10
    discover = bootp_message(xid=0xA1000001, mac=PCAP_MAC, msg_type=DISCOVER)
    request = bootp_message(
        xid=0xA1000001, mac=PCAP_MAC, msg_type=REQUEST,
        requested=PCAP_IP, server_id=PCAP_SERVER,
    )
    ack = bootp_message(
        xid=0xA1000001, mac=PCAP_MAC, msg_type=ACK,
        yiaddr=PCAP_IP, server_id=PCAP_SERVER, lease_time=3600,
    )
    frames = [
        (base, dhcp_client_frame(mac=PCAP_MAC, payload=discover)),
        (base + 1, dhcp_client_frame(mac=PCAP_MAC, payload=request)),
        (base + 2, dhcp_client_frame(mac=PCAP_MAC, payload=request)),  # retransmit
        (base + 3, dhcp_server_frame(mac=PCAP_MAC, payload=ack)),
    ]
    return pcap_file(frames)


def upload_review(client) -> dict:
    resp = client.post(
        "/segments/seg1/pcap",
        content=install_pcap(),
        headers={"Content-Type": "application/vnd.tcpdump.pcap"},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_pcap_upload_returns_review_id_and_report(client):
    report = upload_review(client)
    assert report["review_id"].startswith("")
    assert report["segment"] == "seg1"
    assert report["pcap"]["records"] == 4
    assert report["pcap"]["dhcp_messages"] == 4
    assert report["summary"]["confirmed"] == 1
    tx = report["transactions"][0]
    assert tx["client_mac"] == PCAP_MAC
    assert tx["assigned_ip"] == PCAP_IP
    assert tx["message_counts"]["request"] == 2  # retransmission merged
    # No snapshot imported yet -> verification explains itself.
    assert tx["verification"]["status"] == "not_verifiable"
    assert "no lease snapshot" in tx["verification"]["reason"]


def test_pcap_upload_rejects_invalid_input(client):
    assert client.post("/segments/seg1/pcap", content=b"").status_code == 400
    assert client.post("/segments/seg1/pcap", content=b"\x0a\x0d\x0d\x0a" + b"\x00" * 40).status_code == 400
    assert client.post("/segments/seg1/pcap", content=b"garbage").status_code == 400
    assert client.post("/segments/seg9/pcap", content=install_pcap()).status_code == 404


def test_pcap_upload_size_limit(client, settings, monkeypatch):
    monkeypatch.setattr(api, "SETTINGS", dataclasses.replace(settings, pcap_max_bytes=1024))
    resp = client.post("/segments/seg1/pcap", content=b"\xd4\xc3\xb2\xa1" + b"\x00" * 2000)
    assert resp.status_code == 413


def test_review_retrieval_and_listing(client):
    report = upload_review(client)
    review_id = report["review_id"]

    again = client.get(f"/pcap-reviews/{review_id}")
    assert again.status_code == 200
    assert again.json()["review_id"] == review_id
    assert again.headers["cache-control"] == "no-store"

    listing = client.get("/pcap-reviews").json()["reviews"]
    assert [item["review_id"] for item in listing] == [review_id]
    assert listing[0]["confirmed"] == 1

    assert client.get("/pcap-reviews", params={"segment": "seg1"}).json()["reviews"]
    assert client.get("/pcap-reviews", params={"segment": "seg2"}).json()["reviews"] == []
    assert client.get("/pcap-reviews", params={"segment": "seg9"}).status_code == 404

    assert client.get("/pcap-reviews/no-such-review").status_code == 404
    assert client.get("/pcap-reviews/..%2F..%2Fetc").status_code == 404


def test_review_reflects_current_snapshot(client):
    # Snapshot without capture time: verification impossible.
    client.put("/segments/seg1/leases", content=lease_line("install-41", PCAP_IP, mac=PCAP_MAC))
    report = upload_review(client)
    review_id = report["review_id"]
    verdict = report["transactions"][0]["verification"]
    assert verdict["status"] == "not_verifiable"
    assert "no capture time" in verdict["reason"]

    # Re-import with a capture time inside the lease window: next query matches.
    captured = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    client.put(
        "/segments/seg1/leases",
        params={"captured_at": captured},
        content=lease_line("install-41", PCAP_IP, mac=PCAP_MAC),
    )
    verdict = client.get(f"/pcap-reviews/{review_id}").json()["transactions"][0]["verification"]
    assert verdict["status"] == "match"

    # Re-import again with a different MAC for the IP: next query flips to mismatch.
    client.put(
        "/segments/seg1/leases",
        params={"captured_at": captured},
        content=lease_line("install-41", PCAP_IP, mac="00:1b:3b:aa:01:99"),
    )
    verdict = client.get(f"/pcap-reviews/{review_id}").json()["transactions"][0]["verification"]
    assert verdict["status"] == "mac_mismatch"


def test_review_uses_exactly_one_snapshot_per_query(client, monkeypatch):
    upload_review(client)
    review_id = client.get("/pcap-reviews").json()["reviews"][0]["review_id"]

    calls = 0
    original = api.STORE.load_segment

    def counting_load(segment):
        nonlocal calls
        calls += 1
        return original(segment)

    monkeypatch.setattr(api.STORE, "load_segment", counting_load)
    assert client.get(f"/pcap-reviews/{review_id}").status_code == 200
    assert calls == 1
