"""FastAPI ingestion service.

Accepts the **full** dnsmasq IPv4 lease file of each segment.  Each upload
is validated as a whole before anything is persisted; an invalid file is
rejected with HTTP 400 and the previous good snapshot for that segment
keeps serving.  The two segments are independent: importing seg1 never
touches seg2's snapshot file.  Imports may carry the UTC capture time of
the snapshot (``?captured_at=``), which later lease verifications rely on.

The service also accepts classic Ethernet PCAP captures of DHCPv4 first
address selection per segment.  Each upload is parsed, archived under a
review id, and can be re-examined at any time; the lease verification in
the report is recomputed against the segment's current snapshot on every
query, so a re-imported snapshot is picked up by the next lookup.
"""

from __future__ import annotations

import hashlib
import secrets
import time
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException, Request, Response

from .config import Settings, load_settings
from .leases import LeaseFileError, parse_lease_file
from .pcap import PcapError, parse_pcap
from .review import analyze, build_report, iso_utc
from .storage import LeaseStore, ReviewStore, SegmentSnapshot

# Module-level singletons, initialised once per uvicorn worker.
SETTINGS: Settings = load_settings()
STORE = LeaseStore(SETTINGS.data_dir, tuple(SETTINGS.segments))
REVIEW_STORE = ReviewStore(SETTINGS.data_dir)

app = FastAPI(
    title="Dual-segment dnsmasq lease ingestion API",
    version="1.1.0",
    description="Receives full dnsmasq IPv4 lease files for two DHCP segments, "
    "feeds an authoritative DNS view, and reviews DHCPv4 first-allocation "
    "PCAP captures against the imported lease snapshots.",
)


def _snapshot_status(segment: str, now: float) -> dict[str, object]:
    snapshot = STORE.load_segment(segment)
    if snapshot is None:
        return {
            "segment": segment,
            "cidr": str(SETTINGS.segments[segment]),
            "imported": False,
            "leases": 0,
            "active_leases": 0,
        }
    active = [lease for lease in snapshot.leases if lease.is_active(now)]
    return {
        "segment": segment,
        "cidr": str(SETTINGS.segments[segment]),
        "imported": True,
        "updated_at": snapshot.updated_at,
        "captured_at": snapshot.captured_at,
        "captured_at_iso": iso_utc(snapshot.captured_at),
        "source_sha256": snapshot.source_sha256,
        "leases": len(snapshot.leases),
        "active_leases": len(active),
        "expired_leases": len(snapshot.leases) - len(active),
        "sample": [lease.to_dict() for lease in snapshot.leases[:5]],
    }


def _parse_captured_at(raw: str) -> float:
    """Parse the optional UTC capture time of a lease snapshot upload."""
    try:
        moment = datetime.fromisoformat(raw.strip())
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=f"invalid captured_at {raw!r}: expected ISO 8601, e.g. 2026-12-02T08:30:00Z",
        ) from exc
    if moment.tzinfo is None:
        raise HTTPException(
            status_code=400,
            detail="captured_at must carry a UTC offset (use a trailing 'Z' for UTC)",
        )
    return moment.astimezone(timezone.utc).timestamp()


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/segments")
def list_segments() -> dict[str, object]:
    now = time.time()
    return {
        "domain": SETTINGS.domain,
        "ttl_max": SETTINGS.ttl_max,
        "segments": [_snapshot_status(segment, now) for segment in SETTINGS.segments],
    }


@app.get("/segments/{segment}")
def get_segment(segment: str) -> dict[str, object]:
    if segment not in SETTINGS.segments:
        raise HTTPException(status_code=404, detail=f"unknown segment {segment!r}")
    return _snapshot_status(segment, time.time())


@app.put("/segments/{segment}/leases", status_code=200)
async def replace_segment_leases(
    segment: str, request: Request, captured_at: str | None = None
) -> dict[str, object]:
    """Replace one segment's full lease file.

    The body is the raw dnsmasq lease file (``text/plain``).  Validation is
    all-or-nothing: on any error the previous snapshot of this segment is
    retained and nothing is written.  ``?captured_at=`` optionally records
    the UTC moment the snapshot was collected on the segment (ISO 8601 with
    offset, e.g. ``2026-12-02T08:30:00Z``); lease verifications need it.
    """
    if segment not in SETTINGS.segments:
        raise HTTPException(status_code=404, detail=f"unknown segment {segment!r}")

    captured_epoch = _parse_captured_at(captured_at) if captured_at is not None else None

    raw = await request.body()
    if not raw:
        raise HTTPException(status_code=400, detail="empty lease file")
    try:
        content = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=400, detail=f"lease file is not valid UTF-8: {exc}") from exc

    digest = hashlib.sha256(raw).hexdigest()
    try:
        leases = parse_lease_file(content, SETTINGS, segment)
    except LeaseFileError as exc:
        # Keep the previous snapshot untouched; report exactly why this one failed.
        raise HTTPException(status_code=400, detail=f"invalid lease file: {exc}") from exc

    now = time.time()
    snapshot = SegmentSnapshot(
        segment=segment,
        leases=leases,
        updated_at=now,
        source_sha256=digest,
        captured_at=captured_epoch,
    )
    STORE.save_snapshot(snapshot)  # atomic rename; DNS hot-reloads on its next poll

    active = [lease for lease in leases if lease.is_active(now)]
    return {
        "status": "accepted",
        "segment": segment,
        "cidr": str(SETTINGS.segments[segment]),
        "source_sha256": digest,
        "accepted_leases": len(leases),
        "active_leases": len(active),
        "with_hostname": sum(1 for lease in leases if lease.has_name),
        "updated_at": now,
        "captured_at": captured_epoch,
        "captured_at_iso": iso_utc(captured_epoch),
    }


@app.get("/segments/{segment}/leases")
def read_segment_leases(segment: str, response: Response) -> dict[str, object]:
    if segment not in SETTINGS.segments:
        raise HTTPException(status_code=404, detail=f"unknown segment {segment!r}")
    snapshot = STORE.load_segment(segment)
    response.headers["Cache-Control"] = "no-store"
    if snapshot is None:
        return {"segment": segment, "imported": False, "leases": []}
    now = time.time()
    return {
        "segment": segment,
        "imported": True,
        "updated_at": snapshot.updated_at,
        "captured_at": snapshot.captured_at,
        "captured_at_iso": iso_utc(snapshot.captured_at),
        "source_sha256": snapshot.source_sha256,
        "leases": [
            {
                **lease.to_dict(),
                "remaining_seconds": lease.remaining(now),
                "active": lease.is_active(now),
            }
            for lease in snapshot.leases
        ],
    }


def _new_review_id(segment: str, digest: str) -> str:
    """Sortable, collision-safe review id: UTC time + segment + digest + random."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{segment}-{digest[:8]}{secrets.token_hex(2)}"


@app.post("/segments/{segment}/pcap", status_code=201)
async def upload_segment_pcap(segment: str, request: Request) -> dict[str, object]:
    """Upload a classic Ethernet PCAP of DHCPv4 first address selection.

    The capture is parsed immediately; every first-allocation transaction is
    classified as ``confirmed`` or ``pending`` (retransmissions merged), the
    record is archived under the returned ``review_id``, and the report --
    including lease verification against the segment's current snapshot --
    is returned.  The same report stays available at
    ``GET /pcap-reviews/{review_id}``.
    """
    if segment not in SETTINGS.segments:
        raise HTTPException(status_code=404, detail=f"unknown segment {segment!r}")

    raw = await request.body()
    if not raw:
        raise HTTPException(status_code=400, detail="empty capture file")
    if len(raw) > SETTINGS.pcap_max_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"capture exceeds the {SETTINGS.pcap_max_bytes}-byte limit",
        )

    digest = hashlib.sha256(raw).hexdigest()
    try:
        messages, stats = parse_pcap(raw)
    except PcapError as exc:
        raise HTTPException(status_code=400, detail=f"invalid capture: {exc}") from exc

    transactions, ignored = analyze(messages)
    record = {
        "version": 1,
        "review_id": _new_review_id(segment, digest),
        "segment": segment,
        "uploaded_at": time.time(),
        "source_sha256": digest,
        "pcap_stats": {**stats.to_dict(), "ignored_messages": ignored},
        "summary": {
            "confirmed": sum(1 for tx in transactions if tx["status"] == "confirmed"),
            "pending": sum(1 for tx in transactions if tx["status"] == "pending"),
        },
        "transactions": transactions,
    }
    REVIEW_STORE.save(record)
    return build_report(record, STORE.load_segment(segment))


@app.get("/pcap-reviews")
def list_pcap_reviews(segment: str | None = None) -> dict[str, object]:
    """List archived PCAP reviews, optionally restricted to one segment."""
    if segment is not None and segment not in SETTINGS.segments:
        raise HTTPException(status_code=404, detail=f"unknown segment {segment!r}")
    return {"reviews": REVIEW_STORE.list(segment)}


@app.get("/pcap-reviews/{review_id}")
def get_pcap_review(review_id: str, response: Response) -> dict[str, object]:
    """Re-examine an archived review.

    Lease verification is recomputed against the segment's **current**
    snapshot on every call, using exactly one snapshot object per call: a
    re-import never blocks the query, and once an import succeeds the next
    query is verified against the new snapshot.
    """
    record = REVIEW_STORE.load(review_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"unknown review {review_id!r}")
    response.headers["Cache-Control"] = "no-store"
    snapshot = STORE.load_segment(str(record["segment"]))
    return build_report(record, snapshot)
