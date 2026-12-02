"""FastAPI ingestion service.

Accepts the **full** dnsmasq IPv4 lease file of each segment.  Each upload
is validated as a whole before anything is persisted; an invalid file is
rejected with HTTP 400 and the previous good snapshot for that segment
keeps serving.  The two segments are independent: importing seg1 never
touches seg2's snapshot file.
"""

from __future__ import annotations

import hashlib
import time

from fastapi import FastAPI, HTTPException, Request, Response

from .config import Settings, load_settings
from .leases import LeaseFileError, parse_lease_file
from .storage import LeaseStore, SegmentSnapshot

# Module-level singletons, initialised once per uvicorn worker.
SETTINGS: Settings = load_settings()
STORE = LeaseStore(SETTINGS.data_dir, tuple(SETTINGS.segments))

app = FastAPI(
    title="Dual-segment dnsmasq lease ingestion API",
    version="1.0.0",
    description="Receives full dnsmasq IPv4 lease files for two DHCP segments "
    "and feeds an authoritative DNS view.",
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
        "source_sha256": snapshot.source_sha256,
        "leases": len(snapshot.leases),
        "active_leases": len(active),
        "expired_leases": len(snapshot.leases) - len(active),
        "sample": [lease.to_dict() for lease in snapshot.leases[:5]],
    }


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
async def replace_segment_leases(segment: str, request: Request) -> dict[str, object]:
    """Replace one segment's full lease file.

    The body is the raw dnsmasq lease file (``text/plain``).  Validation is
    all-or-nothing: on any error the previous snapshot of this segment is
    retained and nothing is written.
    """
    if segment not in SETTINGS.segments:
        raise HTTPException(status_code=404, detail=f"unknown segment {segment!r}")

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
