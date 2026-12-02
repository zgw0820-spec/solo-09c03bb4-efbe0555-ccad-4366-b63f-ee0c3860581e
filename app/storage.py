"""Persistent, per-segment lease snapshots on a shared volume.

The API process writes validated snapshots here; the UDP DNS server process
(separate container) polls the same directory and hot-reloads changes.
Writes are atomic (temp file + fsync + rename) so the DNS server can never
observe a half-written file, and one segment's file can never overwrite the
other's.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from .leases import Lease

SNAPSHOT_VERSION = 1


@dataclass
class SegmentSnapshot:
    """Everything persisted for one DHCP segment.

    ``captured_at`` is the UTC moment the uploaded lease file was collected
    on the segment (epoch seconds); ``None`` for uploads that did not carry
    one.  ``updated_at`` remains the moment this service accepted the import
    -- the two differ when a snapshot is imported late.
    """

    segment: str
    leases: list[Lease]
    updated_at: float = 0.0
    source_sha256: str = ""
    captured_at: float | None = None
    version: int = SNAPSHOT_VERSION

    def to_json(self) -> str:
        payload = {
            "version": self.version,
            "segment": self.segment,
            "updated_at": self.updated_at,
            "captured_at": self.captured_at,
            "source_sha256": self.source_sha256,
            "leases": [lease.to_dict() for lease in self.leases],
        }
        return json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True)

    @classmethod
    def from_json(cls, segment: str, text: str) -> "SegmentSnapshot":
        payload = json.loads(text)
        if not isinstance(payload, dict) or payload.get("version") != SNAPSHOT_VERSION:
            raise ValueError(f"unsupported snapshot version in segment {segment}")
        if payload.get("segment") != segment:
            raise ValueError(f"snapshot segment mismatch: {payload.get('segment')!r} != {segment!r}")
        leases = [
            Lease(
                expiry=int(item["expiry"]),
                mac=str(item["mac"]),
                ip=ipaddress.ip_address(item["ip"]),
                hostname=item["hostname"],
                client_id=item["client_id"],
                raw_line="",
            )
            for item in payload["leases"]
        ]
        captured_at = payload.get("captured_at")  # absent in pre-capture-time files
        return cls(
            segment=segment,
            leases=leases,
            updated_at=float(payload["updated_at"]),
            source_sha256=str(payload.get("source_sha256", "")),
            captured_at=None if captured_at is None else float(captured_at),
            version=SNAPSHOT_VERSION,
        )


class LeaseStore:
    """File-backed store with one snapshot file per segment."""

    def __init__(self, data_dir: str, segments: tuple[str, ...]) -> None:
        self._dir = Path(data_dir)
        self._segments = tuple(segments)
        self._dir.mkdir(parents=True, exist_ok=True)
        self._cache: dict[str, tuple[float, SegmentSnapshot]] = {}
        self._missing: dict[str, float] = {}

    @property
    def directory(self) -> Path:
        return self._dir

    def path_for(self, segment: str) -> Path:
        if segment not in self._segments:
            raise KeyError(f"unknown segment {segment!r}")
        return self._dir / f"leases-{segment}.json"

    def save_snapshot(self, snapshot: SegmentSnapshot) -> None:
        """Atomically replace one segment's snapshot without touching the other."""
        target = self.path_for(snapshot.segment)
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{target.name}.", suffix=".tmp", dir=str(self._dir)
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(snapshot.to_json())
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, target)
            self._cache[snapshot.segment] = (target.stat().st_mtime, snapshot)
            self._missing.pop(snapshot.segment, None)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except FileNotFoundError:
                pass
            raise

    def load_segment(self, segment: str) -> SegmentSnapshot | None:
        """Return the current snapshot, reloading from disk when it changed."""
        path = self.path_for(segment)
        try:
            mtime = path.stat().st_mtime
        except FileNotFoundError:
            self._cache.pop(segment, None)
            self._missing[segment] = time.time()
            return None

        cached = self._cache.get(segment)
        if cached is not None and cached[0] == mtime:
            return cached[1]

        snapshot = SegmentSnapshot.from_json(segment, path.read_text(encoding="utf-8"))
        self._cache[segment] = (mtime, snapshot)
        return snapshot

    def load_all(self) -> dict[str, SegmentSnapshot]:
        result: dict[str, SegmentSnapshot] = {}
        for segment in self._segments:
            snapshot = self.load_segment(segment)
            if snapshot is not None:
                result[segment] = snapshot
        return result


_REVIEW_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{3,127}$")


class ReviewStore:
    """File-backed archive of PCAP review records, one JSON file per review.

    Records are written atomically (temp file + fsync + rename) into a
    ``pcap-reviews`` subdirectory of the shared data volume, so reviews stay
    retrievable across restarts and never mix with the lease snapshots.
    """

    def __init__(self, data_dir: str) -> None:
        self._dir = Path(data_dir) / "pcap-reviews"
        self._dir.mkdir(parents=True, exist_ok=True)

    @property
    def directory(self) -> Path:
        return self._dir

    def _path_for(self, review_id: str) -> Path:
        if not _REVIEW_ID_RE.match(review_id):
            raise KeyError(f"invalid review id {review_id!r}")
        return self._dir / f"{review_id}.json"

    def save(self, record: dict) -> None:
        target = self._path_for(str(record["review_id"]))
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{target.name}.", suffix=".tmp", dir=str(self._dir)
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False, indent=2, sort_keys=True))
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, target)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except FileNotFoundError:
                pass
            raise

    def load(self, review_id: str) -> dict | None:
        try:
            path = self._path_for(review_id)
        except KeyError:
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None

    def list(self, segment: str | None = None) -> list[dict]:
        """Summaries of all archived reviews, oldest first."""
        summaries: list[dict] = []
        for path in sorted(self._dir.glob("*.json")):
            try:
                record = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue  # a corrupt file must not break listing
            if segment is not None and record.get("segment") != segment:
                continue
            summary = record.get("summary") or {}
            summaries.append(
                {
                    "review_id": record.get("review_id"),
                    "segment": record.get("segment"),
                    "uploaded_at": record.get("uploaded_at"),
                    "source_sha256": record.get("source_sha256"),
                    "confirmed": summary.get("confirmed", 0),
                    "pending": summary.get("pending", 0),
                }
            )
        summaries.sort(key=lambda item: (item["uploaded_at"] or 0, item["review_id"] or ""))
        return summaries
