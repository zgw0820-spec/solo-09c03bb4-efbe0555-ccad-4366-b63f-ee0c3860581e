"""DHCPv4 first-allocation review: transaction assembly and lease verification.

Only the first address-selection exchange is considered: a REQUEST in the
SELECTING state (carries both option 50 requested IP and option 54 server
identifier) followed by the server's ACK.  Renewals, init-reboots, releases
and informs are counted as ignored evidence.

An allocation is **confirmed** only when an ACK exists whose client MAC,
transaction id and server identifier all match the REQUEST's, and whose
assigned address (yiaddr) is exactly the requested address.  Retransmissions
(same client MAC + xid) are merged into one transaction.  Anything with
incomplete evidence is reported as **pending**.

Verification compares each confirmed allocation against the lease snapshot of
the segment: when the snapshot was captured inside the lease window granted
by the ACK, the lease active at that capture time decides between ``match``,
``missing_lease`` and ``mac_mismatch``; otherwise the reason verification is
impossible is stated.  A whole report is verified against exactly one
snapshot object, so a concurrent re-import can never mix views inside one
answer.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from .pcap import (
    ACK,
    DECLINE,
    DISCOVER,
    INFORM,
    NAK,
    OFFER,
    RELEASE,
    REQUEST,
    DhcpMessage,
)
from .storage import SegmentSnapshot


def iso_utc(ts: float | None) -> str | None:
    """Format epoch seconds as an ISO 8601 UTC string (``...Z``)."""
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass
class _Transaction:
    """All first-allocation messages sharing (client MAC, xid)."""

    mac: str
    xid: int
    discovers: list[DhcpMessage] = field(default_factory=list)
    offers: list[DhcpMessage] = field(default_factory=list)
    requests: list[DhcpMessage] = field(default_factory=list)  # SELECTING only
    acks: list[DhcpMessage] = field(default_factory=list)
    naks: list[DhcpMessage] = field(default_factory=list)

    @property
    def first_ts(self) -> float:
        all_msgs = self.discovers + self.offers + self.requests + self.acks + self.naks
        return min(msg.ts for msg in all_msgs)


def analyze(messages: list[DhcpMessage]) -> tuple[list[dict], dict[str, int]]:
    """Group DHCP messages into transactions and classify each one.

    Returns ``(transactions, ignored)``: the JSON-ready transaction list and
    a counter of messages that do not belong to first address selection.
    """
    transactions: dict[tuple[str, int], _Transaction] = {}
    ignored: dict[str, int] = {}

    def _ignore(kind: str) -> None:
        ignored[kind] = ignored.get(kind, 0) + 1

    for msg in sorted(messages, key=lambda m: m.ts):
        if msg.msg_type == REQUEST and not (msg.requested_ip and msg.server_id):
            # Renewal (ciaddr set / no option 54), init-reboot or inform-style
            # traffic: not part of first address selection.
            _ignore("request_not_selecting")
            continue
        if msg.msg_type == DECLINE:
            _ignore("decline")
            continue
        if msg.msg_type == RELEASE:
            _ignore("release")
            continue
        if msg.msg_type == INFORM:
            _ignore("inform")
            continue
        if msg.msg_type not in (DISCOVER, OFFER, REQUEST, ACK, NAK):
            _ignore("unknown_type")
            continue

        key = (msg.chaddr, msg.xid)
        tx = transactions.get(key)
        if tx is None:
            tx = transactions[key] = _Transaction(mac=msg.chaddr, xid=msg.xid)
        if msg.msg_type == DISCOVER:
            tx.discovers.append(msg)
        elif msg.msg_type == OFFER:
            tx.offers.append(msg)
        elif msg.msg_type == REQUEST:
            tx.requests.append(msg)
        elif msg.msg_type == ACK:
            tx.acks.append(msg)
        else:
            tx.naks.append(msg)

    result = [
        _classify(tx)
        for tx in sorted(transactions.values(), key=lambda t: (t.first_ts, t.xid))
    ]
    return result, ignored


def _classify(tx: _Transaction) -> dict:
    """Decide confirmed/pending for one transaction and render it as a dict."""
    request = tx.requests[0] if tx.requests else None
    matching_ack = None
    if request is not None:
        for ack in tx.acks:
            if ack.server_id == request.server_id and ack.yiaddr == request.requested_ip:
                matching_ack = ack
                break

    if request is not None and matching_ack is not None:
        status, detail = "confirmed", None
    elif request is None:
        status = "pending"
        if tx.acks:
            detail = "ACK captured without its REQUEST (capture may have started mid-exchange)"
        elif tx.naks:
            detail = "NAK captured without its REQUEST"
        else:
            detail = "no SELECTING REQUEST captured (only DISCOVER/OFFER evidence)"
    elif tx.naks and not tx.acks:
        status, detail = "pending", "server answered the REQUEST with a NAK"
    elif not tx.acks:
        status, detail = "pending", "no ACK captured for the SELECTING REQUEST"
    else:
        ack = tx.acks[0]
        status = "pending"
        if ack.server_id != request.server_id:
            detail = "ACK server identifier does not match the REQUEST"
        else:
            detail = "ACK assigned a different address than requested"

    assigned_ip = matching_ack.yiaddr if matching_ack else None
    lease_time = matching_ack.lease_time if matching_ack else None
    lease_window = None
    if matching_ack is not None:
        window_end = matching_ack.ts + lease_time if lease_time is not None else None
        lease_window = {
            "start": matching_ack.ts,
            "end": window_end,
            "start_iso": iso_utc(matching_ack.ts),
            "end_iso": iso_utc(window_end),
        }

    first_ack = matching_ack or (tx.acks[0] if tx.acks else None)
    return {
        "xid": tx.xid,
        "xid_hex": f"0x{tx.xid:08x}",
        "client_mac": tx.mac,
        "status": status,
        "detail": detail,
        "requested_ip": request.requested_ip if request else None,
        "server_id": (request.server_id if request else None)
        or (tx.acks[0].server_id if tx.acks else None),
        "assigned_ip": assigned_ip,
        "lease_time_seconds": lease_time,
        "lease_window": lease_window,
        "message_counts": {
            "discover": len(tx.discovers),
            "offer": len(tx.offers),
            "request": len(tx.requests),
            "ack": len(tx.acks),
            "nak": len(tx.naks),
        },
        "first_request_at": request.ts if request else None,
        "first_request_at_iso": iso_utc(request.ts) if request else None,
        "first_ack_at": first_ack.ts if first_ack else None,
        "first_ack_at_iso": iso_utc(first_ack.ts) if first_ack else None,
    }


def verify_transactions(
    transactions: list[dict], snapshot: SegmentSnapshot | None
) -> None:
    """Fill ``verification`` on every transaction, in place.

    The caller passes exactly one snapshot object; the whole batch is judged
    against that single view, so a re-import landing mid-request can never
    produce a mixed answer.
    """
    for tx in transactions:
        if tx["status"] != "confirmed":
            tx["verification"] = None
            continue
        tx["verification"] = _verify_one(tx, snapshot)


def _verify_one(tx: dict, snapshot: SegmentSnapshot | None) -> dict:
    def not_verifiable(reason: str, captured_at: float | None = None) -> dict:
        return {
            "status": "not_verifiable",
            "reason": reason,
            "snapshot_captured_at": captured_at,
            "snapshot_captured_at_iso": iso_utc(captured_at),
            "lease": None,
        }

    if snapshot is None:
        return not_verifiable("no lease snapshot has been imported for this segment yet")
    captured_at = snapshot.captured_at
    if captured_at is None:
        return not_verifiable(
            "current snapshot has no capture time; re-import the leases with "
            "the captured_at parameter"
        )
    window = tx["lease_window"]
    if window is None or window["end"] is None:
        return not_verifiable(
            "the ACK carried no lease-time option, so the granted lease window is unknown",
            captured_at,
        )
    if not (window["start"] <= captured_at <= window["end"]):
        return not_verifiable(
            "snapshot capture time is outside the lease window granted by the ACK",
            captured_at,
        )

    lease = next(
        (
            lease
            for lease in snapshot.leases
            if str(lease.ip) == tx["assigned_ip"] and lease.is_active(captured_at)
        ),
        None,
    )
    base = {
        "snapshot_captured_at": captured_at,
        "snapshot_captured_at_iso": iso_utc(captured_at),
    }
    if lease is None:
        return {
            "status": "missing_lease",
            "reason": "no active lease for the assigned IP at capture time",
            **base,
            "lease": None,
        }
    if lease.mac != tx["client_mac"]:
        return {
            "status": "mac_mismatch",
            "reason": "lease for the assigned IP names a different MAC at capture time",
            **base,
            "lease": lease.to_dict(),
        }
    return {"status": "match", "reason": None, **base, "lease": lease.to_dict()}


def snapshot_brief(snapshot: SegmentSnapshot | None) -> dict:
    """Describe the snapshot a report was verified against."""
    if snapshot is None:
        return {"imported": False}
    return {
        "imported": True,
        "updated_at": snapshot.updated_at,
        "captured_at": snapshot.captured_at,
        "captured_at_iso": iso_utc(snapshot.captured_at),
        "source_sha256": snapshot.source_sha256,
        "leases": len(snapshot.leases),
    }


def build_report(record: dict, snapshot: SegmentSnapshot | None) -> dict:
    """Render a stored review record against the given (single) snapshot."""
    transactions = [dict(tx) for tx in record["transactions"]]
    verify_transactions(transactions, snapshot)

    verification_counts = {"match": 0, "missing_lease": 0, "mac_mismatch": 0, "not_verifiable": 0}
    for tx in transactions:
        verdict = tx.get("verification")
        if verdict:
            verification_counts[verdict["status"]] += 1

    return {
        "review_id": record["review_id"],
        "segment": record["segment"],
        "uploaded_at": record["uploaded_at"],
        "uploaded_at_iso": iso_utc(record["uploaded_at"]),
        "source_sha256": record["source_sha256"],
        "pcap": record["pcap_stats"],
        "snapshot": snapshot_brief(snapshot),
        "summary": {
            "confirmed": sum(1 for tx in transactions if tx["status"] == "confirmed"),
            "pending": sum(1 for tx in transactions if tx["status"] == "pending"),
            "verification": verification_counts,
        },
        "transactions": transactions,
    }
