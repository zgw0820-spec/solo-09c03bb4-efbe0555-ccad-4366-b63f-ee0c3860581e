from __future__ import annotations

import ipaddress

from app.leases import Lease
from app.pcap import ACK, DISCOVER, NAK, OFFER, REQUEST, DhcpMessage
from app.review import analyze, build_report, verify_transactions
from app.storage import SegmentSnapshot

MAC = "00:1b:3b:aa:01:41"
SERVER = "10.10.1.1"
T0 = 1_700_000_000.0


def msg(msg_type, *, ts=T0, xid=0xAA01, mac=MAC, yiaddr="0.0.0.0",
        requested=None, server_id=None, lease_time=None, ciaddr="0.0.0.0"):
    return DhcpMessage(
        ts=ts, xid=xid, chaddr=mac, msg_type=msg_type, ciaddr=ciaddr,
        yiaddr=yiaddr, requested_ip=requested, server_id=server_id,
        lease_time=lease_time,
    )


def selecting_request(**kw):
    kw.setdefault("requested", "10.10.1.41")
    kw.setdefault("server_id", SERVER)
    return msg(REQUEST, **kw)


def matching_ack(**kw):
    kw.setdefault("yiaddr", "10.10.1.41")
    kw.setdefault("server_id", SERVER)
    kw.setdefault("lease_time", 3600)
    return msg(ACK, **kw)


def make_snapshot(leases, captured_at=T0 + 10):
    return SegmentSnapshot(
        segment="seg1",
        leases=leases,
        updated_at=T0 + 20,
        source_sha256="ab" * 32,
        captured_at=captured_at,
    )


def lease(ip, mac, expiry):
    return Lease(
        expiry=expiry, mac=mac, ip=ipaddress.ip_address(ip),
        hostname="host", client_id=None, raw_line="",
    )


class TestAnalyze:
    def test_confirmed_full_handshake(self):
        transactions, ignored = analyze([
            msg(DISCOVER, ts=T0),
            msg(OFFER, ts=T0 + 0.1, yiaddr="10.10.1.41", server_id=SERVER),
            selecting_request(ts=T0 + 0.2),
            matching_ack(ts=T0 + 0.3),
        ])
        assert ignored == {}
        assert len(transactions) == 1
        tx = transactions[0]
        assert tx["status"] == "confirmed"
        assert tx["assigned_ip"] == "10.10.1.41"
        assert tx["lease_time_seconds"] == 3600
        assert tx["lease_window"]["start"] == T0 + 0.3
        assert tx["lease_window"]["end"] == T0 + 0.3 + 3600
        assert tx["message_counts"] == {
            "discover": 1, "offer": 1, "request": 1, "ack": 1, "nak": 0,
        }

    def test_retransmissions_merge_into_one_transaction(self):
        transactions, _ = analyze([
            msg(DISCOVER, ts=T0),
            msg(DISCOVER, ts=T0 + 1),  # retransmit
            selecting_request(ts=T0 + 2),
            selecting_request(ts=T0 + 3),  # retransmit
            matching_ack(ts=T0 + 4),
            matching_ack(ts=T0 + 5),  # retransmit
        ])
        assert len(transactions) == 1
        tx = transactions[0]
        assert tx["status"] == "confirmed"
        assert tx["message_counts"]["discover"] == 2
        assert tx["message_counts"]["request"] == 2
        assert tx["message_counts"]["ack"] == 2

    def test_request_without_ack_is_pending(self):
        transactions, _ = analyze([msg(DISCOVER), selecting_request(ts=T0 + 1)])
        assert transactions[0]["status"] == "pending"
        assert "no ACK" in transactions[0]["detail"]

    def test_orphan_ack_is_pending(self):
        transactions, _ = analyze([matching_ack()])
        tx = transactions[0]
        assert tx["status"] == "pending"
        assert "without its REQUEST" in tx["detail"]
        assert "verification" not in tx or tx["verification"] is None

    def test_discover_only_is_pending(self):
        transactions, _ = analyze([msg(DISCOVER)])
        assert transactions[0]["status"] == "pending"
        assert "no SELECTING REQUEST" in transactions[0]["detail"]

    def test_ack_with_different_address_is_pending(self):
        transactions, _ = analyze([
            selecting_request(),
            matching_ack(yiaddr="10.10.1.99"),  # server assigned something else
        ])
        tx = transactions[0]
        assert tx["status"] == "pending"
        assert "different address" in tx["detail"]

    def test_ack_with_different_server_id_is_pending(self):
        transactions, _ = analyze([
            selecting_request(),
            matching_ack(server_id="10.10.1.254"),
        ])
        tx = transactions[0]
        assert tx["status"] == "pending"
        assert "server identifier" in tx["detail"]

    def test_nak_is_pending(self):
        transactions, _ = analyze([
            selecting_request(),
            msg(NAK, ts=T0 + 1, server_id=SERVER),
        ])
        tx = transactions[0]
        assert tx["status"] == "pending"
        assert "NAK" in tx["detail"]

    def test_different_xid_forms_separate_transactions(self):
        transactions, _ = analyze([
            selecting_request(xid=1),
            selecting_request(xid=2),
            matching_ack(xid=2),
        ])
        by_xid = {tx["xid"]: tx for tx in transactions}
        assert by_xid[1]["status"] == "pending"
        assert by_xid[2]["status"] == "confirmed"

    def test_non_selecting_messages_are_ignored(self):
        renewing = msg(REQUEST, ciaddr="10.10.1.41")  # renewal: no opt 50/54
        reboot = msg(REQUEST, requested="10.10.1.41")  # init-reboot: no opt 54
        release = msg(7, ciaddr="10.10.1.41")
        inform = msg(8, ciaddr="10.10.1.41")
        decline = msg(4, server_id=SERVER, requested="10.10.1.41")
        transactions, ignored = analyze([renewing, reboot, release, inform, decline])
        assert transactions == []
        assert ignored == {
            "request_not_selecting": 2, "release": 1, "inform": 1, "decline": 1,
        }


class TestVerify:
    def confirmed_tx(self, **overrides):
        transactions, _ = analyze([selecting_request(), matching_ack(ts=T0 + 1)])
        tx = transactions[0]
        assert tx["status"] == "confirmed"
        for key, value in overrides.items():
            tx[key] = value
        return tx

    def verdict(self, tx, snapshot):
        verify_transactions([tx], snapshot)
        return tx["verification"]

    def test_match(self):
        snapshot = make_snapshot([lease("10.10.1.41", MAC, expiry=int(T0 + 3600))])
        verdict = self.verdict(self.confirmed_tx(), snapshot)
        assert verdict["status"] == "match"
        assert verdict["lease"]["ip"] == "10.10.1.41"
        assert verdict["snapshot_captured_at"] == T0 + 10

    def test_missing_lease(self):
        snapshot = make_snapshot([lease("10.10.1.99", MAC, expiry=int(T0 + 3600))])
        verdict = self.verdict(self.confirmed_tx(), snapshot)
        assert verdict["status"] == "missing_lease"
        assert verdict["lease"] is None

    def test_mac_mismatch(self):
        snapshot = make_snapshot(
            [lease("10.10.1.41", "00:1b:3b:aa:01:99", expiry=int(T0 + 3600))]
        )
        verdict = self.verdict(self.confirmed_tx(), snapshot)
        assert verdict["status"] == "mac_mismatch"
        assert verdict["lease"]["mac"] == "00:1b:3b:aa:01:99"

    def test_lease_expired_at_capture_time_counts_as_missing(self):
        # Lease exists in the file but was already expired at capture time.
        snapshot = make_snapshot([lease("10.10.1.41", MAC, expiry=int(T0 + 5))])
        verdict = self.verdict(self.confirmed_tx(), snapshot)
        assert verdict["status"] == "missing_lease"

    def test_static_lease_never_expires(self):
        snapshot = make_snapshot([lease("10.10.1.41", MAC, expiry=0)])
        verdict = self.verdict(self.confirmed_tx(), snapshot)
        assert verdict["status"] == "match"

    def test_no_snapshot_imported(self):
        verdict = self.verdict(self.confirmed_tx(), None)
        assert verdict["status"] == "not_verifiable"
        assert "no lease snapshot" in verdict["reason"]

    def test_snapshot_without_capture_time(self):
        verdict = self.verdict(self.confirmed_tx(), make_snapshot([], captured_at=None))
        assert verdict["status"] == "not_verifiable"
        assert "no capture time" in verdict["reason"]

    def test_capture_time_outside_lease_window(self):
        snapshot = make_snapshot([], captured_at=T0 + 7200)  # after lease end
        verdict = self.verdict(self.confirmed_tx(), snapshot)
        assert verdict["status"] == "not_verifiable"
        assert "outside the lease window" in verdict["reason"]
        assert verdict["snapshot_captured_at"] == T0 + 7200

    def test_ack_without_lease_time_option(self):
        transactions, _ = analyze([
            selecting_request(),
            matching_ack(ts=T0 + 1, lease_time=None),
        ])
        tx = transactions[0]
        assert tx["status"] == "confirmed"
        assert tx["lease_window"]["end"] is None
        verdict = self.verdict(tx, make_snapshot([]))
        assert verdict["status"] == "not_verifiable"
        assert "no lease-time option" in verdict["reason"]

    def test_pending_transactions_are_not_verified(self):
        transactions, _ = analyze([selecting_request()])
        verify_transactions(transactions, make_snapshot([]))
        assert transactions[0]["verification"] is None


class TestBuildReport:
    def test_report_shape_and_summary(self):
        transactions, ignored = analyze([
            selecting_request(), matching_ack(ts=T0 + 1),
            selecting_request(xid=0xAA02, mac="00:1b:3b:aa:01:42"),
        ])
        record = {
            "review_id": "20261202T000000Z-seg1-deadbeef00",
            "segment": "seg1",
            "uploaded_at": T0,
            "source_sha256": "cd" * 32,
            "pcap_stats": {"records": 3, "ignored_messages": ignored},
            "summary": {"confirmed": 1, "pending": 1},
            "transactions": transactions,
        }
        snapshot = make_snapshot([lease("10.10.1.41", MAC, expiry=int(T0 + 3600))])
        report = build_report(record, snapshot)
        assert report["review_id"] == record["review_id"]
        assert report["summary"]["confirmed"] == 1
        assert report["summary"]["pending"] == 1
        assert report["summary"]["verification"] == {
            "match": 1, "missing_lease": 0, "mac_mismatch": 0, "not_verifiable": 0,
        }
        assert report["snapshot"]["imported"] is True
        assert report["snapshot"]["captured_at"] == T0 + 10
        # The archived record itself must stay free of verification results.
        assert "verification" not in record["transactions"][0]

    def test_report_without_snapshot(self):
        record = {
            "review_id": "r", "segment": "seg1", "uploaded_at": T0,
            "source_sha256": "cd" * 32, "pcap_stats": {},
            "summary": {"confirmed": 0, "pending": 0}, "transactions": [],
        }
        report = build_report(record, None)
        assert report["snapshot"] == {"imported": False}
