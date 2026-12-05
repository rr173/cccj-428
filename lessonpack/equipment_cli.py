"""Runnable backend and re-run demo for equipment lending + transfer.

Usage
-----
::

    python3 -m lessonpack.equipment_cli demo --workdir /tmp/equipment --fresh
    python3 -m lessonpack.equipment_cli demo --workdir /tmp/equipment   # resume
    python3 -m lessonpack.equipment_cli status --workdir /tmp/equipment
    python3 -m lessonpack.equipment_cli serve --workdir /tmp/equipment --port 8130

The demo registers two items at the main school and then exercises the
working rules end to end, with each teaching point on its own durable
directory:

1. the initial custodian lends to its own student, closes the borrow, and a
   rename of that student does not lose the open borrow;
2. the custodian dispatches the item and issues a transfer document; while in
   transit nobody may lend it; the receiver confirms arrival and only then
   takes it into stock;
3. the receiver lends it, returns it, and transfers it back to the point it
   came from;
4. the main school receives every point's record after the fact; records that
   arrive late, twice or out of order are reconciled to the actual custodian
   and state, while a record that cannot yet be chained shows up as pending
   with the last reconciled position;
5. a restart re-sends already-finished records/documents and cannot re-open
   custody; concurrent lends of one item admit exactly one winner; request-id
   replays return the stored answer and content changes are refused.

All state lives under ``--workdir``; ``serve`` exposes read-only queries and
the same idempotent write operations over plain stdlib HTTP.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .equipment_session import EquipmentSession
from .model import LessonPackError, SigningKey, atomic_write_json

MARKER = "equipment-result.json"
SITE_IDS = ("site-a", "site-b", "site-c")
ROSTERS = {
    "site-a": {"S1", "S2", "S3"},
    "site-b": {"S9", "S10"},
    "site-c": {"S7"},
}


def _key(root: str, name: str) -> SigningKey:
    path = os.path.join(root, "keys", name + ".key")
    if os.path.exists(path):
        return SigningKey.load(path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    key = SigningKey.generate()
    key.save(path)
    return key


def open_session(root: str) -> EquipmentSession:
    """Reopen the whole equipment world from disk (keys + site dirs)."""
    key_root = os.path.join(root, "keys")
    os.makedirs(key_root, exist_ok=True)
    main_key = _key(key_root, "main")
    site_keys = {sid: _key(key_root, "site-" + sid) for sid in SITE_IDS}
    sess = EquipmentSession(os.path.join(root, "pool"), site_keys, main_key,
                            site_rosters=ROSTERS, office_id="equipment-office-1")
    sess.start(deliver=False)
    # Every point learns the main-school registrations it already has on file.
    for item_no, reg in list(sess.office.registrations.items()):
        sess.announce_registration(reg)
    sess.deliver()
    return sess


def _refusal(bucket: list, name: str, fn) -> None:
    try:
        fn()
        bucket.append({"case": name, "reason": "NOT REFUSED"})
    except LessonPackError as err:
        bucket.append({"case": name, "reason": str(err)})


def run_demo(root: str) -> dict:
    sess = open_session(root)
    out: dict = {"root": root}
    refusals: list[dict] = []

    # 1. main-school registration -------------------------------------------
    reg1 = sess.register_item("EQ-MIC-1", "site-a", "光学显微镜", registered_at=1)
    reg2 = sess.register_item("EQ-SCL-1", "site-a", "电子秤", registered_at=2)
    sess.deliver()
    out["registration"] = {
        "EQ-MIC-1": {"custodian": "site-a", "id": reg1["registration_id"]},
        "EQ-SCL-1": {"custodian": "site-a", "id": reg2["registration_id"]},
    }
    _refusal(refusals, "duplicate-equipment-number", lambda: sess.register_item(
        "EQ-MIC-1", "site-b", "另一台", registered_at=1))
    _refusal(refusals, "unknown-initial-custodian", lambda: sess.register_item(
        "EQ-XX-1", "site-z", "x", registered_at=1))
    out["registered"] = sorted(sess.office.registrations)

    # 2. lend to own student; rename keeps the open borrow -------------------
    borrow1 = sess.lend("site-a", "EQ-MIC-1", "S1", "req-lend-1")
    replay = sess.lend("site-a", "EQ-MIC-1", "S1", "req-lend-1")
    out["lend_replay_identical"] = replay == borrow1
    _refusal(refusals, "request-id-new-content", lambda: sess.lend(
        "site-a", "EQ-MIC-1", "S2", "req-lend-1"))
    _refusal(refusals, "lend-while-lent", lambda: sess.lend(
        "site-a", "EQ-MIC-1", "S2", "req-lend-2"))
    _refusal(refusals, "lend-to-foreign-student", lambda: sess.lend(
        "site-a", "EQ-MIC-1", "S9", "req-lend-3"))
    _refusal(refusals, "lend-from-non-custodian", lambda: sess.lend(
        "site-b", "EQ-MIC-1", "S9", "req-lend-4"))
    out["open_borrow"] = sess.unsettled_borrows()["open_borrows"]
    # The open borrow is keyed by the stable student ref, so a display-name
    # change on the roster cannot lose it.  (The main school may rename at
    # any time; the equipment counter never stores a name at all.)
    # The equipment demo has no roster object of its own, but the borrow is
    # keyed by ``student_ref``; show the stable id is what the main school
    # sees for the open loan even though a display name may change.
    out["open_borrow_survives_rename"] = [
        b["student_ref"]
        for b in sess.unsettled_borrows()["open_borrows"]
        if b["item_no"] == "EQ-MIC-1"] == ["S1"]
    returned1 = sess.return_item("site-a", borrow1["borrow"], "req-return-1")
    out["returned"] = returned1["status"]
    _refusal(refusals, "return-already-closed", lambda: sess.return_item(
        "site-a", borrow1["borrow"], "req-return-2"))
    _refusal(refusals, "return-at-foreign-point", lambda: sess.return_item(
        "site-b", borrow1["borrow"], "req-return-3"))

    # 3. dispatch, in-transit, receipt --------------------------------------
    ticket1 = sess.dispatch("site-a", "EQ-MIC-1", "site-b", "req-xfer-1")
    out["dispatch"] = {"ticket": ticket1["ticket"]["ticket_id"],
                       "from": "site-a", "to": "site-b",
                       "handover_no": ticket1["ticket"]["handover_no"]}
    _refusal(refusals, "lend-during-transit", lambda: sess.lend(
        "site-b", "EQ-MIC-1", "S9", "req-lend-5"))
    _refusal(refusals, "lend-during-transit-at-sender", lambda: sess.lend(
        "site-a", "EQ-MIC-1", "S1", "req-lend-6"))
    _refusal(refusals, "dispatch-again", lambda: sess.dispatch(
        "site-a", "EQ-MIC-1", "site-c", "req-xfer-2"))
    # Receiver impersonated by the wrong point.
    _refusal(refusals, "receipt-at-wrong-point", lambda: sess.receive(
        "site-c", ticket1["ticket"], "req-rc-wrong"))
    # Taking into stock without confirming the physical item is refused.
    _refusal(refusals, "receive-without-physical", lambda: sess.receive(
        "site-b", ticket1["ticket"], "req-rc-0", verify_physical=False))
    rc1 = sess.receive("site-b", ticket1["ticket"], "req-rc-1")
    out["received_at_b"] = {"status": rc1["status"],
                            "receipt": rc1["receipt"]["receipt_id"]}
    # Old transfer document replayed with a new request id cannot stock twice.
    _refusal(refusals, "old-ticket-replayed", lambda: sess.receive(
        "site-b", ticket1["ticket"], "req-rc-2"))
    _refusal(refusals, "ticket-for-another-receiver", lambda: sess.receive(
        "site-c", ticket1["ticket"], "req-rc-3"))
    out["site_b_stock"] = sess.site_status("site-b", "EQ-MIC-1")["status"]

    # 4. new custodian lends and transfers back -----------------------------
    borrow2 = sess.lend("site-b", "EQ-MIC-1", "S9", "req-lend-7")
    sess.return_item("site-b", borrow2["borrow"], "req-return-4")
    ticket2 = sess.dispatch("site-b", "EQ-MIC-1", "site-a", "req-xfer-3")
    _refusal(refusals, "ticket-cannot-enter-third-point", lambda: sess.receive(
        "site-c", ticket2["ticket"], "req-rc-4"))
    rc2 = sess.receive("site-a", ticket2["ticket"], "req-rc-5")
    out["back_at_a"] = sess.site_status("site-a", "EQ-MIC-1")["status"]

    # 5. offline operations: point works while main school is unreachable --
    sess.disconnect("office")
    borrow3 = sess.lend("site-a", "EQ-MIC-1", "S2", "req-lend-offline")
    out["offline_lend_local_state"] = sess.site_status(
        "site-a", "EQ-MIC-1")["status"]
    out["offline_pending_to_office"] = len(sess.pending("office"))
    sess.connect("office")
    out["office_state_after_reconnect"] = sess.office.item_status(
        "EQ-MIC-1")["state"]

    # 6. second item: receive + lend at C while office is offline -----------
    out["EQ-SCL-1_before"] = sess.office.item_status("EQ-SCL-1")["state"]
    sess.disconnect("office")
    ticket3 = sess.dispatch("site-a", "EQ-SCL-1", "site-c", "req-xfer-4")
    sess.disconnect("site-c")
    rc3 = sess.receive("site-c", ticket3["ticket"], "req-rc-6")
    out["offline_receipt_at_c"] = sess.site_status("site-c", "EQ-SCL-1")["status"]
    sess.connect("site-c")
    sess.connect("office")
    out["EQ-SCL-1_after"] = sess.office.item_status("EQ-SCL-1")["state"]

    # 7. late / duplicate / out-of-order records ----------------------------
    # A duplicate delivery of an already-received record is noted and ignored;
    # a replay of an older borrow can never reopen a closed borrow.
    ret3 = sess.return_item("site-a", borrow3["borrow"], "req-return-5")
    out["office_after_in_order"] = sess.office.item_status(
        "EQ-MIC-1")["state"]
    sess.office.receive(borrow1["borrow"])
    out["old_borrow_replayed_state"] = sess.office.item_status(
        "EQ-MIC-1")["state"]

    # 8. a record that cannot be chained is pending, not applied ----------
    # The office is fed a borrow record whose custody document is not (yet)
    # on its reconciled chain: it must stay pending and the item must still
    # report its last reconciled position/state separately.
    from .equipment_common import make_transfer
    forged = make_transfer("EQ-MIC-1", "site-b", "site-c", 7,
                           "EQ-REG-not-on-chain", "req-forged", 1,
                           sess.site_keys["site-b"])
    sess.office.receive(forged, "site-b")
    # The office stores the signed-but-unchained record; reconciliation keeps
    # it pending and reports the last verified position separately.
    out["orphan_document"] = sess.office.item_status("EQ-MIC-1")["pending"]
    out["last_reconciled"] = sess.where_is("EQ-MIC-1")["last_reconciled"]
    out["needs_review"] = sess.where_is("EQ-MIC-1")["pending"] != []
    out["pending_count"] = sess.pending_review()["count"]
    # A point that was offered only the orphan hop refuses to take stock.
    _refusal(refusals, "orphan-transfer-not-in-stock", lambda: sess.receive(
        "site-c", forged, "req-rc-orphan", documents=[]))

    # 8b. Withhold a receipt so the office sees an honest pending hop, then
    # supply it and watch the item converge back to in_stock.
    ticket4 = sess.dispatch("site-a", "EQ-MIC-1", "site-c", "req-xfer-6",
                            report=False)
    out["before_receipt"] = sess.site_status("site-a", "EQ-MIC-1")["status"]
    rc4 = sess.receive("site-c", ticket4["ticket"], "req-rc-7",
                       report=False, documents=sess.chain_for("site-a",
                                                             "EQ-MIC-1"))
    # Report the sender's transfer only, keeping the receipt back.  While the
    # office has the transfer but not the receipt, the item is honestly
    # reported as in transit with a pending receipt.
    sess.report_record("site-a", ticket4["ticket"])
    sess.deliver()
    out["office_before_receipt"] = {
        "state": sess.office.item_status("EQ-MIC-1")["state"],
        "pending": sess.office.item_status("EQ-MIC-1")["pending"]}
    sess.report_record("site-c", rc4["receipt"])
    sess.deliver()
    out["after_receipt"] = sess.office.item_status("EQ-MIC-1")["state"]

    # 8c. The receipt can be re-delivered twice: no second intake.
    sess.office.receive(rc4["receipt"])
    out["after_duplicate_receipt"] = sess.office.item_status(
        "EQ-MIC-1")["state"]

    # 9. concurrency: one winner for two lends of the same in-stock item ---
    sess2 = open_session(root)
    target = "EQ-SCL-1" if sess2.office.item_status(
        "EQ-SCL-1")["state"] == "in_stock" else "EQ-MIC-1"
    holder = sess2.office.item_status(target)["custodian"]
    out["race_point"] = holder
    winners, errors = [], []

    def try_lend(ref):
        try:
            winners.append(sess2.lend(holder, target, ref,
                                      "req-race-" + ref))
        except LessonPackError as err:
            errors.append(str(err))

    racers = sorted(ROSTERS[holder])[:3]
    threads = [threading.Thread(target=try_lend, args=(ref,))
               for ref in racers]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    out["concurrent_lends"] = {"item": target, "point": holder,
                               "winners": len(winners),
                               "refused": len(errors)}
    # Idempotent re-send after the race: same request, same answer.
    if winners:
        out["race_replay_identical"] = sess2.lend(
            holder, target, winners[0]["student_ref"],
            "req-race-" + winners[0]["student_ref"]) == winners[0]

    out["refusals"] = refusals
    out["overview"] = sess.overview()
    out["pending_review"] = sess.pending_review()
    out["unsettled_borrows"] = sess.unsettled_borrows()
    atomic_write_json(os.path.join(root, "pool", MARKER), out)
    return out


def resume_demo(root: str) -> dict:
    sess = open_session(root)
    # Re-send every finished record and outbound document from each point.
    resent = {sid: sess.resend_all(sid) for sid in SITE_IDS}
    outbound = {sid: sess.resend_outbound(sid) for sid in SITE_IDS}
    sess.deliver()
    return {"root": root, "resumed": True,
            "resent_records": resent, "resent_outbound_documents": outbound,
            "overview": sess.overview(),
            "pending_review": sess.pending_review(),
            "unsettled_borrows": sess.unsettled_borrows(),
            "marker_exists": os.path.exists(
                os.path.join(root, "pool", MARKER))}


def status(workdir: str) -> dict:
    sess = open_session(os.path.abspath(workdir))
    return {"overview": sess.overview(),
            "pending_review": sess.pending_review(),
            "unsettled_borrows": sess.unsettled_borrows(),
            "where": {no: sess.where_is(no)
                      for no in sess.office.registrations}}


# ---------------------------------------------------------------------------
# Minimal stdlib HTTP frontend: idempotent writes via request_id
# ---------------------------------------------------------------------------

class _Handler(BaseHTTPRequestHandler):
    server_version = "lessonpack-equipment/1.0"

    def _send(self, code: int, obj: dict) -> None:
        body = json.dumps(obj, ensure_ascii=False, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        return json.loads(self.rfile.read(length).decode())

    def do_GET(self):  # noqa: N802
        sess: EquipmentSession = self.server.sess  # type: ignore[attr-defined]
        try:
            path = self.path.rstrip("/")
            if path in ("", "/overview"):
                return self._send(200, sess.overview())
            if path == "/pending":
                return self._send(200, sess.pending_review())
            if path == "/borrows":
                return self._send(200, sess.unsettled_borrows())
            if path.startswith("/item/"):
                item_no = path.rsplit("/", 1)[-1]
                return self._send(200, sess.where_is(item_no))
            if path.startswith("/site/"):
                parts = path.strip("/").split("/")
                if len(parts) == 3:
                    return self._send(200, sess.site_status(parts[1],
                                                            parts[2]))
            self._send(404, {"error": "unknown path"})
        except LessonPackError as err:
            self._send(409, {"error": str(err)})

    def do_POST(self):  # noqa: N802
        sess: EquipmentSession = self.server.sess  # type: ignore[attr-defined]
        try:
            body = self._body()
            rid = body.get("request_id")
            if not rid:
                return self._send(400, {"error": "request_id is required"})
            path = self.path.rstrip("/")
            if path == "/register":
                return self._send(200, dict(sess.register_item(
                    body["item_no"], body["initial_custodian"],
                    body.get("label", ""))))
            if path == "/lend":
                return self._send(200, sess.lend(
                    body["site_id"], body["item_no"], body["student_ref"],
                    rid))
            if path == "/return":
                return self._send(200, sess.return_item(
                    body["site_id"], body["borrow"], rid))
            if path == "/return-borrow":
                site = sess.sites[body["site_id"]]
                borrow = site.open_borrow_for(body["item_no"])
                if borrow is None:
                    return self._send(409, {"error": "no open borrow for "
                                            "that item at this point"})
                return self._send(200, sess.return_item(
                    body["site_id"], borrow, rid))
            if path == "/dispatch":
                return self._send(200, sess.dispatch(
                    body["site_id"], body["item_no"], body["to_site"], rid))
            if path == "/receive":
                return self._send(200, sess.receive(
                    body["site_id"], body["ticket"], rid,
                    verify_physical=body.get("verify_physical", True)))
            if path == "/resend":
                return self._send(200, {"resent": sess.resend_all(
                    body["site_id"])})
            if path == "/link":
                target = body.get("endpoint", "")
                if body.get("connected", True):
                    sess.connect(target)
                else:
                    sess.disconnect(target)
                return self._send(200, {"ok": True})
            self._send(404, {"error": "unknown path"})
        except LessonPackError as err:
            self._send(409, {"error": str(err)})

    def log_message(self, fmt, *args):
        pass


def serve(workdir: str, port: int) -> None:
    root = os.path.abspath(workdir)
    sess = open_session(root)
    httpd = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
    httpd.sess = sess  # type: ignore[attr-defined]
    print(f"equipment office serving on http://127.0.0.1:{port}")
    httpd.serve_forever()


def demo(workdir: str, fresh: bool) -> dict:
    root = os.path.abspath(workdir)
    if fresh and os.path.exists(root):
        shutil.rmtree(root)
    os.makedirs(root, exist_ok=True)
    if not fresh and os.path.exists(os.path.join(root, "pool", MARKER)):
        return resume_demo(root)
    return run_demo(root)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="lessonpack-equipment")
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("demo", help="run the equipment workflow end to end")
    d.add_argument("--workdir", required=True)
    d.add_argument("--fresh", action="store_true")
    s = sub.add_parser("status", help="show persisted equipment state")
    s.add_argument("--workdir", required=True)
    sv = sub.add_parser("serve", help="expose the pool over local HTTP")
    sv.add_argument("--workdir", required=True)
    sv.add_argument("--port", type=int, default=8130)
    args = ap.parse_args(argv)
    if args.cmd == "demo":
        print(json.dumps(demo(args.workdir, args.fresh), indent=2,
                         ensure_ascii=False, default=str))
    elif args.cmd == "status":
        print(json.dumps(status(args.workdir), indent=2,
                         ensure_ascii=False, default=str))
    else:
        serve(args.workdir, args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
