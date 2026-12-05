"""Main-school view of the shared equipment pool: registration + reconciliation.

The main school registers every item exactly once with a unique number and an
initial custodian.  Each teaching point then works offline: it may lend, dispatch,
receive and return, and the main school only has to consume the resulting
records *whenever they arrive*.

Records arrive late, twice, or in the wrong order.  The office therefore keeps
two layers:

* an append-only durable inbox of every verified record (deduplicated by its
  deterministic document id);
* a reconciliation pass that applies only facts which can be chained onto the
  verified custody history: the main-school registration, then transfer
  ``handover_no = n+1`` linked by ``prev_ticket`` from the current custodian,
  then that epoch's borrows in ``borrow_seq`` order and the returns that close
  them.

Anything that cannot yet be linked stays visible as *pending review* with the
reason, and the item reports the last reconciled position/state separately.
Once the missing record arrives the pass re-runs and converges to the actual
custodian and its in-stock / lent / in-transit state.  Applying a record never
moves an item back: handover numbers only advance and a closed borrow can
never be reopened by a replay.
"""
from __future__ import annotations

import os
import threading

from .canonical import digest_obj
from .equipment_common import (
    EQUIP_DOMAIN, M_IN_STOCK, M_IN_TRANSIT, M_LENT, REGISTRATION,
    EquipmentError, check_document, check_registration,
    doc_digest, registration_id,
)
from .model import (
    ConflictError, IntegrityError, SecurityViolation, SigningKey,
    append_jsonl_durable, now_ms, read_jsonl,
)

MAIN_ACK = EQUIP_DOMAIN + ":main-ack"


KIND_KEY = {"registration": "registration_id", "transfer": "ticket_id",
            "receipt": "receipt_id", "borrow": "borrow_id",
            "return": "return_id"}


class MainEquipmentOffice:
    def __init__(self, main_id: str, root: str, key: SigningKey,
                 site_pubs: dict[str, bytes]):
        self.main_id = main_id
        self.root = os.path.abspath(root)
        self.key = key
        self.site_pubs = dict(site_pubs)
        os.makedirs(self.root, exist_ok=True)
        self.registrations: dict[str, dict] = {}
        self.inbox: dict[str, dict] = {}          # document id -> record
        self.duplicates: list[dict] = []
        self.rejected: list[dict] = []
        self._cache: dict[str, dict] = {}
        self._lock = threading.RLock()
        self._load()

    # -- persistence -------------------------------------------------------
    def _journal(self) -> str:
        return os.path.join(self.root, "equipment-office.jsonl")

    def _commit(self, rec: dict) -> None:
        append_jsonl_durable(self._journal(), rec)
        self._replay(rec)

    def _load(self) -> None:
        for rec in read_jsonl(self._journal()):
            self._replay(rec)

    def _replay(self, rec: dict) -> None:
        kind = rec["kind"]
        if kind == "registration":
            doc = rec["document"]
            self._store_registration(doc)
            return
        if kind == "record":
            self._store_record(rec["document"], rec.get("source_site"),
                               replaying=True)
            return
        if kind == "duplicate":
            self.duplicates.append({"document_id": rec["document_id"],
                                    "kind": rec["document_kind"],
                                    "at": rec.get("at", 0)})
            return
        raise IntegrityError(f"foreign equipment office record {kind!r}")

    def _store_registration(self, doc: dict) -> None:
        reg = check_registration(doc, self.key.public)
        existing = self.registrations.get(reg["item_no"])
        if existing is not None:
            if existing != reg:
                raise IntegrityError(
                    f"item {reg['item_no']} is already registered differently")
            return
        self.registrations[reg["item_no"]] = reg
        self._cache.clear()

    def _store_record(self, doc: dict, source_site: str | None,
                      replaying: bool = False) -> dict:
        kind = check_document(doc, self.key.public, self.site_pubs)
        doc_id = doc[KIND_KEY[kind]]
        prior = self.inbox.get(doc_id)
        if prior is not None:
            if prior["doc"] != doc:
                raise ConflictError(
                    f"document id {doc_id!r} reused with different content")
            if not replaying:
                self.duplicates.append({"document_id": doc_id,
                                        "kind": kind, "at": now_ms()})
                self._commit({"kind": "duplicate", "document_id": doc_id,
                              "document_kind": kind, "at": now_ms()})
            return {"status": "duplicate", "document_id": doc_id,
                    "kind": kind}
        self.inbox[doc_id] = {"kind": kind, "doc": doc,
                              "source_site": source_site,
                              "at": now_ms()}
        self._cache.clear()
        if not replaying:
            self._commit({"kind": "record", "document": doc,
                          "source_site": source_site, "at": now_ms()})
        return {"status": "received", "document_id": doc_id,
                "kind": kind}

    # -- registration ------------------------------------------------------
    def register_item(self, item_no: str, initial_custodian: str,
                      label: str = "", request_id: str | None = None,
                      registered_at: int | None = None) -> dict:
        with self._lock:
            if not item_no:
                raise ConflictError("an equipment number is required")
            if initial_custodian not in self.site_pubs:
                raise ConflictError(
                    f"unknown initial custodian {initial_custodian!r}")
            existing = self.registrations.get(item_no)
            if existing is not None:
                if existing["initial_custodian"] == initial_custodian and \
                        existing.get("label", "") == label:
                    return existing
                raise ConflictError(
                    f"equipment number {item_no!r} is already registered")
            doc = self.key.sign(
                {"kind": "equipment-registration", "item_no": item_no,
                 "initial_custodian": initial_custodian, "label": label,
                 "registered_at": (registered_at if registered_at is not None
                                   else now_ms()),
                 "registration_id": registration_id(
                     item_no, initial_custodian, label,
                     registered_at if registered_at is not None else now_ms()),
                 "request_id": request_id or ""},
                REGISTRATION, "main-school")
            # Keep the exact id deterministic even when ``registered_at``
            # was supplied; the helper above recomputed it with the same value.
            self._commit({"kind": "registration", "document": doc,
                          "at": now_ms()})
            return doc

    def registration_for(self, item_no: str) -> dict:
        reg = self.registrations.get(item_no)
        if reg is None:
            raise ConflictError(f"unknown equipment number {item_no!r}")
        return reg

    # -- ingestion ---------------------------------------------------------
    def receive(self, doc: dict, source_site: str | None = None) -> dict:
        """Accept one signed record; return its disposition and item state."""
        with self._lock:
            kind = doc.get("kind")
            if kind == "equipment-registration":
                self._store_registration(doc)
                return {"status": "received",
                        "document_id": doc["registration_id"]}
            kind = check_document(doc, self.key.public, self.site_pubs)
            doc_id = doc[KIND_KEY[kind]]
            if doc.get("item_no") not in self.registrations:
                raise ConflictError(
                    f"record for unregistered item {doc.get('item_no')!r}")
            disposition = self._store_record(doc, source_site)
            view = self.item_status(doc["item_no"])
            return {**disposition, "item": view}

    def receive_ack(self, doc: dict) -> dict:
        """A signed acknowledgement the office returns to a point."""
        return self.key.sign({"kind": "equipment-main-ack",
                              "document_id": doc.get("document_id") or "",
                              "status": doc.get("status", "received"),
                              "at": now_ms()}, MAIN_ACK, "main-school")

    def record_and_ack(self, doc: dict, source_site: str | None = None) -> dict:
        result = self.receive(doc, source_site)
        return self.receive_ack(result)

    # -- reconciliation ----------------------------------------------------
    def _records_of(self, item_no: str) -> dict[str, dict]:
        return {doc_id: rec for doc_id, rec in self.inbox.items()
                if rec["doc"].get("item_no") == item_no}

    def item_status(self, item_no: str) -> dict:
        with self._lock:
            if item_no in self._cache:
                return self._cache[item_no]
            reg = self.registrations.get(item_no)
            if reg is None:
                raise ConflictError(f"unknown equipment number {item_no!r}")
            result = self._reconcile(item_no, reg)
            self._cache[item_no] = result
            return result

    def _reconcile(self, item_no: str, reg: dict) -> dict:
        """Replay only chainable facts; leave everything else pending.

        The walk is strictly forward.  A transfer at handover ``k`` is applied
        only when handover ``k-1`` is reconciled *and its receipt confirms the
        item arrived*, the sender is the reconciled custodian, and
        ``prev_ticket`` links to the previous custody document.  Borrow/return
        facts are applied per arrived epoch in ``borrow_seq`` order.  A closed
        borrow can never be reopened and a lower handover can never move the
        item back.
        """
        records = self._records_of(item_no)
        applied: set[str] = set()
        pending: list[dict] = []
        history: list[dict] = []

        def pending_add(doc_id: str, kind: str, reason: str) -> None:
            if not any(p["document_id"] == doc_id for p in pending):
                pending.append({"document_id": doc_id, "kind": kind,
                                "reason": reason})

        transfers: dict[int, list[dict]] = {}
        receipts_by_ticket: dict[str, dict] = {}
        for rec in records.values():
            if rec["kind"] == "transfer":
                transfers.setdefault(rec["doc"]["handover_no"],
                                     []).append(rec)
            elif rec["kind"] == "receipt":
                receipts_by_ticket.setdefault(rec["doc"]["ticket_id"],
                                              rec)

        # -- epoch 0 is the main-school registration itself.
        epochs = [{
            "handover_no": 0, "document_id": reg["registration_id"],
            "custodian": reg["initial_custodian"],
            "from_site": None, "to_site": reg["initial_custodian"],
            "transfer": None, "receipt": None,
            "borrows": [], "returns": [], "open_borrow": None,
            "borrow_next": 0,
        }]

        # -- forward walk: transfer k, then its receipt, repeat.
        while True:
            cur = epochs[-1]
            k = cur["handover_no"] + 1
            candidates = transfers.get(k, [])
            fresh = [r for r in candidates
                     if r["doc"]["ticket_id"] not in applied]
            if not fresh:
                break
            if len(fresh) > 1:
                for r in fresh:
                    pending_add(r["doc"]["ticket_id"], "transfer",
                                "two conflicting transfer documents for "
                                f"handover {k}")
                break
            rec = fresh[0]
            doc = rec["doc"]
            if cur["transfer"] is not None and cur["receipt"] is None:
                pending_add(doc["ticket_id"], "transfer",
                            "the preceding transfer has no receipt confirming "
                            "the item arrived")
                break
            if doc["prev_ticket"] != cur["document_id"]:
                pending_add(doc["ticket_id"], "transfer",
                            "transfer does not link to the reconciled custody "
                            "document")
                break
            if doc["from_site"] != cur["custodian"]:
                pending_add(doc["ticket_id"], "transfer",
                            "only the reconciled custodian may dispatch this "
                            "item")
                break
            mark = doc["ticket_id"]
            applied.add(mark)
            epoch = {
                "handover_no": k, "document_id": mark,
                "custodian": doc["to_site"],
                "from_site": doc["from_site"], "to_site": doc["to_site"],
                "transfer": doc, "receipt": None,
                "borrows": [], "returns": [], "open_borrow": None,
                "borrow_next": 0,
            }
            history.append({"kind": "transfer", "document_id": mark,
                            "handover_no": k,
                            "from_site": doc["from_site"],
                            "to_site": doc["to_site"],
                            "issued_at": doc.get("issued_at", 0)})
            epochs.append(epoch)
            rrec = receipts_by_ticket.get(mark)
            if rrec is None:
                break
            receipt = rrec["doc"]
            if receipt["to_site"] != epoch["to_site"] or \
                    receipt["from_site"] != epoch["from_site"] or \
                    receipt["item_no"] != item_no or \
                    receipt["handover_no"] != k:
                pending_add(receipt["receipt_id"], "receipt",
                            "receipt does not match the transfer document it "
                            "cites")
                break
            applied.add(receipt["receipt_id"])
            epoch["receipt"] = receipt
            history.append({"kind": "receipt",
                            "document_id": receipt["receipt_id"],
                            "ticket_id": mark,
                            "to_site": receipt["to_site"],
                            "received_at": receipt.get("received_at", 0)})

        # -- borrows/returns per arrived epoch, in borrow_seq order.
        borrows = [rec for rec in records.values() if rec["kind"] == "borrow"]
        returns = [rec for rec in records.values() if rec["kind"] == "return"]
        for epoch in epochs:
            if epoch["transfer"] is not None and epoch["receipt"] is None:
                continue        # nothing may happen in an unconfirmed epoch
            rel = [r for r in borrows
                   if r["doc"]["handover_no"] == epoch["handover_no"]
                   and r["doc"]["custody_doc"] == epoch["document_id"]
                   and r["doc"]["site_id"] == epoch["custodian"]]
            rel_ret = [r for r in returns
                       if r["doc"]["handover_no"] == epoch["handover_no"]
                       and r["doc"]["custody_doc"] == epoch["document_id"]
                       and r["doc"]["site_id"] == epoch["custodian"]]
            by_seq = {r["doc"]["borrow_seq"]: r for r in rel
                      if r["doc"]["borrow_id"] not in applied}
            ret_by_borrow = {r["doc"]["borrow_id"]: r for r in rel_ret
                             if r["doc"]["return_id"] not in applied}
            seq = epoch["borrow_next"]
            while True:
                rec = by_seq.pop(seq, None)
                if rec is not None:
                    doc = rec["doc"]
                    applied.add(doc["borrow_id"])
                    epoch["borrows"].append(doc)
                    epoch["open_borrow"] = doc
                    epoch["borrow_next"] = seq + 1
                    history.append({"kind": "borrow",
                                    "document_id": doc["borrow_id"],
                                    "student_ref": doc["student_ref"],
                                    "borrow_seq": doc["borrow_seq"],
                                    "borrowed_at": doc.get("borrowed_at", 0)})
                    seq += 1
                    continue
                if epoch["open_borrow"] is not None:
                    open_id = epoch["open_borrow"]["borrow_id"]
                    ret = ret_by_borrow.pop(open_id, None)
                    if ret is not None:
                        doc = ret["doc"]
                        applied.add(doc["return_id"])
                        epoch["returns"].append(doc)
                        history.append({"kind": "return",
                                        "document_id": doc["return_id"],
                                        "borrow_id": open_id,
                                        "student_ref": doc["student_ref"],
                                        "returned_at": doc.get(
                                            "returned_at", 0)})
                        epoch["open_borrow"] = None
                        continue
                break
            for rec in by_seq.values():
                pending_add(rec["doc"]["borrow_id"], "borrow",
                            "earlier borrow record missing (borrow_seq gap)")
            for rec in ret_by_borrow.values():
                pending_add(rec["doc"]["return_id"], "return",
                            "no matching open borrow on the reconciled chain")

        # -- everything unapplied gets a precise blocking reason.
        cur = epochs[-1]
        cur_k = cur["handover_no"]
        for k, recs in sorted(transfers.items()):
            for rec in recs:
                doc = rec["doc"]
                tid = doc["ticket_id"]
                if tid in applied or any(p["document_id"] == tid
                                         for p in pending):
                    continue
                if k <= cur_k:
                    pending_add(tid, "transfer",
                                "an older transfer can never move the item "
                                "back to an earlier custodian")
                elif k > cur_k + 1:
                    pending_add(tid, "transfer",
                                "predecessor transfer missing (handover "
                                f"{cur_k + 1}..{k - 1})")
                elif doc["prev_ticket"] != cur["document_id"]:
                    pending_add(tid, "transfer",
                                "transfer does not link to the reconciled "
                                "custody document")
                elif doc["from_site"] != cur["custodian"]:
                    pending_add(tid, "transfer",
                                "only the reconciled custodian may dispatch")
                else:
                    pending_add(tid, "transfer",
                                "the preceding transfer has no receipt")
        for rec in receipts_by_ticket.values():
            doc = rec["doc"]
            rid = doc["receipt_id"]
            if rid in applied or any(p["document_id"] == rid for p in pending):
                continue
            if doc["ticket_id"] not in applied:
                pending_add(rid, "receipt",
                            "the cited transfer document has not been "
                            "reconciled yet")
            else:
                pending_add(rid, "receipt",
                            "receipt does not match the transfer document it "
                            "cites")

        # -- current state of the last verified position.
        last = epochs[-1]
        if last["transfer"] is not None and last["receipt"] is None:
            state = M_IN_TRANSIT
        elif last["open_borrow"] is not None:
            state = M_LENT
        else:
            state = M_IN_STOCK

        open_borrows = [{
            "borrow_id": e["open_borrow"]["borrow_id"],
            "student_ref": e["open_borrow"]["student_ref"],
            "site_id": e["custodian"],
            "handover_no": e["handover_no"],
            "borrowed_at": e["open_borrow"].get("borrowed_at", 0),
        } for e in epochs if e["open_borrow"] is not None]

        last_reconciled = {
            "state": state, "custodian": last["custodian"],
            "handover_no": last["handover_no"],
            "document_id": last["document_id"],
            "receipt_id": last["receipt"]["receipt_id"]
            if last["receipt"] else None,
            "open_borrow_id": last["open_borrow"]["borrow_id"]
            if last["open_borrow"] else None,
        }

        return {
            "item_no": item_no,
            "label": reg.get("label", ""),
            "initial_custodian": reg["initial_custodian"],
            "registration_id": reg["registration_id"],
            "state": state,
            "custodian": last["custodian"],
            "handover_no": last["handover_no"],
            "document_id": last["document_id"],
            "in_stock": state == M_IN_STOCK,
            "lent": state == M_LENT,
            "in_transit": state == M_IN_TRANSIT,
            "open_borrows": open_borrows,
            "last_reconciled": last_reconciled,
            "pending": sorted(pending, key=lambda p: (p["kind"],
                                                      p["document_id"])),
            "needs_review": bool(pending),
            "epochs": [self._epoch_view(e) for e in epochs],
            "history": history,
            "records_received": len(records),
        }

    @staticmethod
    def _epoch_view(e: dict) -> dict:
        return {"handover_no": e["handover_no"],
                "custodian": e["custodian"],
                "document_id": e["document_id"],
                "from_site": e["from_site"], "to_site": e["to_site"],
                "arrived": e["receipt"] is not None
                if e["transfer"] is not None else True,
                "receipt_id": e["receipt"]["receipt_id"]
                if e["receipt"] else None,
                "borrows": [b["borrow_id"] for b in e["borrows"]],
                "returns": [r["return_id"] for r in e["returns"]],
                "open_borrow_id": e["open_borrow"]["borrow_id"]
                if e["open_borrow"] else None}

    def overview(self) -> dict:
        with self._lock:
            items = {no: self.item_status(no)
                     for no in sorted(self.registrations)}
            pending = sum(1 for it in items.values() if it["needs_review"])
            open_borrows = sum(len(it["open_borrows"])
                               for it in items.values())
            return {
                "main_id": self.main_id,
                "items": items,
                "count": len(items),
                "pending_review": pending,
                "open_borrows": open_borrows,
                "duplicates": len(self.duplicates),
            }

    def pending_review(self) -> dict:
        with self._lock:
            out = []
            for no in sorted(self.registrations):
                it = self.item_status(no)
                if it["needs_review"]:
                    out.append({"item_no": no,
                                "last_reconciled": it["last_reconciled"],
                                "pending": it["pending"]})
            return {"pending": out, "count": len(out)}

    def unsettled_borrows(self) -> dict:
        with self._lock:
            out = []
            for no in sorted(self.registrations):
                for b in self.item_status(no)["open_borrows"]:
                    out.append({**b, "item_no": no})
            return {"open_borrows": out, "count": len(out)}

    def where_is(self, item_no: str) -> dict:
        it = self.item_status(item_no)
        return {"item_no": item_no, "state": it["state"],
                "custodian": it["custodian"],
                "handover_no": it["handover_no"],
                "receipt_confirmed": it["state"] != M_IN_TRANSIT,
                "last_reconciled": it["last_reconciled"],
                "open_borrows": it["open_borrows"],
                "pending": it["pending"]}
