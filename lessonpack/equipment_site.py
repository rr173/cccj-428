"""Custodian side of the shared equipment pool.

Every teaching point keeps an independent durable directory.  A point only
acts on items it physically holds: it may lend an in-stock item to one of its
own registered students, or dispatch it to a named teaching point and issue a
signed transfer document.  Points may also exchange those documents offline:
a receiver accepts the preceding custody documents that accompany the physical
item, so it can verify the whole chain back to the main-school registration
without waiting for the main school to register every hop.

Key rules enforced here:

* one write lock per point, so two concurrent lend/dispatch requests for the
  same in-stock item produce exactly one effective operation;
* a request id is remembered with a digest of its request: re-sending it
  returns the original result, reusing it with different content is refused;
* a borrow is keyed by the student's stable ``student_ref`` (never a display
  name), so a rename cannot lose an open borrow;
* while an item is lent or in transit, no lend, dispatch or receipt that would
  double-claim it is accepted;
* a transfer document is usable only for its own item number and designated
  receiver, only once, and only when it extends the verified custody chain;
* the record is appended durably to the journal before the answer is returned,
  so a restart can re-send finished records/documents and can never re-open
  custody it has already handed away.
"""
from __future__ import annotations

import os
import threading

from .canonical import digest_obj
from .equipment_common import (
    IN_STOCK, IN_TRANSIT_OUT, LENT, NOT_HELD, EquipmentError,
    check_borrow, check_receipt, check_registration, check_transfer,
    make_borrow, make_receipt, make_return, make_transfer, verify_lineage,
)
from .model import (
    ConflictError, IntegrityError, SecurityViolation, SigningKey,
    append_jsonl_durable, now_ms, read_jsonl,
)


def _digest_of_request(payload: dict) -> str:
    return digest_obj({k: v for k, v in payload.items() if k != "sigs"})


class EquipmentSite:
    """One teaching point's durable equipment counter."""

    def __init__(self, site_id: str, root: str, key: SigningKey,
                 main_pub: bytes, site_pubs: dict[str, bytes],
                 roster_refs=None):
        self.site_id = site_id
        self.root = os.path.abspath(root)
        self.key = key
        self.main_pub = main_pub
        self.site_pubs = dict(site_pubs)
        self.roster_refs: set[str] = set(roster_refs or ())
        os.makedirs(self.root, exist_ok=True)
        # item_no -> custody entry (see _blank_custody)
        self.custody: dict[str, dict] = {}
        # every signed transfer document this point knows, by id
        self.tickets: dict[str, dict] = {}
        # item_no -> {handover_no: ticket_id}, the shared custody chain
        self.chain_index: dict[str, dict[int, str]] = {}
        # borrow id -> signed borrow document while still open
        self.open_borrows: dict[str, dict] = {}
        # historical lend/return pairs, keyed by borrow id
        self.loans: dict[str, dict] = {}
        self.requests: dict[str, dict] = {}
        self._lock = threading.RLock()
        self._load()

    # -- persistence -------------------------------------------------------
    def _journal(self) -> str:
        return os.path.join(self.root, "equipment-site.jsonl")

    def _commit(self, rec: dict) -> None:
        append_jsonl_durable(self._journal(), rec)
        self._replay(rec)

    def _load(self) -> None:
        for rec in read_jsonl(self._journal()):
            self._replay(rec)

    @staticmethod
    def _blank_custody(item_no: str) -> dict:
        return {"item_no": item_no, "status": NOT_HELD,
                "registration": None, "label": "",
                "handover_no": 0, "document_id": None,
                "received_handover": None, "received_tickets": [],
                "dispatched_tickets": [],
                "outbound_ticket": None, "lent_borrow_id": None,
                "loans": []}

    def _entry(self, item_no: str) -> dict:
        entry = self.custody.get(item_no)
        if entry is None:
            entry = self._blank_custody(item_no)
            self.custody[item_no] = entry
        return entry

    # -- replay ------------------------------------------------------------
    def _store_ticket(self, ticket: dict) -> bool:
        tid = ticket["ticket_id"]
        if tid in self.tickets:
            return False
        self.tickets[tid] = ticket
        self.chain_index.setdefault(ticket["item_no"], {})[
            ticket["handover_no"]] = tid
        return True

    def _replay(self, rec: dict) -> None:
        kind = rec["kind"]
        if kind == "request":
            self.requests[rec["request_id"]] = {
                "digest": rec["digest"], "response": rec["response"]}
            return
        if kind == "registration-seen":
            reg = rec["registration"]
            entry = self._entry(reg["item_no"])
            if entry["registration"] is not None and \
                    entry["registration"] != reg:
                raise IntegrityError("two registrations for one equipment item")
            entry["registration"] = reg
            entry["label"] = reg.get("label", "")
            if entry["status"] == NOT_HELD and \
                    reg["initial_custodian"] == self.site_id:
                entry["status"] = IN_STOCK
                entry["handover_no"] = 0
                entry["document_id"] = reg["registration_id"]
                entry["received_handover"] = 0
            return
        if kind == "ticket-seen":
            self._store_ticket(rec["ticket"])
            return
        if kind == "transfer-issued":
            ticket = rec["ticket"]
            self._store_ticket(ticket)
            entry = self._entry(ticket["item_no"])
            entry["status"] = IN_TRANSIT_OUT
            entry["handover_no"] = ticket["handover_no"]
            entry["document_id"] = ticket["ticket_id"]
            entry["outbound_ticket"] = ticket
            if ticket["ticket_id"] not in entry["dispatched_tickets"]:
                entry["dispatched_tickets"].append(ticket["ticket_id"])
            return
        if kind == "receipt":
            receipt = rec["receipt"]
            ticket = rec["ticket"]
            self._store_ticket(ticket)
            entry = self._entry(receipt["item_no"])
            entry["status"] = IN_STOCK
            entry["handover_no"] = ticket["handover_no"]
            entry["document_id"] = ticket["ticket_id"]
            entry["received_handover"] = ticket["handover_no"]
            if ticket["ticket_id"] not in entry["received_tickets"]:
                entry["received_tickets"].append(ticket["ticket_id"])
            if entry.get("outbound_ticket") is not None and \
                    entry["outbound_ticket"]["handover_no"] < \
                    ticket["handover_no"]:
                entry["outbound_ticket"] = None
            entry["lent_borrow_id"] = None
            return
        if kind == "borrow":
            doc = rec["borrow"]
            entry = self._entry(doc["item_no"])
            entry["status"] = LENT
            entry["lent_borrow_id"] = doc["borrow_id"]
            self.open_borrows[doc["borrow_id"]] = doc
            if rec.get("loan") is not None and \
                    doc["borrow_id"] not in self.loans:
                entry["loans"].append(dict(rec["loan"]))
                self.loans[doc["borrow_id"]] = entry["loans"][-1]
            return
        if kind == "return":
            doc = rec["return"]
            entry = self._entry(doc["item_no"])
            entry["status"] = IN_STOCK
            entry["lent_borrow_id"] = None
            self.open_borrows.pop(doc["borrow_id"], None)
            loan = next((x for x in entry["loans"]
                         if x["borrow_id"] == doc["borrow_id"]), None)
            if loan is None:
                loan = {"borrow_id": doc["borrow_id"],
                        "student_ref": doc["student_ref"],
                        "borrowed_at": rec.get("borrowed_at", 0),
                        "borrow_seq": doc.get("borrow_seq"),
                        "handover_no": doc.get("handover_no"),
                        "custody_doc": doc.get("custody_doc")}
                entry["loans"].append(loan)
            loan["returned_at"] = rec.get("returned_at", 0)
            loan["status"] = "returned"
            self.loans[doc["borrow_id"]] = loan
            return
        if kind == "borrow-ack":
            doc = rec["borrow"]
            entry = self._entry(doc["item_no"])
            for loan in entry["loans"]:
                if loan["borrow_id"] == doc["borrow_id"]:
                    loan["main_acked"] = True
            return
        if kind == "ticket-ack":
            ticket = rec["ticket"]
            entry = self._entry(ticket["item_no"])
            if ticket["ticket_id"] not in entry["received_tickets"]:
                entry["received_tickets"].append(ticket["ticket_id"])
            # The receiver confirmed that the item arrived: this point no
            # longer holds it.  Only the dispatch it actually made is closed;
            # if the item came back here later, custody stays in stock.
            if entry["status"] == IN_TRANSIT_OUT and \
                    entry["document_id"] == ticket["ticket_id"]:
                entry["status"] = NOT_HELD
                entry["outbound_ticket"] = None
            return
        raise IntegrityError(f"foreign equipment journal record {kind!r}")

    # -- request ledger ----------------------------------------------------
    def _prior(self, request_id: str, digest: str):
        prior = self.requests.get(request_id)
        if prior is None:
            return None
        if prior["digest"] != digest:
            raise ConflictError(
                f"request_id {request_id!r} reused with different content")
        return prior["response"]

    def _remember(self, request_id: str, digest: str, response: dict) -> None:
        self._commit({"kind": "request", "request_id": request_id,
                      "digest": digest, "response": response, "at": now_ms()})

    # -- queries -----------------------------------------------------------
    def status_of(self, item_no: str) -> dict:
        entry = self.custody.get(item_no)
        if entry is None or entry["status"] == NOT_HELD:
            return {"item_no": item_no, "status": NOT_HELD,
                    "held": False, "lendable": False}
        return {"item_no": item_no, "status": entry["status"],
                "held": True, "custodian": self.site_id,
                "handover_no": entry["handover_no"],
                "document_id": entry["document_id"],
                "label": entry["label"],
                "lendable": entry["status"] == IN_STOCK,
                "in_transit": entry["status"] == IN_TRANSIT_OUT,
                "lent_borrow_id": entry["lent_borrow_id"]}

    def open_borrow_for(self, item_no: str) -> dict | None:
        entry = self.custody.get(item_no)
        if entry is None or entry["lent_borrow_id"] is None:
            return None
        return self.open_borrows.get(entry["lent_borrow_id"])

    def stock(self) -> dict[str, str]:
        return {no: e["status"] for no, e in self.custody.items()
                if e["status"] != NOT_HELD}

    def custody_view(self, item_no: str) -> dict:
        entry = self.custody.get(item_no)
        if entry is None or entry["status"] == NOT_HELD:
            raise EquipmentError(f"this point does not hold {item_no}")
        return {"item_no": item_no, "registration": entry["registration"],
                "handover_no": entry["handover_no"],
                "document_id": entry["document_id"],
                "label": entry["label"],
                "received_documents": [
                    self.tickets[tid].copy()
                    for n, tid in sorted(self.chain_index.get(
                        item_no, {}).items())]}

    def received_lineage(self, item_no: str) -> list[dict]:
        entry = self.custody.get(item_no)
        if entry is None:
            raise EquipmentError(f"unknown item {item_no}")
        return [self.tickets[tid] for _n, tid in
                sorted(self.chain_index.get(item_no, {}).items())]

    # -- chain verification ------------------------------------------------
    def check_ticket(self, ticket: dict,
                     documents: list[dict] | None = None) -> dict:
        """Verify a transfer document offered to this point as receiver.

        ``documents`` are the preceding custody documents that accompany the
        physical item (a point may also already hold them from an earlier
        share).  Every hop from the main-school registration up to and
        including ``ticket`` must be present and contiguous.
        """
        check_transfer(ticket, self.site_pubs)
        if ticket["to_site"] != self.site_id:
            raise ConflictError(
                "this transfer document names another receiver")
        entry = self.custody.get(ticket["item_no"])
        if entry is None or entry["registration"] is None:
            raise EquipmentError(
                f"{ticket['item_no']} is not registered on this disk")
        index: dict[int, dict] = {}
        for doc in list(documents or []):
            if doc.get("ticket_id") == ticket["ticket_id"]:
                continue
            check_transfer(doc, self.site_pubs)
            if doc["item_no"] != ticket["item_no"]:
                raise SecurityViolation(
                    "a chain document refers to another equipment item")
            if index.get(doc["handover_no"], doc) != doc or \
                    (doc["handover_no"] in index and
                     index[doc["handover_no"]]["ticket_id"] !=
                     doc["ticket_id"]):
                raise IntegrityError(
                    "two different custody documents for one handover")
            index[doc["handover_no"]] = doc
        for tid in self.chain_index.get(ticket["item_no"], {}).values():
            doc = self.tickets.get(tid)
            if doc is None:
                continue
            existing = index.get(doc["handover_no"])
            if existing is not None and \
                    existing["ticket_id"] != doc["ticket_id"]:
                raise IntegrityError(
                    "two different custody documents for one handover")
            index[doc["handover_no"]] = doc
        index[ticket["handover_no"]] = ticket
        ordered = []
        for k in range(1, ticket["handover_no"] + 1):
            if k not in index:
                raise ConflictError(
                    "the preceding custody document for this transfer is "
                    f"missing (handover {k} of {ticket['handover_no']})")
            ordered.append(index[k])
        if ordered[-1]["ticket_id"] != ticket["ticket_id"]:
            raise IntegrityError("transfer document is not the last hop")
        state = verify_lineage(entry["registration"], ordered,
                               self.main_pub, self.site_pubs)
        if state["handover_no"] != ticket["handover_no"]:
            raise IntegrityError("custody chain length mismatch")
        return state

    def note_transfer_document(self, ticket: dict) -> None:
        """Remember a signed transfer document shared by a peer."""
        check_transfer(ticket, self.site_pubs)
        with self._lock:
            if ticket["ticket_id"] in self.tickets:
                return
            self._commit({"kind": "ticket-seen", "ticket": ticket,
                          "at": now_ms()})

    # -- registration ------------------------------------------------------
    def learn_registration(self, registration: dict) -> dict:
        """Keep the main-school registration on this point's disk."""
        reg = check_registration(registration, self.main_pub)
        with self._lock:
            entry = self._entry(reg["item_no"])
            if entry["registration"] is not None:
                if entry["registration"] != reg:
                    raise IntegrityError(
                        "a different registration for this item is on disk")
                return entry["registration"]
            self._commit({"kind": "registration-seen", "registration": reg,
                          "at": now_ms()})
            return reg

    def require_registration(self, item_no: str) -> dict:
        entry = self.custody.get(item_no)
        if entry is None or entry["registration"] is None:
            raise EquipmentError(
                f"no main-school registration for {item_no} on this disk")
        return entry["registration"]

    # -- borrow -----------------------------------------------------------
    def _is_own_student(self, student_ref: str) -> bool:
        if not student_ref or not isinstance(student_ref, str):
            return False
        if self.roster_refs and student_ref not in self.roster_refs:
            return False
        return True

    def lend(self, item_no: str, student_ref: str, request_id: str,
             now: int | None = None) -> dict:
        """Lend an in-stock item to a registered student of this point."""
        with self._lock:
            digest = _digest_of_request({"lend": item_no,
                                         "student_ref": student_ref})
            cached = self._prior(request_id, digest)
            if cached is not None:
                return cached
            entry = self.custody.get(item_no)
            if entry is None or entry["status"] == NOT_HELD:
                raise EquipmentError(f"{self.site_id} does not hold {item_no}")
            if entry["status"] == IN_TRANSIT_OUT:
                raise ConflictError(
                    f"{item_no} is in transit; no point may lend it")
            if entry["status"] == LENT:
                raise ConflictError(f"{item_no} is already lent out")
            if not self._is_own_student(student_ref):
                raise ConflictError(
                    f"{student_ref!r} is not a registered student of "
                    f"{self.site_id}")
            self.require_registration(item_no)
            borrowed_at = now if now is not None else now_ms()
            borrow_seq = max((loan.get("borrow_seq", -1)
                              for loan in entry["loans"]
                              if loan.get("handover_no") ==
                              entry["handover_no"]
                              and loan.get("custody_doc") ==
                              entry["document_id"]),
                             default=-1) + 1
            doc = make_borrow(item_no, self.site_id, student_ref,
                              entry["handover_no"], entry["document_id"],
                              borrow_seq, request_id, borrowed_at, self.key)
            self._commit({"kind": "borrow", "borrow": doc,
                          "borrow_seq": borrow_seq,
                          "borrowed_at": borrowed_at,
                          "loan": {"borrow_id": doc["borrow_id"],
                                   "borrow_seq": borrow_seq,
                                   "handover_no": entry["handover_no"],
                                   "custody_doc": entry["document_id"],
                                   "student_ref": student_ref,
                                   "borrowed_at": borrowed_at,
                                   "returned_at": None,
                                   "status": "open"},
                          "at": now_ms()})
            response = {"kind": "equipment-borrow", "borrow": doc,
                        "status": LENT, "item_no": item_no,
                        "student_ref": student_ref}
            self._remember(request_id, digest, response)
            return response

    def close_borrow(self, borrow_document: dict, request_id: str,
                     now: int | None = None) -> dict:
        """Return an item at the very point that lent it."""
        with self._lock:
            digest = _digest_of_request({"return": borrow_document})
            cached = self._prior(request_id, digest)
            if cached is not None:
                return cached
            borrow = check_borrow(borrow_document, self.site_pubs)
            if borrow["site_id"] != self.site_id:
                raise SecurityViolation(
                    "a borrow is closed only at the point that made it")
            open_doc = self.open_borrows.get(borrow["borrow_id"])
            if open_doc is None:
                if borrow["borrow_id"] in self.loans:
                    raise ConflictError("this borrow is already closed")
                raise ConflictError(
                    "this point has no such open borrow on file")
            if open_doc != borrow:
                raise IntegrityError("borrow document does not match the "
                                     "open loan on this disk")
            entry = self.custody.get(borrow["item_no"])
            if entry is None or entry["status"] != LENT:
                raise ConflictError("the item is not currently on loan here")
            if entry["lent_borrow_id"] != borrow["borrow_id"]:
                raise IntegrityError("item is lent under another borrow")
            at = now if now is not None else now_ms()
            doc = make_return(borrow, request_id, at, self.key)
            self._commit({"kind": "return", "return": doc,
                          "borrow_seq": open_doc.get("borrow_seq"),
                          "borrowed_at": open_doc.get("borrowed_at", 0),
                          "returned_at": at, "at": now_ms()})
            response = {"kind": "equipment-return", "return": doc,
                        "status": IN_STOCK, "item_no": borrow["item_no"],
                        "student_ref": borrow["student_ref"]}
            self._remember(request_id, digest, response)
            return response

    # -- transfer ----------------------------------------------------------
    def dispatch(self, item_no: str, to_site: str, request_id: str,
                 now: int | None = None) -> dict:
        """Confirm the item left this point; issue the transfer document."""
        with self._lock:
            digest = _digest_of_request({"dispatch": item_no,
                                         "to_site": to_site})
            cached = self._prior(request_id, digest)
            if cached is not None:
                return cached
            entry = self.custody.get(item_no)
            if entry is None or entry["status"] == NOT_HELD:
                raise EquipmentError(f"{self.site_id} does not hold {item_no}")
            if entry["status"] == IN_TRANSIT_OUT:
                raise ConflictError(
                    f"{item_no} has already been dispatched and is in transit")
            if entry["status"] == LENT:
                raise ConflictError(f"{item_no} is lent out and cannot be "
                                    "transferred")
            if not to_site:
                raise ConflictError("a receiving point is required")
            if to_site == self.site_id:
                raise ConflictError("cannot transfer an item to itself")
            if to_site not in self.site_pubs:
                raise ConflictError(f"unknown teaching point {to_site}")
            self.require_registration(item_no)
            at = now if now is not None else now_ms()
            ticket = make_transfer(item_no, self.site_id, to_site,
                                   entry["handover_no"] + 1,
                                   entry["document_id"],
                                   request_id, at, self.key)
            self._commit({"kind": "transfer-issued", "ticket": ticket,
                          "at": now_ms()})
            response = {"kind": "equipment-transfer-out", "ticket": ticket,
                        "status": IN_TRANSIT_OUT, "item_no": item_no,
                        "to_site": to_site}
            self._remember(request_id, digest, response)
            return response

    def pending_outbound(self) -> list[dict]:
        """Transfer documents this point issued; re-send them after restart."""
        out = []
        for entry in self.custody.values():
            for tid in entry["dispatched_tickets"]:
                ticket = self.tickets.get(tid)
                if ticket is not None and \
                        tid not in entry["received_tickets"]:
                    out.append(ticket)
        return out

    def resend_documents(self) -> list[dict]:
        """Every signed document this point has produced (restart recovery)."""
        docs = []
        for rid, prior in sorted(self.requests.items()):
            resp = prior["response"]
            doc = resp.get("ticket") or resp.get("receipt") \
                or resp.get("borrow") or resp.get("return")
            if doc is not None:
                docs.append({"request_id": rid, "document": doc})
        return docs

    # -- receipt -----------------------------------------------------------
    def stock_in(self, ticket: dict, request_id: str,
                 verify_physical: bool = True, now: int | None = None,
                 documents: list[dict] | None = None) -> dict:
        """Confirm the physical item arrived and take it into this stock.

        Re-sending the same transfer document returns the original receipt
        and never stocks the item twice.  A document for another item or
        another receiver, an old hop, or one whose chain is incomplete or
        does not end at this document is refused.
        """
        with self._lock:
            digest = _digest_of_request({"receive": ticket,
                                         "documents": documents})
            cached = self._prior(request_id, digest)
            if cached is not None:
                return cached
            if not verify_physical:
                raise ConflictError(
                    "the receiver must confirm the physical item arrived")
            # Validate the full chain before storing anything, so a bad or
            # incomplete bundle changes no state.
            self.check_ticket(ticket, documents)
            entry = self.custody.get(ticket["item_no"])
            n = ticket["handover_no"]
            if ticket["ticket_id"] in entry["received_tickets"] or \
                    ticket["ticket_id"] in entry["dispatched_tickets"] and \
                    entry["received_handover"] is not None and \
                    entry["received_handover"] >= n:
                raise ConflictError(
                    f"{ticket['ticket_id']} was already taken into stock")
            if entry["received_handover"] is not None and \
                    n <= entry["received_handover"]:
                raise ConflictError(
                    f"{ticket['ticket_id']} is an old custody record; it "
                    "cannot move the item back")
            if entry["status"] == LENT:
                raise ConflictError(
                    f"{entry['item_no']} is lent out here and cannot be "
                    "received")
            if entry["status"] == IN_TRANSIT_OUT:
                outbound = entry["outbound_ticket"]
                if not (outbound is not None and
                        outbound["to_site"] == ticket["from_site"] and
                        outbound["handover_no"] == n - 1):
                    raise ConflictError(
                        f"{entry['item_no']} is still in transit from "
                        f"{self.site_id}; it cannot be received here")
            # Store any accompanying custody documents, then the receipt.
            for doc in documents or []:
                if doc.get("ticket_id") is None:
                    continue
                if doc["ticket_id"] not in self.tickets:
                    self._commit({"kind": "ticket-seen", "ticket": doc,
                                  "at": now_ms()})
            at = now if now is not None else now_ms()
            receipt = make_receipt(ticket, request_id, at, self.key)
            self._commit({"kind": "receipt", "receipt": receipt,
                          "ticket": ticket, "at": now_ms()})
            response = {"kind": "equipment-receipt", "receipt": receipt,
                        "ticket": ticket, "status": IN_STOCK,
                        "item_no": ticket["item_no"]}
            self._remember(request_id, digest, response)
            return response

    def learn_receipt(self, receipt: dict) -> bool:
        """Note on the sender's disk that the receiver confirmed arrival."""
        with self._lock:
            entry = self.custody.get(receipt.get("item_no"))
            if entry is None:
                return False
            ticket = self.tickets.get(receipt.get("ticket_id"))
            if ticket is None:
                return False
            check_receipt(receipt, self.site_pubs, ticket=ticket)
            if ticket["ticket_id"] not in entry["received_tickets"]:
                self._commit({"kind": "ticket-ack", "ticket": ticket,
                              "at": now_ms()})
            return True

    def note_borrow_acked(self, borrow: dict) -> None:
        with self._lock:
            self._commit({"kind": "borrow-ack", "borrow": borrow,
                          "at": now_ms()})

    # -- offline report ----------------------------------------------------
    def unresolved(self) -> list[dict]:
        """Open borrows and outbound tickets this point cannot yet close."""
        out = []
        for item_no, entry in sorted(self.custody.items()):
            if entry["status"] == LENT and entry["lent_borrow_id"]:
                borrow = self.open_borrows[entry["lent_borrow_id"]]
                out.append({"item_no": item_no, "state": LENT,
                            "student_ref": borrow["student_ref"],
                            "borrow_id": borrow["borrow_id"],
                            "handover_no": borrow["handover_no"]})
            elif entry["status"] == IN_TRANSIT_OUT:
                ticket = entry["outbound_ticket"]
                if ticket is not None:
                    out.append({"item_no": item_no,
                                "state": IN_TRANSIT_OUT,
                                "to_site": ticket["to_site"],
                                "ticket_id": ticket["ticket_id"],
                                "handover_no": ticket["handover_no"]})
        return out
