"""End-to-end equipment workflow over independent durable points + a mailbox.

Each teaching point owns its own directory (:class:`EquipmentSite`); the main
school owns a registration/reconciliation office.  The three roles exchange
only signed documents through a :class:`lessonpack.mailbox.Mailbox`, so a
point may be disconnected and keep working offline: it can receive a physical
delivery whose transfer document it already holds, and it can lend the item to
its own students, while the main school is unreachable.

The session object is disposable: rebuilding it from the same ``root`` and
the same site keys replays every journal.  Finished records and transfer
documents can be re-sent afterwards; custody that was already handed away is
never re-opened.
"""
from __future__ import annotations

import os

from .equipment_office import MainEquipmentOffice
from .equipment_site import EquipmentSite
from .mailbox import Mailbox
from .model import SigningKey


def site_endpoint(site_id: str) -> str:
    return "equipment:" + site_id


def office_endpoint() -> str:
    return "equipment-office"


class EquipmentSession:
    def __init__(self, root: str, site_keys: dict, main_key: SigningKey,
                 site_rosters: dict | None = None,
                 office_id: str = "equipment-office-1"):
        self.root = os.path.abspath(root)
        os.makedirs(self.root, exist_ok=True)
        self.mail = Mailbox(self.root)
        self.office_id = office_id
        self.site_keys = dict(site_keys)
        self.main_key = main_key
        self.site_pubs = {sid: key.public for sid, key in self.site_keys.items()}
        self.office = MainEquipmentOffice(
            office_id, os.path.join(self.root, "office"), main_key,
            self.site_pubs)
        self.sites: dict[str, EquipmentSite] = {}
        self._roster_refs = dict(site_rosters or {})
        self._wire_office()
        for sid, key in self.site_keys.items():
            self.add_site(sid, key, self._roster_refs.get(sid))
        self._wire_sites()
        # A restarted process announces every registration already on its
        # main-school journal (idempotent: the point keeps its first copy).
        for reg in self.office.registrations.values():
            self.announce_registration(reg)

    # -- construction ------------------------------------------------------
    def add_site(self, site_id: str, key: SigningKey,
                 roster_refs=None) -> EquipmentSite:
        site = EquipmentSite(site_id, os.path.join(self.root, "site-" + site_id),
                             key, self.main_key.public, self.site_pubs,
                             roster_refs=roster_refs)
        self.sites[site_id] = site
        self.mail.register(site_endpoint(site_id),
                           lambda p, s=site_id: self._site_in(p, s))
        return site

    def _wire_office(self) -> None:
        self.mail.register(office_endpoint(), self._office_in)

    def _wire_sites(self) -> None:
        # Register each point once; the office handler was wrapped in
        # dispatch-sharing.  After the office journals a record, its document
        # is shared with every point so all can verify chains offline.
        for sid in self.sites:
            self.mail.register(site_endpoint(sid),
                               lambda p, s=sid: self._site_in(p, s))

    def _share(self, doc: dict, origin: str | None = None) -> None:
        """Share one signed transfer/receipt document with every other point.

        Sharing is a *hint*: a point only ever records it and verifies the
        chain itself, so a stale or replayed document can never take custody.
        """
        tag = doc.get("ticket_id") or doc.get("receipt_id")
        for sid in self.sites:
            if sid == origin:
                continue
            self.mail.send(office_endpoint(), site_endpoint(sid),
                           {"kind": "equipment-transfer" if
                            doc.get("kind") == "equipment-transfer"
                            else "equipment-receipt",
                            "document": doc, "share": True,
                            "msg_id": "share-" + str(tag) + "-" + sid})

    # -- mailbox handlers --------------------------------------------------
    def _office_in(self, payload: dict):
        kind = payload.get("kind")
        if kind == "equipment-record":
            doc = payload["document"]
            result = self.office.record_and_ack(doc,
                                                payload.get("source_site"))
            if isinstance(doc, dict) and doc.get("kind") in (
                    "equipment-transfer", "equipment-receipt"):
                self._share(doc)
            return result
        if kind == "equipment-registration":
            self.office.receive(payload["document"], payload.get("source_site"))
            return {"kind": "equipment-main-ack", "status": "received"}
        raise ValueError(f"unexpected equipment office message {kind}")

    def _site_in(self, payload: dict, site_id: str):
        kind = payload.get("kind")
        if kind == "equipment-registration":
            site = self.sites[site_id]
            site.learn_registration(payload["document"])
            return {"kind": "equipment-site-ack", "status": "registration"}
        if kind == "equipment-transfer":
            ticket = payload["document"]
            if ticket.get("to_site") == site_id:
                self.sites[site_id].check_ticket(ticket)
            else:
                if not payload.get("share"):
                    raise ValueError("transfer document is for another point")
                self.sites[site_id].note_transfer_document(ticket)
            return {"kind": "equipment-site-ack", "status": "ticket-checked"}
        if kind == "equipment-receipt":
            self.sites[site_id].learn_receipt(payload["document"])
            return {"kind": "equipment-site-ack", "status": "receipt-learned"}
        raise ValueError(f"unexpected equipment site message {kind}")

    # -- link control ------------------------------------------------------
    def endpoint(self, name: str) -> str:
        if name in self.mail.handlers:
            return name
        if name == "office" or name == self.office_id:
            return office_endpoint()
        return site_endpoint(name)

    def disconnect(self, name: str) -> None:
        self.mail.disconnect(self.endpoint(name))

    def connect(self, name: str, deliver: bool = True) -> int:
        return self.mail.connect(self.endpoint(name), deliver=deliver)

    def start(self, deliver: bool = True) -> None:
        for name in self.mail.handlers:
            self.mail.connected[name] = True
        if deliver:
            self.deliver()

    def deliver(self, endpoints=None, duplicates: bool = False) -> int:
        if endpoints is None:
            targets = [n for n, c in self.mail.connected.items() if c]
        else:
            targets = [self.endpoint(n) for n in endpoints]
        total = 0
        for name in targets:
            if self.mail.handlers.get(name) is None:
                continue
            total += self.mail.deliver_pending(name, duplicates=duplicates)
        return total

    def pending(self, name: str) -> list[str]:
        return self.mail.pending_ids(self.endpoint(name))

    # -- main-school operations --------------------------------------------
    def register_item(self, item_no: str, initial_custodian: str,
                      label: str = "", registered_at: int | None = None,
                      announce: bool = True) -> dict:
        doc = self.office.register_item(item_no, initial_custodian, label,
                                        registered_at=registered_at)
        if announce:
            self.announce_registration(doc)
        return doc

    def announce_registration(self, doc: dict) -> int:
        sent = 0
        for sid in self.sites:
            self.mail.send(self.office_id, site_endpoint(sid),
                           {"kind": "equipment-registration",
                            "document": doc, "msg_id": "reg-"
                            + doc["registration_id"] + "-" + sid})
            sent += 1
        return sent

    # -- point operations --------------------------------------------------
    def chain_for(self, site_id: str, item_no: str) -> list[dict]:
        """The custody documents that must travel with the physical item."""
        return self.sites[site_id].received_lineage(item_no)

    def lend(self, site_id: str, item_no: str, student_ref: str,
             request_id: str, now: int | None = None,
             report: bool = True) -> dict:
        response = self.sites[site_id].lend(item_no, student_ref, request_id,
                                            now=now)
        if report:
            self.report_record(site_id, response["borrow"])
        return response

    def return_item(self, site_id: str, borrow_document: dict,
                    request_id: str, now: int | None = None,
                    report: bool = True) -> dict:
        response = self.sites[site_id].close_borrow(borrow_document, request_id,
                                                    now=now)
        if report:
            self.report_record(site_id, response["return"])
        return response

    def dispatch(self, site_id: str, item_no: str, to_site: str,
                 request_id: str, now: int | None = None,
                 report: bool = True) -> dict:
        response = self.sites[site_id].dispatch(item_no, to_site, request_id,
                                                now=now)
        if report:
            self.report_record(site_id, response["ticket"])
        return response

    def receive(self, site_id: str, ticket: dict, request_id: str,
                verify_physical: bool = True, now: int | None = None,
                report: bool = True, documents: list[dict] | None = None) -> dict:
        """Take a delivery into stock after checking the document + chain.

        ``documents`` may carry the preceding custody documents; when omitted
        the point's local chain is used (it must be complete up to ``ticket``).
        """
        response = self.sites[site_id].stock_in(
            ticket, request_id, verify_physical=verify_physical, now=now,
            documents=documents)
        if report:
            self.report_record(site_id, response["receipt"])
        return response

    # -- reporting to the main school --------------------------------------
    def report_record(self, site_id: str, document: dict) -> int:
        self.mail.send(site_endpoint(site_id), office_endpoint(),
                       {"kind": "equipment-record", "document": document,
                        "source_site": site_id,
                        "msg_id": document.get("ticket_id")
                        or document.get("receipt_id")
                        or document.get("borrow_id")
                        or document.get("return_id")})
        return 1

    def resend_all(self, site_id: str) -> int:
        """Re-send every finished record held by a point (restart recovery)."""
        sent = 0
        for entry in self.sites[site_id].resend_documents():
            self.report_record(site_id, entry["document"])
            sent += 1
        return sent

    def resend_outbound(self, site_id: str) -> int:
        sent = 0
        for ticket in self.sites[site_id].pending_outbound():
            self.mail.send(site_endpoint(site_id), office_endpoint(),
                           {"kind": "equipment-record", "document": ticket,
                            "source_site": site_id,
                            "msg_id": ticket["ticket_id"]})
            sent += 1
        return sent

    # -- queries -----------------------------------------------------------
    def overview(self) -> dict:
        return {
            "office": self.office.overview(),
            "sites": {sid: site.stock() for sid, site in self.sites.items()},
        }

    def where_is(self, item_no: str) -> dict:
        return self.office.where_is(item_no)

    def pending_review(self) -> dict:
        return self.office.pending_review()

    def unsettled_borrows(self) -> dict:
        return self.office.unsettled_borrows()

    def site_status(self, site_id: str, item_no: str) -> dict:
        return self.sites[site_id].status_of(item_no)
