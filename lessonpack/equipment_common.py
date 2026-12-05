"""Shared protocol pieces for equipment lending and cross-point transfer.

One batch of laboratory equipment is shared by several rural teaching
points.  The main school registers every item with a unique number and an
initial custodian.  Only the point that actually holds an item in stock may
lend it to one of its own registered students or dispatch it to another
teaching point.  Every hand-over is a signed transfer document binding the
item number, the departing point and the designated receiving point, and the
receiver only takes the item into its own stock after checking the document
and confirming that the physical item arrived.

All documents are canonical JSON signed with Ed25519.  Record identity is
deterministic:

* registration  ``EQ-REG-...``  (main school)
* transfer      ``EQ-XF-...``   (departing custodian)
* receipt       ``EQ-RC-...``   (designated receiving point)
* borrow        ``EQ-BR-...``   (lending custodian)
* return        ``EQ-RT-...``   (lending custodian, closes one borrow)

The deterministic ids make duplicates recognisable across restarts and
mailbox re-delivery.
"""
from __future__ import annotations

import hashlib

from .canonical import canonical_bytes, digest_obj
from .model import (
    ConflictError, IntegrityError, LessonPackError, SecurityViolation,
    verify_object_sig,
)

EQUIP_DOMAIN = "lessonpack/equipment-v1"

REGISTRATION = EQUIP_DOMAIN + ":registration"
TRANSFER = EQUIP_DOMAIN + ":transfer"
RECEIPT = EQUIP_DOMAIN + ":receipt"
BORROW = EQUIP_DOMAIN + ":borrow"
RETURN = EQUIP_DOMAIN + ":return"

ROLE_MAIN = "main-school"
ROLE_SITE = "custodian-site"
ROLE_RECEIVER = "receiving-site"

# Local custody states.
NOT_HELD = "not_held"          # this point neither holds nor is receiving it
IN_STOCK = "in_stock"          # physically here, lendable / transferable
LENT = "lent"                 # with one of this point's students
IN_TRANSIT_OUT = "in_transit_out"  # dispatched, no one may lend it

# Main-school reconciled states.
M_IN_STOCK = "in_stock"
M_LENT = "lent"
M_IN_TRANSIT = "in_transit"

RECORD_PREFIX = {
    "registration": "EQ-REG-",
    "transfer": "EQ-XF-",
    "receipt": "EQ-RC-",
    "borrow": "EQ-BR-",
    "return": "EQ-RT-",
}
KIND_OF_DOCUMENT = {
    "equipment-registration": "registration",
    "equipment-transfer": "transfer",
    "equipment-receipt": "receipt",
    "equipment-borrow": "borrow",
    "equipment-return": "return",
}
DOMAIN_OF_KIND = {
    "registration": REGISTRATION,
    "transfer": TRANSFER,
    "receipt": RECEIPT,
    "borrow": BORROW,
    "return": RETURN,
}
ROLE_OF_KIND = {
    "registration": ROLE_MAIN,
    "transfer": ROLE_SITE,
    "receipt": ROLE_RECEIVER,
    "borrow": ROLE_SITE,
    "return": ROLE_SITE,
}


class EquipmentError(LessonPackError):
    """Base class for equipment workflow errors."""


def is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def stable_id(prefix: str, obj) -> str:
    return prefix + hashlib.sha256(canonical_bytes(obj)).hexdigest()[:24]


def unsigned(doc: dict) -> dict:
    return {k: v for k, v in doc.items() if k != "sigs"}


def doc_digest(doc: dict) -> str:
    return digest_obj(unsigned(doc))


def verify(doc: dict, domain: str, pub: bytes, role: str) -> None:
    if not verify_object_sig(doc, domain, pub, role=role):
        raise SecurityViolation(f"invalid {role} signature on {domain}")


# ---------------------------------------------------------------------------
# Deterministic ids
# ---------------------------------------------------------------------------

def registration_id(item_no: str, initial_custodian: str, label: str,
                    registered_at: int) -> str:
    return stable_id(RECORD_PREFIX["registration"], {
        "item_no": item_no, "initial_custodian": initial_custodian,
        "label": label, "registered_at": registered_at})


def transfer_id(item_no: str, from_site: str, to_site: str, handover_no: int,
                prev_ticket: str) -> str:
    return stable_id(RECORD_PREFIX["transfer"], {
        "item_no": item_no, "from_site": from_site, "to_site": to_site,
        "handover_no": handover_no, "prev_ticket": prev_ticket})


def receipt_id(ticket_id: str, to_site: str) -> str:
    return stable_id(RECORD_PREFIX["receipt"],
                     {"ticket_id": ticket_id, "to_site": to_site})


def borrow_id(item_no: str, site_id: str, handover_no: int,
              borrow_seq: int) -> str:
    return stable_id(RECORD_PREFIX["borrow"], {
        "item_no": item_no, "site_id": site_id,
        "handover_no": handover_no, "borrow_seq": borrow_seq})


def return_id(borrow_id_value: str) -> str:
    return stable_id(RECORD_PREFIX["return"],
                     {"borrow_id": borrow_id_value})


def document_id(doc: dict) -> str:
    """Return the deterministic id carried by a signed document."""
    kind = KIND_OF_DOCUMENT.get(doc.get("kind"))
    if kind is None:
        raise IntegrityError(f"unknown equipment document {doc.get('kind')!r}")
    return doc["registration_id" if kind == "registration" else {
        "transfer": "ticket_id", "receipt": "receipt_id",
        "borrow": "borrow_id", "return": "return_id"}[kind]]


# ---------------------------------------------------------------------------
# Document construction and self-checks
# ---------------------------------------------------------------------------

def make_registration(item_no: str, initial_custodian: str, label: str,
                      registered_at: int, main_key) -> dict:
    rid = registration_id(item_no, initial_custodian, label, registered_at)
    body = {"kind": "equipment-registration", "item_no": item_no,
            "initial_custodian": initial_custodian, "label": label,
            "registered_at": registered_at, "registration_id": rid}
    return main_key.sign(body, REGISTRATION, ROLE_MAIN)


def check_registration(doc: dict, main_pub: bytes) -> dict:
    verify(doc, REGISTRATION, main_pub, ROLE_MAIN)
    if doc.get("kind") != "equipment-registration":
        raise IntegrityError("not an equipment registration")
    expected = registration_id(doc["item_no"], doc["initial_custodian"],
                               doc.get("label", ""),
                               doc.get("registered_at", 0))
    if doc.get("registration_id") != expected:
        raise IntegrityError("registration id mismatch")
    if not doc.get("item_no") or not doc.get("initial_custodian"):
        raise IntegrityError("registration needs item number and custodian")
    return doc


def make_transfer(item_no: str, from_site: str, to_site: str,
                  handover_no: int, prev_ticket: str, request_id: str,
                  issued_at: int, site_key) -> dict:
    tid = transfer_id(item_no, from_site, to_site, handover_no, prev_ticket)
    body = {"kind": "equipment-transfer", "ticket_id": tid,
            "item_no": item_no, "from_site": from_site, "to_site": to_site,
            "handover_no": handover_no, "prev_ticket": prev_ticket,
            "request_id": request_id, "issued_at": issued_at}
    return site_key.sign(body, TRANSFER, ROLE_SITE)


def check_transfer(doc: dict, site_pubs: dict) -> dict:
    from_site = doc.get("from_site")
    pub = site_pubs.get(from_site)
    if pub is None:
        raise SecurityViolation(f"transfer from unknown point {from_site!r}")
    verify(doc, TRANSFER, pub, ROLE_SITE)
    if doc.get("kind") != "equipment-transfer":
        raise IntegrityError("not an equipment transfer document")
    expected = transfer_id(doc["item_no"], doc["from_site"], doc["to_site"],
                           doc["handover_no"], doc["prev_ticket"])
    if doc.get("ticket_id") != expected:
        raise IntegrityError("transfer document id mismatch")
    if doc["from_site"] == doc["to_site"]:
        raise ConflictError("an item cannot be transferred to its own point")
    if not is_int(doc.get("handover_no")) or doc["handover_no"] < 1:
        raise IntegrityError("handover number must be a positive integer")
    return doc


def make_receipt(ticket: dict, request_id: str, received_at: int,
                 site_key) -> dict:
    rid = receipt_id(ticket["ticket_id"], ticket["to_site"])
    body = {"kind": "equipment-receipt", "receipt_id": rid,
            "ticket_id": ticket["ticket_id"],
            "item_no": ticket["item_no"], "from_site": ticket["from_site"],
            "to_site": ticket["to_site"],
            "handover_no": ticket["handover_no"],
            "request_id": request_id, "received_at": received_at}
    return site_key.sign(body, RECEIPT, ROLE_RECEIVER)


def check_receipt(doc: dict, site_pubs: dict, ticket: dict | None = None) -> dict:
    to_site = doc.get("to_site")
    pub = site_pubs.get(to_site)
    if pub is None:
        raise SecurityViolation(f"receipt from unknown point {to_site!r}")
    verify(doc, RECEIPT, pub, ROLE_RECEIVER)
    if doc.get("kind") != "equipment-receipt":
        raise IntegrityError("not an equipment receipt")
    if doc.get("receipt_id") != receipt_id(doc["ticket_id"], doc["to_site"]):
        raise IntegrityError("receipt id mismatch")
    if ticket is not None:
        for field in ("item_no", "from_site", "to_site", "handover_no",
                      "ticket_id"):
            if doc.get(field) != ticket.get(field):
                raise SecurityViolation(
                    f"receipt does not match its transfer document ({field})")
    return doc


def make_borrow(item_no: str, site_id: str, student_ref: str,
                handover_no: int, custody_doc: str, borrow_seq: int,
                request_id: str, borrowed_at: int, site_key) -> dict:
    bid = borrow_id(item_no, site_id, handover_no, borrow_seq)
    body = {"kind": "equipment-borrow", "borrow_id": bid,
            "item_no": item_no, "site_id": site_id,
            "student_ref": student_ref, "handover_no": handover_no,
            "custody_doc": custody_doc, "borrow_seq": borrow_seq,
            "request_id": request_id, "borrowed_at": borrowed_at}
    return site_key.sign(body, BORROW, ROLE_SITE)


def make_return(borrow: dict, request_id: str, returned_at: int,
                site_key) -> dict:
    rid = return_id(borrow["borrow_id"])
    body = {"kind": "equipment-return", "return_id": rid,
            "borrow_id": borrow["borrow_id"], "item_no": borrow["item_no"],
            "site_id": borrow["site_id"],
            "student_ref": borrow["student_ref"],
            "handover_no": borrow["handover_no"],
            "custody_doc": borrow["custody_doc"],
            "request_id": request_id, "returned_at": returned_at}
    return site_key.sign(body, RETURN, ROLE_SITE)


def check_borrow(doc: dict, site_pubs: dict) -> dict:
    pub = site_pubs.get(doc.get("site_id"))
    if pub is None:
        raise SecurityViolation("borrow from an unknown teaching point")
    verify(doc, BORROW, pub, ROLE_SITE)
    if doc.get("kind") != "equipment-borrow":
        raise IntegrityError("not an equipment borrow")
    expected = borrow_id(doc["item_no"], doc["site_id"],
                         doc["handover_no"], doc["borrow_seq"])
    if doc.get("borrow_id") != expected:
        raise IntegrityError("borrow id mismatch")
    if not doc.get("student_ref"):
        raise IntegrityError("borrow must name a stable student ref")
    if not is_int(doc.get("handover_no")) or doc["handover_no"] < 0:
        raise IntegrityError("bad handover number on borrow")
    return doc


def check_return(doc: dict, site_pubs: dict) -> dict:
    pub = site_pubs.get(doc.get("site_id"))
    if pub is None:
        raise SecurityViolation("return from an unknown teaching point")
    verify(doc, RETURN, pub, ROLE_SITE)
    if doc.get("kind") != "equipment-return":
        raise IntegrityError("not an equipment return")
    if doc.get("return_id") != return_id(doc["borrow_id"]):
        raise IntegrityError("return id mismatch")
    return doc


def check_document(doc: dict, main_pub: bytes, site_pubs: dict) -> str:
    """Verify any equipment document and return its record kind."""
    kind = KIND_OF_DOCUMENT.get(doc.get("kind"))
    if kind is None:
        raise IntegrityError(f"unknown equipment document {doc.get('kind')!r}")
    if kind == "registration":
        check_registration(doc, main_pub)
    elif kind == "transfer":
        check_transfer(doc, site_pubs)
    elif kind == "receipt":
        check_receipt(doc, site_pubs)
    elif kind == "borrow":
        check_borrow(doc, site_pubs)
    else:
        check_return(doc, site_pubs)
    return kind


# ---------------------------------------------------------------------------
# Lineage checks (offline, peer to peer)
# ---------------------------------------------------------------------------

def verify_lineage(registration: dict, lineage: list[dict],
                   main_pub: bytes, site_pubs: dict,
                   limit_handover: int | None = None) -> dict:
    """Verify a transfer lineage from the main-school registration.

    ``lineage`` is the ordered list of signed transfer documents that led to
    a known position (empty when it is the initial custodian).  Returns the
    final ``{custodian, handover_no, document_id, chain,
    registration, pending}``.  Every hop must extend the previous one
    exactly, so a receiver can check the whole chain while the main school is
    offline.

    ``limit_handover`` optionally stops the walk at that handover number and
    reports the remaining documents as ``pending`` (used by a receiver that
    knows only part of the chain); the returned position is then the last
    verified hop, not necessarily the true current custodian.
    """
    reg = check_registration(registration, main_pub)
    custodian = reg["initial_custodian"]
    doc_id = reg["registration_id"]
    handover = 0
    chain = []
    pending = []
    for i, ticket in enumerate(lineage):
        if limit_handover is not None and \
                ticket.get("handover_no", 0) > limit_handover:
            pending = lineage[i:]
            break
        check_transfer(ticket, site_pubs)
        if ticket.get("item_no") != reg["item_no"]:
            raise SecurityViolation("lineage transfers another equipment item")
        if ticket["from_site"] != custodian:
            raise SecurityViolation(
                "lineage does not continue from the current custodian")
        if ticket["handover_no"] != handover + 1:
            raise IntegrityError("lineage handover numbers are not contiguous")
        if ticket["prev_ticket"] != doc_id:
            raise IntegrityError("lineage predecessor link broken")
        custodian = ticket["to_site"]
        handover = ticket["handover_no"]
        doc_id = ticket["ticket_id"]
        chain.append(ticket)
    return {"custodian": custodian, "handover_no": handover,
            "document_id": doc_id, "chain": chain, "registration": reg,
            "pending": pending}


def check_transfer_against_lineage(ticket: dict, lineage_state: dict,
                                   site_pubs: dict) -> None:
    """Check that ``ticket`` is exactly the next hop after the lineage."""
    check_transfer(ticket, site_pubs)
    if ticket["from_site"] != lineage_state["custodian"]:
        raise SecurityViolation(
            "only the current custodian may dispatch this item")
    if ticket["handover_no"] != lineage_state["handover_no"] + 1:
        raise IntegrityError("transfer does not extend the handover sequence")
    if ticket["prev_ticket"] != lineage_state["document_id"]:
        raise IntegrityError("transfer does not link to the current custody "
                             "document")
