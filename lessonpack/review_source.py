"""Source-site side of the blind external-grading workflow.

A source site may hand papers to the exam office only for a package it has
published *and* for which the all-collected barrier event can be built
(roster sealed, every active student has a durable submission).  For each
student it sends the ``student_ref`` (the office needs it only to pick the
matching durable submission record, then forgets it), the paper bytes read
back from its own disk, and that record's paper commitment.

The office re-hashes the bytes against the commitment, so a swapped or
tampered paper is refused, and requires the paper to be synthetic
(desensitized).  Byte-identical papers from different submissions still get
different blind codes and are graded/archived separately.

After review the site claims its student's archived score with
``(package_id, student_ref)``; the office reply is bound to the blind code
and the paper commitment the site's own journal recorded, so it can never be
attached to another student.
"""
from __future__ import annotations

import os

from .model import (
    ConflictError, IntegrityError, SecurityViolation,
    append_jsonl_durable, now_ms, read_jsonl,
)
from .review_common import (
    CLAIM, CLAIM_REPLY, HANDOFF, HANDOFF_REPLY, ROLE_OFFICE, ROLE_SITE,
    is_synthetic_paper, sha256_hex, stable_id, verify,
)


def _handoff_id(package_id: str, student_ref: str, commitment: str) -> str:
    return stable_id("HO-", {"pkg": package_id, "ref": student_ref,
                             "commitment": commitment})


class GradingSource:
    """One source teaching point's durable grading state."""

    def __init__(self, site, batch_id: str, max_score: int):
        self.site = site
        self.batch_id = batch_id
        self.max_score = int(max_score)
        self.office_pub: bytes | None = None
        self.office_id: str | None = None
        self.handoffs: dict[tuple[str, str], dict] = {}
        self.scores: dict[tuple[str, str], dict] = {}
        self._load()

    # -- persistence -------------------------------------------------------
    def _journal(self) -> str:
        return os.path.join(self.site.root, "grading.jsonl")

    def _commit(self, rec: dict) -> None:
        append_jsonl_durable(self._journal(), rec)

    def _load(self) -> None:
        for rec in read_jsonl(self._journal()):
            if rec["kind"] == "handoff-sent":
                self.office_pub = bytes.fromhex(rec["office_pub"])
                self.office_id = rec["office_id"]
                self.handoffs[(rec["package_id"],
                               rec["student_ref"])] = rec
            elif rec["kind"] == "score-claimed":
                self.scores[(rec["package_id"],
                             rec["student_ref"])] = rec
            elif rec["kind"] == "office-bound":
                self.office_pub = bytes.fromhex(rec["office_pub"])
                self.office_id = rec["office_id"]

    def bind_office(self, office_id: str, office_pub: bytes) -> None:
        if self.office_pub is not None and self.office_pub != office_pub:
            raise IntegrityError("grading office key already pinned")
        if self.office_pub is None:
            self._commit({"kind": "office-bound", "office_id": office_id,
                          "office_pub": office_pub.hex()})
        self.office_id = office_id
        self.office_pub = office_pub

    # -- handoff -----------------------------------------------------------
    def _require_collected(self, package_id: str) -> None:
        if package_id not in self.site.published:
            raise SecurityViolation("package was not published by this site")
        self.site.collected_event(package_id)   # raises until fully collected

    def eligible_refs(self, package_id: str) -> list[str]:
        self._require_collected(package_id)
        return sorted(self.site.journal.durable_refs(package_id))

    def handoff_message(self, package_id: str, student_ref: str,
                        batch_id: str | None = None,
                        max_score: int | None = None) -> dict:
        """Signed site->office handoff for one durable submission."""
        if self.office_pub is None or self.office_id is None:
            raise ConflictError("no grading office bound to this site")
        self._require_collected(package_id)
        rec = self.site.journal.record_for(package_id, student_ref)
        if rec is None:
            raise ConflictError(
                f"{student_ref} has no durable submission for {package_id}")
        raw = self.site.read_paper(package_id, student_ref)
        if sha256_hex(raw) != rec["paper_commitment"]:
            raise IntegrityError(
                "paper bytes on disk do not match the durable submission")
        if not is_synthetic_paper(raw):
            raise SecurityViolation(
                "only desensitized synthetic papers may be blind-graded")
        hid = _handoff_id(package_id, student_ref, rec["paper_commitment"])
        body = {
            "kind": "paper-handoff",
            "msg_id": "handoff:" + hid,
            "handoff_id": hid,
            "package_id": package_id,
            "source_site": self.site.site_id,
            "student_ref": student_ref,
            "paper_commitment": rec["paper_commitment"],
            "paper_bytes_hex": raw.hex(),
            "paper_kind": "synthetic",
            "sealed_complete": True,
            "batch_id": batch_id or self.batch_id,
            "max_score": self.max_score if max_score is None else max_score,
            "created_at": now_ms(),
        }
        return self.site.site_key.sign(body, HANDOFF, ROLE_SITE)

    def record_handoff_reply(self, reply: dict) -> dict:
        """Persist the blind code the office assigned to our handoff."""
        if self.office_pub is None:
            raise ConflictError("no grading office bound to this site")
        verify(reply, HANDOFF_REPLY, self.office_pub, ROLE_OFFICE)
        key = (reply["package_id"], reply["student_ref"])
        existing = self.handoffs.get(key)
        if existing is not None:
            if existing["blind_code"] != reply["blind_code"]:
                raise IntegrityError("handoff re-reply changed the blind code")
            return existing
        rec = {"kind": "handoff-sent", "msg_id": "handoff:" + reply["handoff_id"],
               "handoff_id": reply["handoff_id"],
               "package_id": reply["package_id"],
               "student_ref": reply["student_ref"],
               "paper_commitment": reply["paper_commitment"],
               "blind_code": reply["blind_code"],
               "office_id": self.office_id,
               "office_pub": self.office_pub.hex(),
               "batch_id": reply["batch_id"],
               "handed_at": now_ms()}
        self._commit(rec)
        self.handoffs[key] = rec
        return rec

    def blind_code_for(self, package_id: str, student_ref: str) -> str:
        rec = self.handoffs.get((package_id, student_ref))
        if rec is None:
            raise ConflictError("that student's paper was not handed off")
        return rec["blind_code"]

    # -- claims ------------------------------------------------------------
    def claim_message(self, package_id: str, student_ref: str) -> dict:
        if self.office_pub is None or self.office_id is None:
            raise ConflictError("no grading office bound to this site")
        rec = self.handoffs.get((package_id, student_ref))
        if rec is None:
            raise ConflictError("that student's paper was not handed off")
        cid = stable_id("CL-", {"pkg": package_id, "ref": student_ref,
                                "commitment": rec["paper_commitment"]})
        body = {"kind": "score-claim", "msg_id": "claim:" + cid,
                "claim_id": cid, "package_id": package_id,
                "source_site": self.site.site_id,
                "student_ref": student_ref,
                "blind_code": rec["blind_code"],
                "paper_commitment": rec["paper_commitment"],
                "created_at": now_ms()}
        return self.site.site_key.sign(body, CLAIM, ROLE_SITE)

    def accept_claim_reply(self, reply: dict) -> dict | None:
        """Verify and durably store an archived score for its student."""
        if self.office_pub is None:
            raise ConflictError("no grading office bound to this site")
        verify(reply, CLAIM_REPLY, self.office_pub, ROLE_OFFICE)
        key = (reply["package_id"], reply["student_ref"])
        rec = self.handoffs.get(key)
        if rec is None:
            raise SecurityViolation("claim reply for a paper never handed off")
        if reply.get("blind_code") != rec["blind_code"]:
            raise IntegrityError("claim reply is for another blind code")
        if reply.get("paper_commitment") != rec["paper_commitment"]:
            raise IntegrityError("claim reply paper commitment mismatch")
        if not reply.get("granted"):
            return None
        score = reply["score"]
        if not isinstance(score, int) or isinstance(score, bool):
            raise IntegrityError("score is not an integer")
        if not (0 <= score <= reply["max_score"]):
            raise IntegrityError("score is outside the batch maximum")
        existing = self.scores.get(key)
        if existing is not None:
            if existing["score"] != score:
                raise IntegrityError(
                    "archived score changed after the site recorded it")
            return existing
        rec2 = {"kind": "score-claimed", "claim_id": reply["claim_id"],
                "package_id": reply["package_id"],
                "student_ref": reply["student_ref"],
                "blind_code": rec["blind_code"],
                "paper_commitment": rec["paper_commitment"],
                "score": score, "max_score": reply["max_score"],
                "reply": reply, "claimed_at": now_ms()}
        self._commit(rec2)
        self.scores[key] = rec2
        return rec2

    def score_for(self, package_id: str, student_ref: str) -> dict:
        rec = self.scores.get((package_id, student_ref))
        if rec is None:
            raise ConflictError("no archived score recorded for that paper")
        return {"package_id": package_id, "student_ref": student_ref,
                "blind_code": rec["blind_code"], "score": rec["score"],
                "max_score": rec["max_score"]}
