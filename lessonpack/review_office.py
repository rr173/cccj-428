"""Exam-office side of blind external grading.

Owns batch settings, blind codes, the paper lifecycle and the single official
score per paper, all in an append-only durable journal.

Rules encoded here:

* A handoff is accepted only for a fully collected package, the bytes must
  hash to the commitment of that student's durable submission, and the paper
  must be synthetic (desensitized).  The office stores no student ref.
* Teacher assignment envelopes carry the blind code, the paper bytes and the
  maximum score only -- no source site, student, submission record or answer.
* Capacity counts every unfinished assignment, including a stand-in slot held
  for a replacement, and officially scored papers.  A withdrawn unscored
  assignment releases its slot.
* Replayed operations are recognised by the signed ``msg_id`` and never
  occupy capacity twice or record a second official score.
* A paper is graded and archived separately per handed-off submission, even
  when two submissions are byte-identical or come from different packages.
* Transfer: starting a replacement supersedes the old assignment but it
  keeps accepting scores until its stop is confirmed.  A late score that was
  durably registered before the close is adopted and the stand-in slot
  released.  Only once the stop is acknowledged *and* no official score
  exists may the replacement start.  Late, duplicated or out-of-order
  messages are judged from persisted facts (teacher ``seq``), never from
  arrival order; scores arriving after the stop cannot change the outcome.
"""
from __future__ import annotations

import os

from .canonical import digest_obj
from .model import (
    ConflictError, IntegrityError, SecurityViolation, SigningKey,
    append_jsonl_durable, now_ms, read_jsonl,
)
from .review_common import (
    ASSIGNMENT, CLAIM, CLAIM_REPLY, HANDOFF, HANDOFF_REPLY,
    ROLE_OFFICE, ROLE_SITE,
    ROLE_TEACHER, SCORE, STOP, STOP_ACK, check_teacher_privacy, is_int,
    new_code, sha256_hex, stable_id, verify,
)

STATE_PENDING = "pending_review"
STATE_TRANSFER = "transfer_pending"
STATE_ARCHIVED = "archived"

A_OPEN = "open"              # teacher may register; paper live or stand-in held
A_SUPERSEDED = "superseded"  # stopped by office, awaiting confirmation
A_STOPPED = "stopped"        # stop acknowledged, no score adopted
A_REPLACED = "replaced"      # superseded but its late score was adopted
A_WITHDRAWN = "withdrawn"    # unscored, explicitly given up


def assignment_id(msg_id: str, blind_code: str, teacher: str,
                  suffix: str) -> str:
    return stable_id("AS-", {"m": msg_id, "c": blind_code, "t": teacher,
                             "s": suffix})


def handoff_id_for(package_id: str, student_ref: str, commitment: str) -> str:
    return stable_id("HO-", {"pkg": package_id, "ref": student_ref,
                             "commitment": commitment})


class ExamOffice:
    def __init__(self, office_id: str, root: str, signing_key: SigningKey,
                 source_publics: dict[str, bytes],
                 teacher_publics: dict[str, bytes]):
        self.office_id = office_id
        self.root = os.path.abspath(root)
        self.key = signing_key
        self.source_publics = dict(source_publics)
        self.teacher_publics = dict(teacher_publics)
        os.makedirs(self.root, exist_ok=True)
        self.batches: dict[str, dict] = {}
        self.papers: dict[str, dict] = {}
        self.assignments: dict[str, dict] = {}
        self.claims: dict[str, dict] = {}
        self._seen: set[str] = set()
        self._by_handoff: dict[str, str] = {}
        self._load()

    # -- persistence -------------------------------------------------------
    def _journal(self) -> str:
        return os.path.join(self.root, "office.jsonl")

    def _load(self) -> None:
        for rec in read_jsonl(self._journal()):
            self._replay(rec)

    def _commit(self, rec: dict) -> None:
        append_jsonl_durable(self._journal(), rec)
        self._replay(rec)

    def _replay(self, rec: dict) -> None:
        if rec.get("msg_id"):
            self._seen.add(rec["msg_id"])
        kind = rec["kind"]
        if kind == "batch":
            self.batches[rec["batch_id"]] = {
                "batch_id": rec["batch_id"], "max_score": rec["max_score"],
                "teacher_capacity": rec["teacher_capacity"],
                "created_at": rec.get("created_at", 0)}
        elif kind == "handoff":
            code = rec["blind_code"]
            if code in self.papers:
                if self.papers[code]["handoff_id"] != rec["handoff_id"]:
                    raise IntegrityError("blind code collision")
                return
            self.papers[code] = {
                "blind_code": code, "handoff_id": rec["handoff_id"],
                "package_id": rec["package_id"],
                "source_site": rec["source_site"],
                "paper_commitment": rec["paper_commitment"],
                "paper_bytes": rec["paper_bytes"],
                "batch_id": rec["batch_id"], "max_score": rec["max_score"],
                "state": STATE_PENDING, "assignment_id": None,
                "old_assignment_id": None, "official_score": None,
                "stop_acked": False, "handed_at": rec.get("at", 0)}
            self._by_handoff[rec["handoff_id"]] = code
        elif kind == "assign":
            a = {"assignment_id": rec["assignment_id"],
                 "msg_id": rec["msg_id"], "batch_id": rec["batch_id"],
                 "blind_code": rec["blind_code"], "teacher": rec["teacher"],
                 "kind_of": rec["kind_of"], "held": bool(rec.get("held")),
                 "state": A_OPEN, "official": False,
                 "superseded_by": None,
                 "supersedes": rec.get("supersedes"),
                 "closing_seq": None}
            self.assignments[a["assignment_id"]] = a
            p = self.papers[a["blind_code"]]
            if a["kind_of"] == "initial":
                p["assignment_id"] = a["assignment_id"]
            else:
                p["state"] = STATE_TRANSFER
                p["old_assignment_id"] = a.get("supersedes")
                old = self.assignments.get(a.get("supersedes"))
                if old is not None:
                    old["superseded_by"] = a["assignment_id"]
        elif kind == "assign_state":
            a = self.assignments.get(rec["assignment_id"])
            if a is None:
                raise IntegrityError("state update for unknown assignment")
            a["state"] = rec["state"]
            if "closing_seq" in rec:
                a["closing_seq"] = rec["closing_seq"]
            if "superseded_by" in rec:
                a["superseded_by"] = rec["superseded_by"]
        elif kind == "paper_state":
            p = self.papers.get(rec["blind_code"])
            if p is None:
                raise IntegrityError("state update for unknown paper")
            p["state"] = rec["state"]
            if "stop_acked" in rec:
                p["stop_acked"] = rec["stop_acked"]
            if "assignment_id" in rec:
                p["assignment_id"] = rec["assignment_id"]
        elif kind == "score_official":
            p = self.papers.get(rec["blind_code"])
            if p is None:
                raise IntegrityError("score for unknown paper")
            p["official_score"] = dict(rec["score"])
            p["state"] = STATE_ARCHIVED
            a = self.assignments[rec["score"]["assignment_id"]]
            a["official"] = True
        elif kind == "claim_reply":
            self.claims[rec["claim_id"]] = rec["reply"]
        else:
            raise IntegrityError(f"foreign office journal record {kind!r}")

    # -- batch settings ----------------------------------------------------
    def set_batch(self, batch_id: str, max_score: int,
                  teacher_capacity: int, created_at: int = 0) -> dict:
        if not is_int(max_score) or max_score < 0:
            raise ConflictError("max_score must be a non-negative integer")
        if not is_int(teacher_capacity) or teacher_capacity < 1:
            raise ConflictError("teacher_capacity must be a positive integer")
        existing = self.batches.get(batch_id)
        if existing is not None:
            if (existing["max_score"] != max_score or
                    existing["teacher_capacity"] != teacher_capacity):
                raise ConflictError("batch settings are already final")
            return dict(existing)
        self._commit({"kind": "batch", "batch_id": batch_id,
                      "max_score": max_score,
                      "teacher_capacity": teacher_capacity,
                      "created_at": created_at})
        return dict(self.batches[batch_id])

    def batch(self, batch_id: str) -> dict:
        b = self.batches.get(batch_id)
        if b is None:
            raise ConflictError(f"unknown batch {batch_id}")
        return dict(b)

    # -- handoffs ----------------------------------------------------------
    def _handoff_reply(self, hid: str, msg: dict, code: str,
                       duplicate: bool) -> dict:
        body = {"kind": "handoff-reply", "handoff_id": hid,
                "package_id": msg["package_id"],
                "student_ref": msg["student_ref"],
                "paper_commitment": msg["paper_commitment"],
                "batch_id": msg["batch_id"], "blind_code": code,
                "duplicate": duplicate,
                "msg_id": "handoff-reply:" + hid}
        return self.key.sign(body, HANDOFF_REPLY, ROLE_OFFICE)

    def receive_handoff(self, msg: dict) -> dict:
        pub = self.source_publics.get(msg.get("source_site"))
        if pub is None:
            raise SecurityViolation("unknown source site")
        verify(msg, HANDOFF, pub, ROLE_SITE)
        hid = msg["handoff_id"]
        if hid in self._by_handoff:
            code = self._by_handoff[hid]
            p = self.papers[code]
            if p["paper_commitment"] != msg["paper_commitment"] or \
                    p["package_id"] != msg["package_id"]:
                raise IntegrityError("handoff replay changed its contents")
            return self._handoff_reply(hid, msg, code, True)
        batch = self.batch(msg["batch_id"])
        if msg["max_score"] != batch["max_score"]:
            raise SecurityViolation("handoff max_score differs from the batch")
        if msg.get("paper_kind") != "synthetic":
            raise SecurityViolation(
                "only synthetic desensitized papers may be graded")
        if not msg.get("sealed_complete"):
            raise SecurityViolation(
                "package is not fully collected; no handoff allowed")
        raw = bytes.fromhex(msg["paper_bytes_hex"])
        if sha256_hex(raw) != msg["paper_commitment"]:
            raise IntegrityError("handoff paper bytes do not match commitment")
        code = new_code("BC-")
        self._commit({"kind": "handoff", "msg_id": msg["msg_id"],
                      "handoff_id": hid, "blind_code": code,
                      "package_id": msg["package_id"],
                      "source_site": msg["source_site"],
                      "paper_commitment": msg["paper_commitment"],
                      "paper_bytes": msg["paper_bytes_hex"],
                      "batch_id": msg["batch_id"],
                      "max_score": msg["max_score"], "at": now_ms()})
        return self._handoff_reply(hid, msg, code, False)

    # -- capacity ----------------------------------------------------------
    def teacher_workload(self, teacher_id: str, batch_id: str | None = None
                         ) -> list[str]:
        """Assignments occupying one capacity slot for this teacher.

        Counted: open assignments (awaiting work, in review, or a held
        stand-in slot), superseded assignments still waiting for their stop
        confirmation (they may still take a late score), and officially
        scored papers.  Not counted: a stopped or withdrawn assignment
        without a score (its slot was released).
        """
        used = []
        for aid, a in self.assignments.items():
            if a["teacher"] != teacher_id:
                continue
            if batch_id is not None and a["batch_id"] != batch_id:
                continue
            if a["state"] == A_OPEN:
                used.append(aid)
            elif a["state"] == A_SUPERSEDED:
                used.append(aid)
            elif a["official"]:
                used.append(aid)
        return used

    def capacity_used(self, teacher_id: str, batch_id: str) -> int:
        return len(self.teacher_workload(teacher_id, batch_id))

    def has_free_slot(self, teacher_id: str, batch_id: str) -> bool:
        return self.capacity_used(teacher_id, batch_id) < \
            self.batch(batch_id)["teacher_capacity"]

    # -- assignment --------------------------------------------------------
    def assign(self, batch_id: str, blind_code: str, teacher_id: str,
               msg_id: str | None = None) -> dict:
        """Assign one paper to one external teacher (idempotent per msg_id)."""
        batch = self.batch(batch_id)
        paper = self._paper(blind_code)
        msg_id = msg_id or digest_obj({"a": batch_id, "c": blind_code,
                                       "t": teacher_id, "n": now_ms()})
        for a in self.assignments.values():
            if a["msg_id"] == msg_id:
                return dict(a)   # replay: same slot, no new capacity
        if paper["batch_id"] != batch_id:
            raise ConflictError("paper belongs to another batch")
        if paper["state"] != STATE_PENDING:
            raise ConflictError("paper is not awaiting review")
        if paper["assignment_id"] is not None:
            raise ConflictError("paper is already assigned")
        if teacher_id not in self.teacher_publics:
            raise ConflictError(f"unknown teacher {teacher_id}")
        if not self.has_free_slot(teacher_id, batch_id):
            raise ConflictError(
                f"teacher {teacher_id} is at capacity; another assignment "
                f"would not fit")
        aid = assignment_id(msg_id, blind_code, teacher_id, "initial")
        self._commit({"kind": "assign", "assignment_id": aid,
                      "msg_id": msg_id, "batch_id": batch_id,
                      "blind_code": blind_code, "teacher": teacher_id,
                      "kind_of": "initial", "at": now_ms()})
        return dict(self.assignments[aid])

    def assignment_envelope(self, assignment_id_: str) -> dict:
        """Signed teacher envelope: code, paper bytes, max score only."""
        a = self.assignments[assignment_id_]
        p = self.papers[a["blind_code"]]
        body = {"kind": "teacher-assignment",
                "assignment_id": assignment_id_,
                "blind_code": a["blind_code"],
                "paper_bytes_hex": p["paper_bytes"],
                "max_score": p["max_score"],
                "office_id": self.office_id,
                "msg_id": "assignment:" + assignment_id_}
        check_teacher_privacy(body)
        return self.key.sign(body, ASSIGNMENT, ROLE_OFFICE)

    def undelivered_assignments(self) -> list[str]:
        """Assignments that should exist on a teacher but might not yet."""
        return [aid for aid, a in self.assignments.items()
                if a["state"] in (A_OPEN,) and not a["held"]]

    def _paper(self, blind_code: str) -> dict:
        p = self.papers.get(blind_code)
        if p is None:
            raise ConflictError(f"unknown blind code {blind_code}")
        return p

    # -- scores ------------------------------------------------------------
    def receive_score(self, msg: dict) -> dict:
        """Adopt at most one official score per paper; replays are no-ops."""
        pub = self.teacher_publics.get(msg.get("teacher"))
        if pub is None:
            raise SecurityViolation("unknown teacher")
        verify(msg, SCORE, pub, ROLE_TEACHER)
        a = self.assignments.get(msg["assignment_id"])
        if a is None or a["teacher"] != msg["teacher"] or \
                a["blind_code"] != msg["blind_code"]:
            raise SecurityViolation("score does not belong to that assignment")
        paper = self._paper(a["blind_code"])
        if paper["official_score"] is not None:
            same = paper["official_score"]["teacher_msg_id"] == msg["msg_id"]
            return {"kind": "score-reply", "accepted": bool(same),
                    "reason": "paper is already archived"}
        if msg["msg_id"] in self._seen:
            return {"kind": "score-reply", "accepted": True,
                    "reason": "score was already recorded"}
        if a["state"] not in (A_OPEN, A_SUPERSEDED, A_STOPPED):
            return {"kind": "score-reply", "accepted": False,
                    "reason": "assignment no longer accepts scores"}
        if a["state"] in (A_SUPERSEDED, A_STOPPED) and \
                not self._registered_before_close(msg, a):
            return {"kind": "score-reply", "accepted": False,
                    "reason": "score arrived after the assignment stopped"}
        value = msg["score"]
        if not is_int(value) or not (0 <= value <= paper["max_score"]):
            raise SecurityViolation(
                f"score must be an integer in [0, {paper['max_score']}]")
        self._commit({
            "kind": "score_official", "msg_id": msg["msg_id"],
            "blind_code": a["blind_code"],
            "score": {"value": value, "teacher": msg["teacher"],
                      "assignment_id": a["assignment_id"],
                      "teacher_msg_id": msg["msg_id"],
                      "teacher_seq": msg.get("seq"),
                      "registered_at": msg.get("registered_at", 0)},
            "at": now_ms()})
        self._adopt_cleanup(a)
        return {"kind": "score-reply", "accepted": True,
                "reason": "official score adopted"}

    def _registered_before_close(self, msg: dict, a: dict) -> bool:
        """Did the teacher persist this score before the stop closed it?

        While the office has not yet heard the stop confirmation the old
        teacher may still be accepting locally, so an in-flight score is
        legitimate.  Once ``closing_seq`` is known (the last teacher record
        before the close), only a score persisted at or before it counts;
        anything that was written after the close cannot change the outcome.
        """
        seq = msg.get("seq")
        if not is_int(seq):
            return False
        closing = a.get("closing_seq")
        if closing is None:
            return True   # stop not confirmed yet: still accepting
        return seq <= closing

    def _adopt_cleanup(self, adopted: dict) -> None:
        """An adopted score finalises the paper; free or void all stand-ins."""
        if adopted["state"] in (A_SUPERSEDED, A_STOPPED):
            self._commit({"kind": "assign_state",
                          "assignment_id": adopted["assignment_id"],
                          "state": A_REPLACED})
        for other in self.assignments.values():
            if other["blind_code"] != adopted["blind_code"]:
                continue
            if other["assignment_id"] == adopted["assignment_id"]:
                continue
            if other["state"] in (A_OPEN, A_SUPERSEDED) and \
                    not other["official"]:
                # The held stand-in (or an already-started replacement) is
                # void: the paper is archived under the old assignment.
                self._commit({"kind": "assign_state",
                              "assignment_id": other["assignment_id"],
                              "state": A_REPLACED})
                p = self._paper(other["blind_code"])
                if p["state"] == STATE_TRANSFER:
                    self._commit({"kind": "paper_state",
                                  "blind_code": other["blind_code"],
                                  "state": STATE_ARCHIVED,
                                  "stop_acked": True})

    # -- transfer / withdrawal --------------------------------------------
    def start_transfer(self, blind_code: str, new_teacher: str,
                       msg_id: str | None = None) -> dict:
        """Supersede the live assignment and hold a stand-in slot."""
        paper = self._paper(blind_code)
        if paper["state"] != STATE_PENDING:
            raise ConflictError("only an in-review paper can be transferred")
        old_aid = paper.get("assignment_id")
        if old_aid is None:
            raise ConflictError("paper has not been assigned yet")
        old = self.assignments[old_aid]
        if old["state"] != A_OPEN:
            raise ConflictError("the old assignment is already stopped")
        if new_teacher not in self.teacher_publics:
            raise ConflictError(f"unknown teacher {new_teacher}")
        msg_id = msg_id or stable_id("TR-", {"c": blind_code,
                                              "t": new_teacher,
                                              "at": now_ms()})
        for a in self.assignments.values():
            if a["msg_id"] == msg_id:
                return dict(a)
        if not self.has_free_slot(new_teacher, paper["batch_id"]):
            raise ConflictError(
                f"teacher {new_teacher} cannot hold a stand-in slot")
        new_aid = assignment_id(msg_id, blind_code, new_teacher, "replacement")
        self._commit({"kind": "assign_state", "assignment_id": old_aid,
                      "state": A_SUPERSEDED, "msg_id": msg_id,
                      "superseded_by": new_aid})
        self._commit({"kind": "assign", "assignment_id": new_aid,
                      "msg_id": msg_id, "batch_id": paper["batch_id"],
                      "blind_code": blind_code, "teacher": new_teacher,
                      "kind_of": "replacement", "held": True,
                      "supersedes": old_aid, "at": now_ms()})
        return dict(self.assignments[new_aid])

    def stop_request(self, old_assignment_id: str) -> dict:
        """Office -> teacher: stop accepting scores for the old assignment."""
        old = self.assignments[old_assignment_id]
        body = {"kind": "stop-request", "assignment_id": old_assignment_id,
                "blind_code": old["blind_code"],
                "msg_id": "stop:" + old_assignment_id}
        return self.key.sign(body, STOP, ROLE_OFFICE)

    def receive_stop_ack(self, msg: dict) -> dict:
        """Teacher confirms the old assignment stopped accepting scores.

        Only this unlocks the replacement, and only when no official score
        exists.  Duplicate / out-of-order / late acks are judged from facts.
        """
        pub = self.teacher_publics.get(msg.get("teacher"))
        if pub is None:
            raise SecurityViolation("unknown teacher")
        verify(msg, STOP_ACK, pub, ROLE_TEACHER)
        a = self.assignments.get(msg["assignment_id"])
        if a is None or a["teacher"] != msg["teacher"]:
            raise SecurityViolation("stop confirmation for a foreign assignment")
        if a["state"] in (A_STOPPED, A_REPLACED, A_WITHDRAWN):
            return {"kind": "stop-reply", "assignment_id": a["assignment_id"],
                    "state": a["state"], "duplicate": True}
        if a["official"]:
            # The paper was archived by a late score; keep it final.
            self._commit({"kind": "assign_state",
                          "assignment_id": a["assignment_id"],
                          "state": A_REPLACED,
                          "closing_seq": msg["closed_seq"]})
            return {"kind": "stop-reply", "assignment_id": a["assignment_id"],
                    "state": A_REPLACED, "duplicate": False}
        self._commit({"kind": "assign_state", "assignment_id": a["assignment_id"],
                      "state": A_STOPPED,
                      "closing_seq": msg["closed_seq"],
                      "msg_id": msg["msg_id"]})
        paper = self._paper(a["blind_code"])
        if paper["official_score"] is None and paper["state"] == STATE_TRANSFER:
            repl = self._replacement_of(a["assignment_id"])
            if repl is not None:
                self._commit({"kind": "paper_state",
                              "blind_code": a["blind_code"],
                              "state": STATE_PENDING, "stop_acked": True,
                              "assignment_id": repl["assignment_id"]})
                self._commit({"kind": "assign_state",
                              "assignment_id": repl["assignment_id"],
                              "state": A_OPEN, "held": False})
            else:
                self._commit({"kind": "paper_state",
                              "blind_code": a["blind_code"],
                              "state": STATE_PENDING, "stop_acked": True,
                              "assignment_id": None})
        return {"kind": "stop-reply", "assignment_id": a["assignment_id"],
                "state": a["state"], "duplicate": False}

    def _replacement_of(self, old_aid: str) -> dict | None:
        old = self.assignments[old_aid]
        for a in self.assignments.values():
            if a["blind_code"] == old["blind_code"] and \
                    a["assignment_id"] != old_aid and \
                    a["state"] == A_OPEN and a["kind_of"] == "replacement":
                return a
        return None

    def withdraw(self, assignment_id_: str, reason: str = "teacher left"
                 ) -> dict:
        """Release the slot of an unscored assignment (e.g. a stand-in)."""
        a = self.assignments.get(assignment_id_)
        if a is None:
            raise ConflictError("unknown assignment")
        if a["official"]:
            raise ConflictError("an archived paper cannot be withdrawn")
        if a["state"] not in (A_OPEN, A_SUPERSEDED):
            return dict(a)
        self._commit({"kind": "assign_state", "assignment_id": assignment_id_,
                      "state": A_WITHDRAWN, "reason": reason})
        paper = self._paper(a["blind_code"])
        if paper["state"] == STATE_TRANSFER and \
                paper["old_assignment_id"] == assignment_id_:
            self._commit({"kind": "paper_state",
                          "blind_code": a["blind_code"],
                          "state": STATE_PENDING, "stop_acked": True,
                          "assignment_id": None})
        elif paper["state"] == STATE_PENDING and \
                paper["assignment_id"] == assignment_id_:
            self._commit({"kind": "paper_state",
                          "blind_code": a["blind_code"],
                          "state": STATE_PENDING, "assignment_id": None})
        return dict(self.assignments[assignment_id_])

    # -- queries -----------------------------------------------------------
    def paper_state(self, blind_code: str) -> dict:
        p = self._paper(blind_code)
        return {"blind_code": blind_code, "package_id": p["package_id"],
                "state": p["state"],
                "official_score": None if p["official_score"] is None
                else p["official_score"]["value"],
                "assignment_id": p["assignment_id"],
                "old_assignment_id": p["old_assignment_id"],
                "stop_acked": p["stop_acked"]}

    def batch_overview(self, batch_id: str) -> dict:
        batch = self.batch(batch_id)
        codes = sorted(c for c, p in self.papers.items()
                       if p["batch_id"] == batch_id)
        states = {c: self.papers[c]["state"] for c in codes}
        return {"batch_id": batch_id, "max_score": batch["max_score"],
                "teacher_capacity": batch["teacher_capacity"],
                "papers": codes, "states": states,
                "pending_review": sum(1 for s in states.values()
                                      if s == STATE_PENDING),
                "transfer_pending": sum(1 for s in states.values()
                                        if s == STATE_TRANSFER),
                "archived": sum(1 for s in states.values()
                                if s == STATE_ARCHIVED)}

    # -- source-site claims ------------------------------------------------
    def answer_claim(self, msg: dict) -> dict:
        """Source site claims the archived score of its own paper."""
        pub = self.source_publics.get(msg.get("source_site"))
        if pub is None:
            raise SecurityViolation("unknown source site")
        verify(msg, CLAIM, pub, ROLE_SITE)
        prior = self.claims.get(msg["claim_id"])
        if prior is not None:
            return prior
        hid = handoff_id_for(msg["package_id"], msg["student_ref"],
                             msg["paper_commitment"])
        code = self._by_handoff.get(hid)
        paper = self.papers.get(code) if code else None
        if paper is None or paper["package_id"] != msg["package_id"] or \
                paper["source_site"] != msg["source_site"] or \
                paper["paper_commitment"] != msg["paper_commitment"] or \
                paper["state"] != STATE_ARCHIVED:
            body = {"kind": "claim-reply", "claim_id": msg["claim_id"],
                    "package_id": msg["package_id"],
                    "student_ref": msg["student_ref"],
                    "blind_code": msg.get("blind_code", ""),
                    "paper_commitment": msg["paper_commitment"],
                    "granted": False,
                    "reason": "no archived score for this paper",
                    "msg_id": "claim-reply:" + msg["claim_id"]}
            reply = self.key.sign(body, CLAIM_REPLY, ROLE_OFFICE)
            self._commit({"kind": "claim_reply", "msg_id": body["msg_id"],
                          "claim_id": msg["claim_id"], "reply": reply})
            return reply
        body = {"kind": "claim-reply", "claim_id": msg["claim_id"],
                "package_id": msg["package_id"],
                "student_ref": msg["student_ref"],
                "blind_code": code,
                "paper_commitment": msg["paper_commitment"],
                "score": paper["official_score"]["value"],
                "max_score": paper["max_score"], "granted": True,
                "msg_id": "claim-reply:" + msg["claim_id"]}
        reply = self.key.sign(body, CLAIM_REPLY, ROLE_OFFICE)
        self._commit({"kind": "claim_reply", "msg_id": body["msg_id"],
                      "claim_id": msg["claim_id"], "reply": reply})
        return reply
