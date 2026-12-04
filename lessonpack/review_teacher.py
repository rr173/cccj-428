"""External-teacher side of blind grading.

The teacher's durable directory holds only what the office sent:

* blind codes and the synthetic paper bytes that came with them,
* the batch maximum score,
* assignments it can still register scores for,
* scores it has registered (written durably *before* the office hears),
* stop confirmations for superseded assignments.

The teacher never learns the source site, the student, the original
submission record or the answer.  Assignment envelopes carrying such fields
are refused by :func:`check_teacher_privacy`; there is no endpoint that
returns them.

A score may be registered while disconnected.  Registration succeeds once
the durable local write and fsync complete; the callback may be sent later
(or resubmitted after a reboot).  Re-registering the same operation (same
``msg_id``) is a no-op and keeps one durable record.

Every journal record carries a monotonic ``seq``.  A stop confirmation
reports ``closed_seq``: the last record written when the assignment closed.
The office uses that -- not wall-clock or arrival order -- to decide whether
a late-arriving score was durably registered before the stop.
"""
from __future__ import annotations

import os
import secrets

from .model import (
    ConflictError, IntegrityError, SecurityViolation, SigningKey,
    append_jsonl_durable, now_ms, read_jsonl,
)
from .review_common import (
    ASSIGNMENT, ROLE_OFFICE, ROLE_TEACHER, SCORE, STOP, STOP_ACK,
    check_teacher_privacy, is_int, verify,
)


class ExternalTeacher:
    def __init__(self, teacher_id: str, root: str, signing_key: SigningKey,
                 office_pub: bytes):
        self.teacher_id = teacher_id
        self.root = os.path.abspath(root)
        self.key = signing_key
        self.office_pub = office_pub
        os.makedirs(self.root, exist_ok=True)
        self.assignments: dict[str, dict] = {}
        self.scores: dict[str, dict] = {}
        self.closed: set[str] = set()
        self.closed_seq: dict[str, int] = {}
        self.acked: set[str] = set()
        self._seq = 0
        self._load()

    # -- persistence -------------------------------------------------------
    def _journal(self) -> str:
        return os.path.join(self.root, "teacher.jsonl")

    def _load(self) -> None:
        for rec in read_jsonl(self._journal()):
            self._seq = max(self._seq, int(rec.get("seq", 0)))
            kind = rec["kind"]
            if kind == "accepted-assignment":
                self.assignments[rec["assignment_id"]] = rec
            elif kind == "score-registered":
                self.scores[rec["assignment_id"]] = rec
            elif kind == "assignment-closed":
                self.closed.add(rec["assignment_id"])
                self.closed_seq[rec["assignment_id"]] = rec["closed_seq"]
            elif kind == "callback-acked":
                self.acked.add(rec["assignment_id"])
            else:
                raise IntegrityError(f"foreign teacher record {kind!r}")

    def _commit(self, rec: dict) -> dict:
        self._seq += 1
        rec["seq"] = self._seq
        append_jsonl_durable(self._journal(), rec)
        kind = rec["kind"]
        if kind == "accepted-assignment":
            self.assignments[rec["assignment_id"]] = rec
        elif kind == "score-registered":
            self.scores[rec["assignment_id"]] = rec
        elif kind == "assignment-closed":
            self.closed.add(rec["assignment_id"])
            self.closed_seq[rec["assignment_id"]] = rec["closed_seq"]
        elif kind == "callback-acked":
            self.acked.add(rec["assignment_id"])
        return rec

    # -- receiving work ----------------------------------------------------
    def receive_assignment(self, envelope: dict) -> dict:
        """Accept an assignment: blind code, paper bytes, max score only."""
        verify(envelope, ASSIGNMENT, self.office_pub, ROLE_OFFICE)
        check_teacher_privacy(envelope)
        max_score = envelope["max_score"]
        if not is_int(max_score) or max_score < 0:
            raise SecurityViolation("assignment max score is not an integer")
        aid = envelope["assignment_id"]
        existing = self.assignments.get(aid)
        if existing is not None:
            if existing["blind_code"] != envelope["blind_code"] or \
                    existing["paper_bytes_hex"] != \
                    envelope["paper_bytes_hex"]:
                raise IntegrityError("assignment replay changed its contents")
            return {"kind": "assignment-accepted", "assignment_id": aid,
                    "duplicate": True}
        self._commit({"kind": "accepted-assignment", "assignment_id": aid,
                      "msg_id": envelope["msg_id"],
                      "blind_code": envelope["blind_code"],
                      "paper_bytes_hex": envelope["paper_bytes_hex"],
                      "max_score": max_score,
                      "received_at": now_ms()})
        return {"kind": "assignment-accepted", "assignment_id": aid,
                "duplicate": False}

    def worklist(self) -> list[dict]:
        """Everything this teacher holds, with no source/student data."""
        out = []
        for aid, rec in sorted(self.assignments.items()):
            out.append({"assignment_id": aid,
                        "blind_code": rec["blind_code"],
                        "paper_bytes": bytes.fromhex(rec["paper_bytes_hex"]),
                        "max_score": rec["max_score"],
                        "closed": aid in self.closed,
                        "score": self.scores.get(aid, {}).get("score")})
        return out

    def read_paper(self, assignment_id: str) -> bytes:
        rec = self.assignments.get(assignment_id)
        if rec is None:
            raise ConflictError("no such assignment on this teacher")
        return bytes.fromhex(rec["paper_bytes_hex"])

    # -- registering scores ------------------------------------------------
    def register_score(self, assignment_id: str, score: int,
                       msg_id: str | None = None,
                       registered_at: int = 0) -> dict:
        """Durably register a score (works offline); returns the callback."""
        rec = self.assignments.get(assignment_id)
        if rec is None:
            raise ConflictError(
                "this teacher did not receive that assignment")
        if assignment_id in self.closed:
            raise ConflictError("assignment has stopped accepting scores")
        if not is_int(score):
            raise ConflictError("score must be an integer")
        if not (0 <= score <= rec["max_score"]):
            raise ConflictError(
                f"score must be between 0 and {rec['max_score']}")
        msg_id = msg_id or ("score:" + assignment_id + ":" +
                            secrets.token_hex(6))
        prior = self.scores.get(assignment_id)
        if prior is not None:
            if prior["score"] != score or prior["msg_id"] != msg_id:
                raise ConflictError(
                    "a different score is already registered durably for "
                    "this assignment")
            return self._score_message(prior)
        record = self._commit(
            {"kind": "score-registered", "assignment_id": assignment_id,
             "msg_id": msg_id, "blind_code": rec["blind_code"],
             "score": score, "max_score": rec["max_score"],
             "registered_at": registered_at or now_ms()})
        return self._score_message(record)

    def _score_message(self, record: dict) -> dict:
        body = {"kind": "teacher-score", "msg_id": record["msg_id"],
                "assignment_id": record["assignment_id"],
                "teacher": self.teacher_id,
                "blind_code": record["blind_code"],
                "score": record["score"],
                "max_score": record["max_score"],
                "registered_at": record["registered_at"],
                "seq": record["seq"]}
        return self.key.sign(body, SCORE, ROLE_TEACHER)

    def pending_callbacks(self) -> list[dict]:
        """Every durable score whose callback the office has not acked."""
        return [self._score_message(rec) for aid, rec in self.scores.items()
                if aid not in self.acked]

    def note_callback_acked(self, assignment_id: str) -> None:
        if assignment_id not in self.acked:
            self._commit({"kind": "callback-acked",
                          "assignment_id": assignment_id})

    # -- stop handling -----------------------------------------------------
    def receive_stop(self, request: dict) -> dict:
        """Office stopped this assignment; close and confirm back."""
        verify(request, STOP, self.office_pub, ROLE_OFFICE)
        aid = request["assignment_id"]
        if aid not in self.assignments:
            raise ConflictError(
                "stop for an assignment this teacher never received")
        if aid not in self.closed:
            # ``closed_seq`` is the last record written *before* the close:
            # a score with a larger seq was persisted after it and cannot
            # change the outcome.
            self._commit({"kind": "assignment-closed", "assignment_id": aid,
                          "closed_seq": self._seq, "closed_at": now_ms()})
        body = {"kind": "stop-ack", "msg_id": "stop-ack:" + aid,
                "assignment_id": aid, "teacher": self.teacher_id,
                "blind_code": self.assignments[aid]["blind_code"],
                "closed_seq": self.closed_seq[aid],
                "closed_at": now_ms()}
        return self.key.sign(body, STOP_ACK, ROLE_TEACHER)

    def accepts(self, assignment_id: str) -> bool:
        return assignment_id in self.assignments and \
            assignment_id not in self.closed

    def score_of(self, assignment_id: str) -> int | None:
        rec = self.scores.get(assignment_id)
        return None if rec is None else rec["score"]

    def has_score(self, assignment_id: str) -> bool:
        return assignment_id in self.scores
