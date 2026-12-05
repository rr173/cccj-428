"""Shared helpers for the make-up examination (补考排场) workflow.

Three roles take part, each with its own durable directory:

* **source teaching point** -- owns the printed lesson packages and the
  formally archived grading scores; it files one registration per student and
  later hands the student their per-subject check-in credentials.
* **exam office** -- owns the make-up round: subjects with pass marks, exam
  sessions, the monotonic round clock, the single official arrangement (and
  every disruption re-arrangement), and the durable request/response ledger.
* **test centre (教学点)** -- holds the session seat roll and records actual
  attendance while a session is in progress, against credentials that must
  match the person, the centre and the session.

Every write carries a client ``request_id`` inside the signed body.  Re-sending
the same request returns the result recorded at the time; reusing an id with a
different payload is refused.  Time windows are half-open ``[start, end)``.
"""
from __future__ import annotations

import hashlib

from .canonical import canonical_bytes
from .model import LessonPackError, SecurityViolation, verify_object_sig

MAKEUP_DOMAIN = "lessonpack/makeup-v1"

REGISTRATION = MAKEUP_DOMAIN + ":registration"
REGISTRATION_REPLY = MAKEUP_DOMAIN + ":registration-reply"
CREDENTIAL = MAKEUP_DOMAIN + ":credential"
ATTENDANCE = MAKEUP_DOMAIN + ":attendance"
ATTENDANCE_REPLY = MAKEUP_DOMAIN + ":attendance-reply"

ROLE_SITE = "source-site"
ROLE_OFFICE = "exam-office"
ROLE_CENTRE = "test-centre"

# Session lifecycle states.
S_OPEN = "open"          # published, not yet started, seats bookable
S_SUSPENDED = "suspended"  # closed by the office, its credentials are void
S_FINISHED = "finished"  # end time has passed on the round clock

# Registration lifecycle states.
R_PENDING = "pending"          # accepted, awaiting the official arrangement
R_ARRANGED = "arranged"        # every needed subject got a seat
R_UNPLACED = "unplaced"        # the first arrangement could not fit all subjects
# Reserved for a persisted disruption intermediate state.  Suspension and its
# re-arrangement are committed atomically in one journal record, so no
# externally visible re-pending window exists in this implementation.
R_REPENDING = "re-pending"
R_REARRANGED = "re-arranged"   # the missing subjects were placed again
R_STILL_UNPLACED = "still-unplaced"  # a re-arrangement could not complete them


class MakeupError(LessonPackError):
    """Base error for the make-up workflow."""


def verify(payload: dict, domain: str, pub: bytes, role: str) -> None:
    if not verify_object_sig(payload, domain, pub, role=role):
        raise SecurityViolation(f"invalid {role} signature on {domain}")


def is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def stable_id(prefix: str, obj) -> str:
    return prefix + hashlib.sha256(canonical_bytes(obj)).hexdigest()[:20]


def overlap(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    """Half-open interval overlap: ``[a_start, a_end)`` vs ``[b_start, b_end)``."""
    return a_start < b_end and b_start < a_end


def credential_id(round_id: str, student_ref: str, site_id: str,
                  session_no: str) -> str:
    return stable_id("MC-", {"round": round_id, "site": site_id,
                             "ref": student_ref, "session": session_no})


def site_endpoint(site_id: str) -> str:
    return "site:" + site_id


def centre_endpoint(centre_id: str) -> str:
    return "centre:" + centre_id
