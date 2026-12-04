"""Shared helpers for the blind external-grading workflow.

Roles and their durable directories:

* **source site** -- owns the printed package and the durable submission
  journal; hands out ``(student_ref, paper bytes)`` once the package is
  fully collected, and claims the archived score afterwards.
* **exam office** -- verifies handoffs, holds batch settings (integer
  maximum score and per-teacher paper quota), assigns one blind code per
  paper, and owns the paper lifecycle.
* **external teacher** -- keeps only the blind code, the (synthetic,
  desensitized) paper bytes and the maximum score.  A registered score is
  durable on the teacher's own disk first; the callback may arrive late.

Messages are signed documents carrying a ``msg_id`` inside the signed body,
so a redelivered copy is recognisable and every role can persist it.
"""
from __future__ import annotations

import hashlib
import json
import secrets

from .canonical import canonical_bytes
from .model import LessonPackError, SecurityViolation, verify_object_sig

GRADING_DOMAIN = "lessonpack/grading-v1"

HANDOFF = GRADING_DOMAIN + ":handoff"
HANDOFF_REPLY = GRADING_DOMAIN + ":handoff-reply"
ASSIGNMENT = GRADING_DOMAIN + ":assignment"
SCORE = GRADING_DOMAIN + ":score"
SCORE_REPLY = GRADING_DOMAIN + ":score-reply"
STOP = GRADING_DOMAIN + ":stop-request"
STOP_ACK = GRADING_DOMAIN + ":stop-ack"
STOP_REPLY = GRADING_DOMAIN + ":stop-reply"
WITHDRAW = GRADING_DOMAIN + ":withdraw"
CLAIM = GRADING_DOMAIN + ":claim"
CLAIM_REPLY = GRADING_DOMAIN + ":claim-reply"

ROLE_SITE = "source-site"
ROLE_OFFICE = "exam-office"
ROLE_TEACHER = "external-teacher"

# Fields a teacher-facing object must never contain: source station, student
# identity, the original submission record or the answer.
FORBIDDEN_TEACHER_FIELDS = frozenset({
    "site_id", "source_site", "source", "student_ref", "student",
    "students", "student_name", "display_name", "paper_commitment",
    "manifest", "manifest_digest", "identity", "answer", "answer_doc",
    "answer_envelope", "answer_key", "roster_hash", "receipt_root",
    "package_id", "submission", "submission_record", "submission_count",
    "roster", "journal",
})


class GradingError(LessonPackError):
    """Base error for the grading workflow."""


def check_teacher_privacy(obj, path="") -> None:
    """Refuse any teacher-facing object exposing forbidden fields."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key in FORBIDDEN_TEACHER_FIELDS:
                where = f"{path}.{key}" if path else key
                raise SecurityViolation(
                    f"teacher-facing data exposes forbidden field {where}")
            check_teacher_privacy(value, f"{path}.{key}" if path else key)
    elif isinstance(obj, list):
        for i, value in enumerate(obj):
            check_teacher_privacy(value, f"{path}[{i}]")


def verify(payload: dict, domain: str, pub: bytes, role: str) -> None:
    if not verify_object_sig(payload, domain, pub, role=role):
        raise SecurityViolation(f"invalid {role} signature on {domain}")


def new_code(prefix: str) -> str:
    return prefix + secrets.token_hex(10)


def stable_id(prefix: str, obj) -> str:
    return prefix + hashlib.sha256(canonical_bytes(obj)).hexdigest()[:20]


def is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def synthetic_paper(prompt: str, responses: list, prompt_id: str) -> bytes:
    """A desensitized synthetic answer script.

    No student name, ref or seat appears; the only identifier is an exercise
    prompt id that is assigned to many students.
    """
    doc = {"kind": "synthetic-paper", "prompt_id": prompt_id,
           "prompt": prompt, "responses": list(responses)}
    return canonical_bytes(doc)


def is_synthetic_paper(raw: bytes) -> bool:
    try:
        doc = json.loads(raw.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        return False
    return (isinstance(doc, dict) and doc.get("kind") == "synthetic-paper"
            and "responses" in doc and "student_ref" not in doc
            and "display_name" not in doc)


def site_endpoint(site_id: str) -> str:
    return "site:" + site_id


def office_endpoint(office_id: str) -> str:
    return "office:" + office_id


def teacher_endpoint(teacher_id: str) -> str:
    return "teacher:" + teacher_id
