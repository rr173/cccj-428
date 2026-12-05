"""Source teaching-point side of the make-up workflow.

A source site files registrations on behalf of its own students.  It can only
reference lesson packages it itself first-issued (the course code is read from
the public package identity on its own disk) and formally archived scores
already claimed back from the blind-grading office.  The exam office
re-validates every fact independently; the source-side checks give the site
durable evidence of what it filed and what the office accepted.

Registration replies, and later per-subject credentials fetched from the
office, are persisted on the site's own disk so a student can be shown their
sessions and independent check-in credentials after a restart.
"""
from __future__ import annotations

import os

from .model import (
    ConflictError, IntegrityError,
    append_jsonl_durable, now_ms, read_jsonl,
)
from .makeup_common import (
    CREDENTIAL, REGISTRATION, REGISTRATION_REPLY, ROLE_OFFICE, ROLE_SITE,
    verify,
)


class MakeupSource:
    def __init__(self, site, score_providers=()):
        self.site = site
        self.root = site.root
        self.score_providers = list(score_providers)
        self.office_id: str | None = None
        self.office_pub: bytes | None = None
        self.replies: dict[str, dict] = {}
        self.credentials: dict[tuple[str, str], dict] = {}
        self._load()

    # -- persistence -------------------------------------------------------
    def _journal(self) -> str:
        return os.path.join(self.root, "makeup-source.jsonl")

    def _commit(self, rec: dict) -> None:
        append_jsonl_durable(self._journal(), rec)

    def _load(self) -> None:
        for rec in read_jsonl(self._journal()):
            kind = rec["kind"]
            if kind == "office-bound":
                self.office_id = rec["office_id"]
                self.office_pub = bytes.fromhex(rec["office_pub"])
            elif kind == "registration-reply":
                self.replies[rec["student_ref"]] = rec["reply"]
            elif kind == "credential":
                self.credentials[(rec["student_ref"],
                                  rec["subject_no"])] = rec["credential"]
            else:
                raise IntegrityError(f"foreign make-up source record {kind!r}")

    def bind_office(self, office_id: str, office_pub: bytes) -> None:
        if self.office_pub is not None and self.office_pub != office_pub:
            raise IntegrityError("make-up office key already pinned")
        if self.office_pub is None:
            self._commit({"kind": "office-bound", "office_id": office_id,
                          "office_pub": office_pub.hex()})
        self.office_id = office_id
        self.office_pub = office_pub

    # -- local evidence ----------------------------------------------------
    def course_code_of(self, package_id: str) -> str | None:
        published = self.site.published.get(package_id)
        if published is None:
            return None
        return published.identity.get("course_code")

    def archived_score(self, package_id: str, student_ref: str):
        for provider in self.score_providers:
            rec = provider.scores.get((package_id, student_ref))
            if rec is not None:
                return rec["score"]
        return None

    # -- registration ------------------------------------------------------
    def registration_message(self, round_id: str, student_ref: str,
                             packages: dict, reachable_sites: list,
                             windows: list, request_id: str) -> dict:
        if self.office_pub is None:
            raise ConflictError("no make-up office bound to this site")
        if not student_ref:
            raise ConflictError("student_ref is required")
        if student_ref in self.replies:
            raise ConflictError("this student already has a registration on "
                                "file for this round")
        if not isinstance(packages, dict) or not packages:
            raise ConflictError("one original package per subject is required")
        for package_id in packages.values():
            if self.course_code_of(package_id) is None:
                raise ConflictError(
                    f"package {package_id} was not first-issued by this site")
            if self.archived_score(package_id, student_ref) is None:
                raise ConflictError(
                    f"no formally archived score for {student_ref} on "
                    f"{package_id}; the site cannot file this registration")
        if not reachable_sites:
            raise ConflictError("reachable_sites must not be empty")
        reachable = set(reachable_sites)
        clean_windows = []
        for w in windows:
            if w["start"] >= w["end"]:
                raise ConflictError("availability windows need start < end")
            if w["site_id"] not in reachable:
                raise ConflictError(
                    "every availability window must be at a reachable site")
            clean_windows.append({"site_id": w["site_id"],
                                  "start": int(w["start"]),
                                  "end": int(w["end"])})
        body = {"kind": "makeup-registration", "round_id": round_id,
                "request_id": request_id, "source_site": self.site.site_id,
                "student_ref": student_ref, "packages": dict(packages),
                "reachable_sites": list(reachable_sites),
                "windows": clean_windows, "created_at": now_ms()}
        return self.site.site_key.sign(body, REGISTRATION, ROLE_SITE)

    def record_reply(self, reply: dict) -> dict:
        if self.office_pub is None:
            raise ConflictError("no make-up office bound to this site")
        verify(reply, REGISTRATION_REPLY, self.office_pub, ROLE_OFFICE)
        ref = reply["student_ref"]
        existing = self.replies.get(ref)
        if existing is not None:
            if existing["request_id"] != reply["request_id"]:
                raise IntegrityError("a second registration reply for the "
                                     "same student carries another request id")
            return existing
        self._commit({"kind": "registration-reply", "student_ref": ref,
                      "reply": reply})
        self.replies[ref] = reply
        return reply

    def record_credential(self, credential: dict) -> dict:
        if self.office_pub is None:
            raise ConflictError("no make-up office bound to this site")
        verify(credential, CREDENTIAL, self.office_pub, ROLE_OFFICE)
        key = (credential["student_ref"], credential["subject_no"])
        existing = self.credentials.get(key)
        if existing is not None:
            if existing["credential_id"] == credential["credential_id"]:
                if existing != credential:
                    raise IntegrityError(
                        "same credential id with different contents")
                return existing
            # A disruption voided the old session and the office issued a
            # replacement credential for the same subject: accept the new one.
            if existing["session_no"] == credential["session_no"]:
                raise IntegrityError(
                    "credential changed without a replacement session")
        rec = {"kind": "credential",
               "student_ref": credential["student_ref"],
               "subject_no": credential["subject_no"],
               "credential": credential}
        self._commit(rec)
        self.credentials[key] = credential
        return credential

    def registration_of(self, student_ref: str) -> dict:
        reply = self.replies.get(student_ref)
        if reply is None:
            raise ConflictError("no accepted registration on file")
        return reply
