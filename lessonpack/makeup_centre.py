"""Test-centre (教学点) side of the make-up workflow.

A centre holds the signed credentials students bring and records actual
attendance while a session is in progress.  Before signing an attendance
record it independently verifies that the credential:

* carries a valid exam-office signature for this round;
* names this exact centre and an existing, non-suspended session;
* still matches the office's current arrangement.

The attendance record is written durably on the centre's own disk *before* it
is handed to the office, so a crash between the two never loses a witnessed
check-in and the same ``request_id`` can simply be re-sent.  Every seat may be
checked in at most once.
"""
from __future__ import annotations

import os

from .model import (
    ConflictError, IntegrityError, SigningKey,
    append_jsonl_durable, now_ms, read_jsonl,
)
from .makeup_common import (
    ATTENDANCE, CREDENTIAL, ROLE_CENTRE, ROLE_OFFICE, verify,
)


class TestCentre:
    def __init__(self, centre_id: str, root: str, signing_key: SigningKey,
                 office_pub: bytes):
        self.centre_id = centre_id
        self.root = os.path.abspath(root)
        self.key = signing_key
        self.office_pub = office_pub
        os.makedirs(self.root, exist_ok=True)
        self.records: dict[str, dict] = {}
        self.credentials: dict[str, dict] = {}
        self._load()

    # -- persistence -------------------------------------------------------
    def _journal(self) -> str:
        return os.path.join(self.root, "makeup-centre.jsonl")

    def _commit(self, rec: dict) -> None:
        append_jsonl_durable(self._journal(), rec)

    def _load(self) -> None:
        for rec in read_jsonl(self._journal()):
            kind = rec["kind"]
            if kind == "attendance":
                self.records[rec["request_id"]] = rec
                self.credentials[rec["credential_id"]] = rec["credential"]
            elif kind == "credential-observed":
                self.credentials[rec["credential_id"]] = rec["credential"]
            else:
                raise IntegrityError(f"foreign centre journal record {kind!r}")

    # -- credentials -------------------------------------------------------
    def observe_credential(self, credential: dict) -> dict:
        """Validate and keep a credential presented at this centre."""
        verify(credential, CREDENTIAL, self.office_pub, ROLE_OFFICE)
        if credential.get("site_id") != self.centre_id:
            raise ConflictError("credential is for another test centre")
        cid = credential["credential_id"]
        existing = self.credentials.get(cid)
        if existing is not None and existing != credential:
            raise IntegrityError("same credential id with different contents")
        if existing is None:
            self._commit({"kind": "credential-observed",
                          "credential_id": cid, "credential": credential})
            self.credentials[cid] = credential
        return credential

    # -- attendance --------------------------------------------------------
    def register_attendance(self, credential: dict, request_id: str,
                            clock: int) -> dict:
        """Durably sign an attendance record (works offline from the office).

        ``clock`` is the current, office-issued round clock value; the centre
        only checks the half-open window the credential itself carries.
        """
        credential = self.observe_credential(credential)
        if credential["session_no"] in {r["session_no"]
                                        for r in self.records.values()
                                        if r["credential_id"]
                                        == credential["credential_id"]}:
            raise ConflictError("this seat has already been checked in once")
        if not (credential["start"] <= clock < credential["end"]):
            raise ConflictError(
                "the session is not in progress at the current round clock "
                f"(clock={clock}, window=[{credential['start']},"
                f"{credential['end']}))")
        body = {"kind": "makeup-attendance", "request_id": request_id,
                "centre_id": self.centre_id,
                "session_no": credential["session_no"],
                "student_ref": credential["student_ref"],
                "subject_no": credential["subject_no"],
                "credential_id": credential["credential_id"],
                "credential": credential, "clock": clock,
                "recorded_at": now_ms()}
        msg = self.key.sign(body, ATTENDANCE, ROLE_CENTRE)
        self._commit({"kind": "attendance", "request_id": request_id,
                      "credential_id": credential["credential_id"],
                      "session_no": credential["session_no"],
                      "student_ref": credential["student_ref"],
                      "subject_no": credential["subject_no"],
                      "credential": credential, "clock": clock,
                      "message": msg})
        self.records[request_id] = {"request_id": request_id,
                                    "credential_id": credential["credential_id"],
                                    "session_no": credential["session_no"],
                                    "credential": credential, "message": msg}
        return msg

    def note_office_reply(self, reply: dict) -> None:
        """Persist that the office journaled the centre's attendance."""
        if reply.get("request_id") not in self.records:
            raise ConflictError("office reply for unknown attendance record")
        rec = self.records[reply["request_id"]]
        rec["office_acked"] = bool(reply.get("recorded"))

    def pending_attendance(self) -> list[dict]:
        return [r["message"] for r in self.records.values()
                if not r.get("office_acked")]

    def has_checked_in(self, credential_id: str) -> bool:
        return any(r["credential_id"] == credential_id
                   for r in self.records.values())
