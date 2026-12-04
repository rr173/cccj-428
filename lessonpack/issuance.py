"""Append-only first-issuance ledger.

Every sealed package receives exactly one *first issuance number* from a
site-local monotonic counter.  Rules:

* Numbers start at 1 and increase by exactly one; they are never reused.
* The ledger is append-only; each record is signed by the site and chained to
  its predecessor, so entries cannot be deleted or reordered undetected.
* Reissuing an already issued package id returns the original number
  (idempotent), it does not allocate a new one.
* A package's number plus package identity is what appears on the printed
  package; a duplicate first issue for the same identity is refused.
"""
from __future__ import annotations

import os

from .canonical import canonical_bytes, digest_obj
from .model import (
    ConflictError, IntegrityError, SigningKey, append_jsonl_durable,
    read_jsonl, verify_object_sig,
)

ISSUANCE_DOMAIN = "lessonpack/first-issuance-v1"


class IssuanceLedger:
    def __init__(self, site_id: str, path: str, site_key: SigningKey):
        self.site_id = site_id
        self.path = path
        self.site_key = site_key
        self.records: list[dict] = []
        self._load()

    def _load(self) -> None:
        for n, rec in enumerate(read_jsonl(self.path), start=1):
            if rec.get("number") != n:
                raise IntegrityError(
                    f"issuance ledger gap/reorder at record {n}")
            if not verify_object_sig(rec, ISSUANCE_DOMAIN, self.site_key.public,
                                     role="site"):
                raise IntegrityError(f"issuance record {n} signature invalid")
            expected_prev = (self.records[-1]["entry_hash"]
                             if self.records else None)
            if rec.get("prev_hash") != expected_prev:
                raise IntegrityError(f"issuance record {n} chain broken")
            if rec.get("entry_hash") != _entry_hash(rec):
                raise IntegrityError(f"issuance record {n} hash mismatch")
            if rec.get("site_id") != self.site_id:
                raise IntegrityError("issuance record belongs to another site")
            self.records.append(rec)

    def exists(self) -> bool:
        return os.path.exists(self.path) and bool(self.records)

    def number_for(self, package_id: str) -> int | None:
        for rec in self.records:
            if rec["package_id"] == package_id:
                return rec["number"]
        return None

    def issue(self, package_id: str, identity: dict,
              created_at: int = 0) -> dict:
        """Allocate the next first-issue number, or return the existing one."""
        for rec in self.records:
            if rec["package_id"] == package_id:
                if rec.get("identity") != identity:
                    raise ConflictError(
                        "package id already issued with a different identity")
                return rec
        number = len(self.records) + 1
        for rec in self.records:
            if rec.get("identity") == identity and rec["package_id"] != \
                    package_id:
                raise ConflictError(
                    "this exam identity was already first-issued under "
                    f"package {rec['package_id']}")
        body = {
            "kind": "first-issuance",
            "site_id": self.site_id,
            "number": number,
            "package_id": package_id,
            "identity": identity,
            "prev_hash": self.records[-1]["entry_hash"]
            if self.records else None,
            "created_at": created_at,
        }
        rec = dict(body)
        rec["entry_hash"] = _entry_hash(body)
        rec["sigs"] = self.site_key.sign(
            {k: rec[k] for k in rec if k != "sigs"},
            ISSUANCE_DOMAIN, "site")["sigs"]
        append_jsonl_durable(self.path, rec)
        self.records.append(rec)
        return rec

    def verify_all(self) -> bool:
        prev = None
        for n, rec in enumerate(self.records, start=1):
            if rec["number"] != n or rec["prev_hash"] != prev:
                return False
            if rec["entry_hash"] != _entry_hash(rec):
                return False
            if not verify_object_sig(rec, ISSUANCE_DOMAIN,
                                     self.site_key.public, role="site"):
                return False
            prev = rec["entry_hash"]
        return True


def _entry_hash(rec: dict) -> str:
    return digest_obj({k: v for k, v in rec.items()
                       if k not in ("entry_hash", "sigs")})
