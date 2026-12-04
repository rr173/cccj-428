"""Submission journal and the "all papers in" barrier event.

Rules encoded here:

* A submission exists only after an fsync-durable append to the site disk.
  In-memory "seen" papers never count.
* Submissions are per package: one student may submit for several courses.
* Reports to the outside carry only a count, paper commitments and a
  commitment root -- never student identities or who has / has not submitted.
* The barrier event can only be constructed when every *active* roster ref
  has a durable submission for the package.  It is signed by the site and
  references the exact seal manifest digest and the finalized roster hash, so
  it cannot be replayed for another package or another roster version.
"""
from __future__ import annotations

import hashlib

from .canonical import canonical_bytes, digest_obj
from .model import (
    ConflictError, IntegrityError, SecurityViolation, SigningKey,
    append_jsonl_durable, now_ms, read_jsonl, verify_object_sig,
)
from .roster import Roster

SUBMISSION_DOMAIN = "lessonpack/submission-v1"
COLLECTED_DOMAIN = "lessonpack/all-collected-v1"
ROSTER_SNAPSHOT_DOMAIN = "lessonpack/roster-snapshot-v1"


class SubmissionJournal:
    """Durable, append-only submission store for one site."""

    def __init__(self, site_id: str, journal_path: str,
                 site_key: SigningKey, site_pub: bytes):
        self.site_id = site_id
        self.path = journal_path
        self.site_key = site_key
        self.site_pub = site_pub
        self._records: dict[tuple[str, str], dict] = {}
        self._load()

    def _load(self) -> None:
        for rec in read_jsonl(self.path):
            if not verify_object_sig(rec, SUBMISSION_DOMAIN, self.site_pub,
                                     role="site"):
                raise IntegrityError("tampered submission journal record")
            self._records[(rec["package_id"], rec["student_ref"])] = rec

    def submit(self, package_id: str, student_ref: str,
               paper_bytes: bytes) -> dict:
        """Durably record a paper.  Repeat submission for the same course
        and student is refused."""
        key = (package_id, student_ref)
        if key in self._records:
            raise ConflictError(
                f"student {student_ref} already has a durable submission "
                f"for {package_id}")
        rec = {
            "kind": "submission",
            "package_id": package_id,
            "student_ref": student_ref,
            "paper_commitment": hashlib.sha256(paper_bytes).hexdigest(),
            "submitted_at": now_ms(),
        }
        unsigned = dict(rec)
        rec["sigs"] = self.site_key.sign(unsigned, SUBMISSION_DOMAIN,
                                         "site")["sigs"]
        # Durable first, then memory: a crash never reports an unpersisted paper.
        append_jsonl_durable(self.path, rec)
        self._records[key] = rec
        return rec

    def protect_from_disk(self, roster) -> None:
        """Re-mark every durable submitter as protected on the roster."""
        for (_, ref) in self._records:
            roster.protect_submitted(ref)

    def durable_refs(self, package_id: str) -> set[str]:
        return {ref for (pkg, ref) in self._records if pkg == package_id}

    def has(self, package_id: str, student_ref: str) -> bool:
        return (package_id, student_ref) in self._records

    def record_for(self, package_id: str, student_ref: str) -> dict | None:
        return self._records.get((package_id, student_ref))

    def count(self, package_id: str) -> int:
        return len(self.durable_refs(package_id))

    def for_package(self, package_id: str) -> list[dict]:
        return [r for (pkg, _), r in self._records.items() if pkg == package_id]

    def commitments(self, package_id: str) -> list[str]:
        return sorted(r["paper_commitment"]
                      for r in self.for_package(package_id))

    def receipt_root(self, package_id: str) -> str:
        return digest_obj(self.commitments(package_id))

    def public_count_report(self, package_id: str) -> dict:
        """Identity-free report: count + ordered commitments + root.

        Student refs are never included, so an observer cannot tell which
        named student has or has not submitted.
        """
        return {
            "kind": "submission-count-report",
            "site_id": self.site_id,
            "package_id": package_id,
            "count": self.count(package_id),
            "commitments": self.commitments(package_id),
            "receipt_root": self.receipt_root(package_id),
            "created_at": now_ms(),
        }

    def signed_count_report(self, package_id: str) -> dict:
        return self.site_key.sign(self.public_count_report(package_id),
                                  SUBMISSION_DOMAIN + ":report", "site")


def signed_roster_snapshot(roster: Roster, site_key: SigningKey) -> dict:
    """Publishable roster view: refs, names, seats, status and chain hashes."""
    if roster.latest is None:
        raise ConflictError("roster is empty")
    snap = {
        "kind": "roster-snapshot",
        "site_id": roster.site_id,
        "version": roster.latest.version,
        "roster_hash": roster.latest.hash(),
        "finalized": bool(roster.sealed),
        "version_chain": [{"version": v.version, "hash": v.hash(),
                           "owner": v.owner, "created_at": v.created_at}
                          for v in roster.versions],
        "students": [{"student_ref": s.student_ref,
                      "display_name": s.display_name,
                      "active": s.active,
                      "replaces": s.replaces,
                      "seat": s.seat} for s in roster.students],
        "created_at": now_ms(),
    }
    return site_key.sign(snap, ROSTER_SNAPSHOT_DOMAIN, "site")


def build_collected_event(roster: Roster, journal: SubmissionJournal,
                          package_id: str, manifest_digest: str,
                          site_key: SigningKey) -> dict:
    """Construct the all-collected barrier event for one package.

    Refuses unless the roster is finalized/sealed, every active student has a
    durable submission for this package, and no unknown refs submitted.
    """
    if not roster.sealed or roster.latest is None:
        raise SecurityViolation("cannot declare collection before sealing")
    active = set(roster.active_refs())
    known = {s.student_ref for s in roster.students}
    submitted = journal.durable_refs(package_id)
    missing = active - submitted
    if missing:
        raise SecurityViolation(
            f"collection is not complete; {len(missing)} active student(s) "
            f"lack a durable submission")
    extra = submitted - known
    if extra:
        raise SecurityViolation(
            f"submission(s) from unknown students: {sorted(extra)}")
    if not active:
        raise SecurityViolation("class has no active students")
    event = {
        "kind": "all-collected-event",
        "site_id": roster.site_id,
        "package_id": package_id,
        "manifest_digest": manifest_digest,
        "roster_hash": roster.latest.hash(),
        "roster_version": roster.latest.version,
        "submission_count": len(submitted),
        "receipt_root": journal.receipt_root(package_id),
        "created_at": now_ms(),
    }
    return site_key.sign(event, COLLECTED_DOMAIN, "site")


def verify_collected_event(event: dict, package_id: str,
                           manifest_digest: str, site_pub: bytes,
                           expected_roster_hash: str,
                           expected_receipt_root: str) -> bool:
    if event.get("kind") != "all-collected-event":
        return False
    if event.get("package_id") != package_id:
        return False
    if event.get("manifest_digest") != manifest_digest:
        return False
    if event.get("roster_hash") != expected_roster_hash:
        return False
    if event.get("receipt_root") != expected_receipt_root:
        return False
    return verify_object_sig(event, COLLECTED_DOMAIN, site_pub, role="site")
