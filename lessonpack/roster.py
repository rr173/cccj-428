"""Roster lifecycle for a teaching site.

The main school may revise a class roster while the site is in an
"asynchronous, undecided" state (before the sealed exam).  Two invariants
matter:

1. A student who has *durably* submitted must never disappear from the
   submission count because their entry was renamed or re-keyed.
2. The roster and submission set are reconciled by stable ``student_ref``
   handles; display names and aliases can change freely.

Design:
  * Roster versions are append-only and monotonic (version 0 is the site's
    initial roster).
  * Main-school versions carry a hash-chained ``prev`` link and are signed by
    the main-school roster key, so a superseded version cannot be replayed.
  * Each student entry keeps historical aliases.  A rename keeps the same
    ``student_ref`` and appends the old display name to the alias list.
  * A not-yet-submitted student may be replaced: the old ref is marked
    inactive with the new ref recording ``replaces``.  Previously submitted
    refs are *protected* and may neither be removed nor deactivated.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from .canonical import canonical_bytes
from .model import (
    ConflictError, IntegrityError, SigningKey, append_jsonl_durable,
    read_jsonl, verify_object_sig,
)

ROSTER_DOMAIN = "lessonpack/roster-v1"


@dataclass
class Student:
    student_ref: str
    display_name: str
    aliases: list[str] = field(default_factory=list)
    active: bool = True
    replaces: str | None = None
    seat: str | None = None


@dataclass
class RosterVersion:
    version: int
    owner: str               # "site" or main-school id
    prev_hash: str | None
    students: list[Student]
    created_at: int
    reason: str = ""
    sigs: list[dict] = field(default_factory=list)

    def body(self) -> dict:
        return {
            "kind": "roster-version",
            "version": self.version,
            "owner": self.owner,
            "prev_hash": self.prev_hash,
            "created_at": self.created_at,
            "reason": self.reason,
            "students": [s.__dict__ for s in self.students],
        }

    def to_dict(self) -> dict:
        d = self.body()
        if self.sigs:
            d["sigs"] = self.sigs
        return d

    def hash(self) -> str:
        # Content hash of the unsigned body, so signing does not change links.
        return hashlib.sha256(canonical_bytes(self.body())).hexdigest()

    def sign(self, key: SigningKey, role: str) -> "RosterVersion":
        body = self.to_dict()
        body.pop("sigs", None)
        self.sigs = key.sign(body, ROSTER_DOMAIN, role)["sigs"]
        return self

    def verify(self, site_pub: bytes, main_pub: bytes) -> None:
        role = "site" if self.owner == "site" else "main-school"
        pub = site_pub if role == "site" else main_pub
        if not verify_object_sig(self.to_dict(), ROSTER_DOMAIN, pub, role=role):
            raise IntegrityError(f"roster v{self.version} signature invalid")

    @classmethod
    def from_dict(cls, d: dict) -> "RosterVersion":
        return cls(
            version=d["version"], owner=d["owner"], prev_hash=d["prev_hash"],
            students=[Student(**s) for s in d["students"]],
            created_at=d["created_at"], reason=d.get("reason", ""),
            sigs=list(d.get("sigs", [])),
        )


def roster_hash_chain_valid(versions: list[RosterVersion], site_pub: bytes,
                            main_pub: bytes) -> bool:
    """Validate monotone version numbers, signatures and prev-hash links."""
    if not versions:
        return False
    prev_hash = None
    for i, v in enumerate(versions):
        if v.version != i or v.prev_hash != prev_hash:
            return False
        try:
            v.verify(site_pub, main_pub)
        except IntegrityError:
            return False
        prev_hash = v.hash()
    return True


class Roster:
    """Append-only roster journal with submission-aware protection."""

    JOURNAL_KIND = "lessonpack/roster-version-journal"

    def __init__(self, site_id: str, site_pub: bytes, main_pub: bytes,
                 journal_path: str | None = None):
        self.site_id = site_id
        self.site_pub = site_pub
        self.main_pub = main_pub
        self.journal_path = journal_path
        self.versions: list[RosterVersion] = []
        self.latest: RosterVersion | None = None
        self.sealed = False
        # refs with a durable submission; never removed/deactivated
        self.protected_refs: set[str] = set()

    # -- construction ------------------------------------------------------
    @classmethod
    def initial(cls, site_id: str, students: list[dict], site_key: SigningKey,
                main_pub: bytes, created_at: int,
                journal_path: str | None = None) -> "Roster":
        r = cls(site_id, site_key.public, main_pub, journal_path=journal_path)
        st = [Student(student_ref=s["student_ref"],
                      display_name=s["display_name"],
                      aliases=list(s.get("aliases", [])),
                      seat=s.get("seat")) for s in students]
        v0 = RosterVersion(version=0, owner="site", prev_hash=None,
                           students=st, created_at=created_at,
                           reason="initial site roster")
        v0.sign(site_key, "site")
        r.apply_version(v0)
        return r

    def apply_version(self, v: RosterVersion) -> None:
        if self.sealed:
            raise ConflictError("roster is sealed; revisions not allowed")
        expect_version = len(self.versions)
        if v.version != expect_version:
            raise IntegrityError(
                f"expected roster version {expect_version}, got {v.version}")
        expected_prev = self.versions[-1].hash() if self.versions else None
        if v.prev_hash != expected_prev:
            raise IntegrityError("roster version does not extend current chain")
        if v.owner != "site" and v.owner != "main-school" and \
                v.owner != self.site_id:
            raise IntegrityError(f"unknown roster owner {v.owner!r}")
        v.verify(self.site_pub, self.main_pub)
        # Protected refs must remain present and active after reconciliation.
        if self.latest is not None:
            new_active = {s.student_ref for s in v.students if s.active}
            lost = {ref for ref in self.protected_refs
                    if ref in {s.student_ref for s in self.latest.students}
                    and ref not in new_active}
            if lost:
                raise ConflictError(
                    f"roster revision would drop durably submitted students: "
                    f"{sorted(lost)}")
        self.versions.append(v)
        self.latest = v
        if self.journal_path:
            append_jsonl_durable(self.journal_path,
                                 {"kind": self.JOURNAL_KIND,
                                  "version": v.to_dict()})

    def protect_submitted(self, ref: str) -> None:
        self.protected_refs.add(ref)

    def chain_valid(self) -> bool:
        return roster_hash_chain_valid(self.versions, self.site_pub, self.main_pub)

    @classmethod
    def load(cls, site_id: str, journal_path: str, site_pub: bytes,
             main_pub: bytes) -> "Roster":
        """Rebuild a roster from its append-only journal, verifying the chain."""
        r = cls(site_id, site_pub, main_pub, journal_path=journal_path)
        raw = read_jsonl(journal_path)
        versions = []
        for rec in raw:
            if rec.get("kind") != cls.JOURNAL_KIND:
                raise IntegrityError("roster journal has a foreign record")
            versions.append(RosterVersion.from_dict(rec["version"]))
        if not versions:
            raise IntegrityError("empty roster journal")
        if not roster_hash_chain_valid(versions, site_pub, main_pub):
            raise IntegrityError("roster journal chain invalid")
        for v in versions:
            r.versions.append(v)
            r.latest = v
        r.sealed = versions[-1].reason == "final sealed roster"
        return r

    # -- mutations ---------------------------------------------------------
    def _next(self, owner: str, reason: str, created_at: int) -> RosterVersion:
        prev_hash = self.versions[-1].hash() if self.versions else None
        clones = [Student(student_ref=s.student_ref,
                          display_name=s.display_name,
                          aliases=list(s.aliases),
                          active=s.active,
                          replaces=s.replaces,
                          seat=s.seat)
                  for s in (self.latest.students if self.latest else [])]
        return RosterVersion(version=len(self.versions), owner=owner,
                             prev_hash=prev_hash, students=clones,
                             created_at=created_at, reason=reason)

    def _commit(self, v: RosterVersion, key: SigningKey, role: str) -> RosterVersion:
        v.sign(key, role)
        self.apply_version(v)
        return v

    def rename(self, main_key: SigningKey, ref: str, new_name: str,
               created_at: int, reason: str = "rename") -> RosterVersion:
        v = self._next("main-school", reason, created_at)
        target = next((s for s in v.students if s.student_ref == ref), None)
        if target is None:
            raise ConflictError(f"unknown student ref {ref}")
        if target.display_name != new_name:
            if target.display_name not in target.aliases:
                target.aliases.append(target.display_name)
            target.display_name = new_name
        return self._commit(v, main_key, "main-school")

    def replace(self, main_key: SigningKey, old_ref: str, new_ref: str,
                new_name: str, created_at: int,
                reason: str = "replacement") -> RosterVersion:
        v = self._next("main-school", reason, created_at)
        old = next((s for s in v.students if s.student_ref == old_ref), None)
        if old is None:
            raise ConflictError(f"unknown student ref {old_ref}")
        if any(s.student_ref == new_ref for s in v.students):
            raise ConflictError(f"student ref {new_ref} already exists")
        if old_ref in self.protected_refs:
            raise ConflictError(
                f"student {old_ref} has already submitted and cannot be replaced")
        old.active = False
        v.students.append(Student(student_ref=new_ref, display_name=new_name,
                                  replaces=old_ref, active=True))
        return self._commit(v, main_key, "main-school")

    def add(self, main_key: SigningKey, ref: str, name: str,
            created_at: int) -> RosterVersion:
        v = self._next("main-school", "add student", created_at)
        if any(s.student_ref == ref for s in v.students):
            raise ConflictError(f"student ref {ref} already exists")
        v.students.append(Student(student_ref=ref, display_name=name))
        return self._commit(v, main_key, "main-school")

    def seal(self, site_key: SigningKey, created_at: int,
             require_all_submitted: set[str] | None = None) -> RosterVersion:
        """Freeze the roster; the returned version is the sealed manifest.

        ``require_all_submitted`` (durable submission refs) is optional; when
        given, sealing refuses if a protected student is inactive.
        """
        if require_all_submitted is not None:
            missing = require_all_submitted - {
                s.student_ref for s in self.students if s.active}
            if missing:
                raise ConflictError(
                    f"cannot seal: submitted students inactive: {sorted(missing)}")
        v = self._next("site", "final sealed roster", created_at)
        v = self._commit(v, site_key, "site")
        self.sealed = True
        return v

    # -- queries -----------------------------------------------------------
    @property
    def students(self) -> list[Student]:
        return list(self.latest.students) if self.latest else []

    def active_refs(self) -> list[str]:
        return [s.student_ref for s in self.students if s.active]

    def by_ref(self, ref: str) -> Student | None:
        return next((s for s in self.students if s.student_ref == ref), None)

    def resolve_ref(self, ref_or_name: str) -> Student | None:
        for s in self.students:
            if s.student_ref == ref_or_name:
                return s
            if s.display_name == ref_or_name or ref_or_name in s.aliases:
                return s
        return None
