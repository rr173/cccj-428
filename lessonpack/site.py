"""Offline teaching-site simulator: local disk, network, answer nodes."""
from __future__ import annotations

import copy
import os
from dataclasses import dataclass

from .canonical import digest_obj
from .model import (
    ConflictError, EncryptionKey, SecurityViolation, SigningKey,
    atomic_write_bytes, atomic_write_json, now_ms, read_bytes, read_json,
)
from .issuance import IssuanceLedger
from .roster import Roster, RosterVersion
from .submission import (
    SubmissionJournal, build_collected_event, signed_roster_snapshot,
)
from . import vault as V


# ---------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------

class Network:
    """In-memory message channel that records every message forever.

    Tests use the transcript to prove that no answer-opening material (no
    plaintext share, no answer bytes) ever crossed it before the barrier.
    """

    def __init__(self):
        self.transcript: list[dict] = []

    OPAQUE_FIELDS = {
        "answer", "share", "shares", "answer_key", "wrapped_answer_key",
        "share_secret", "secret", "plaintext", "answer_plaintext",
    }

    def send(self, sender: str, recipient: str, payload: dict) -> None:
        """Messages carry signed *documents*, never secret bytes.

        A field named like a share or the answer is refused outright; nodes
        only ever send hex blobs inside signed response objects.
        """
        if _contains_key(payload, self.OPAQUE_FIELDS):
            raise SecurityViolation(
                f"refusing to transmit secret field in {sender}->{recipient}")
        self.transcript.append({"sender": sender, "recipient": recipient,
                                "payload": copy.deepcopy(payload),
                                "at": now_ms()})

    def traffic(self) -> list[dict]:
        return copy.deepcopy(self.transcript)

    def plaintext_leak(self) -> list[str]:
        """Scan the whole transcript for disallowed plaintext fields."""
        leaks = []
        for i, msg in enumerate(self.transcript):
            for key in _walk_secret_keys(msg["payload"]):
                leaks.append(f"msg[{i}] {msg['sender']}->{msg['recipient']}: "
                             f"field {key!r}")
        return leaks


_SECRET_FIELD_NAMES = {
    "share", "shares", "share_y", "share_secret", "answer", "answer_key",
    "wrapped_answer_key", "answer_plaintext", "secret", "secret_key",
    "plaintext",
}


def _contains_key(obj, names: set[str]) -> bool:
    if isinstance(obj, dict):
        return any(k in names or _contains_key(v, names)
                   for k, v in obj.items())
    if isinstance(obj, list):
        return any(_contains_key(v, names) for v in obj)
    return False


def _walk_secret_keys(obj, path="") -> list[str]:
    found = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in _SECRET_FIELD_NAMES:
                found.append(f"{path}.{k}".strip("."))
            found.extend(_walk_secret_keys(v, f"{path}.{k}".strip(".")))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            found.extend(_walk_secret_keys(v, f"{path}[{i}]"))
    return found


# ---------------------------------------------------------------------------
# Teaching site
# ---------------------------------------------------------------------------

@dataclass
class PublishedPackage:
    public_sections: dict
    seal_manifest: dict
    site_attestation: dict
    package_id: str
    identity: dict
    answer_envelope: dict | None = None


class TeachingSite:
    def __init__(self, site_id: str, root: str, network: Network,
                 site_key: SigningKey):
        self.site_id = site_id
        self.root = os.path.abspath(root)
        self.net = network
        self.site_key = site_key
        self.encryption_key = EncryptionKey.generate()
        os.makedirs(self.root, exist_ok=True)
        self.roster: Roster | None = None
        self.journal: SubmissionJournal | None = None
        self.published: dict[str, PublishedPackage] = {}
        self.state: dict[str, dict] = {}
        self.ledger = IssuanceLedger(
            site_id, os.path.join(self.root, "issuance.jsonl"), site_key)
        self._load_status()

    # -- local disk --------------------------------------------------------
    def _status_path(self) -> str:
        return os.path.join(self.root, "state.json")

    def _load_status(self) -> None:
        if os.path.exists(self._status_path()):
            self.state = read_json(self._status_path()).get("packages", {})
            for pkg, rec in self.state.items():
                pub_path = os.path.join(self.root, "packages",
                                        pkg + ".public.json")
                if os.path.exists(pub_path):
                    d = read_json(pub_path)
                    self.published[pkg] = PublishedPackage(
                        public_sections=d["public_sections"],
                        seal_manifest=d["seal_manifest"],
                        site_attestation=d["site_attestation"],
                        package_id=pkg, identity=d["identity"],
                        answer_envelope=d.get("answer_envelope"))

    def _persist_status(self) -> None:
        atomic_write_json(self._status_path(), {"packages": self.state})

    def _set_status(self, package_id: str, **kw) -> None:
        rec = self.state.setdefault(package_id, {})
        rec.update(kw)
        self._persist_status()

    def status_of(self, package_id: str) -> dict:
        return dict(self.state.get(package_id, {}))

    # -- setup -------------------------------------------------------------
    def roster_journal_path(self) -> str:
        return os.path.join(self.root, "roster.jsonl")

    def install_roster(self, students: list[dict], main_pub: bytes,
                       created_at: int = 0) -> Roster:
        self.roster = Roster.initial(self.site_id, students, self.site_key,
                                     main_pub, created_at,
                                     journal_path=self.roster_journal_path())
        self.journal = SubmissionJournal(
            self.site_id, os.path.join(self.root, "submissions.jsonl"),
            self.site_key, self.site_key.public)
        return self.roster

    def restore(self, main_pub: bytes) -> None:
        """Reload roster + submissions from disk after a restart."""
        if not os.path.exists(self.roster_journal_path()):
            raise ConflictError("no roster journal on this disk")
        self.roster = Roster.load(self.site_id, self.roster_journal_path(),
                                  self.site_key.public, main_pub)
        self.journal = SubmissionJournal(
            self.site_id, os.path.join(self.root, "submissions.jsonl"),
            self.site_key, self.site_key.public)
        # Any durable submission protects its student from later removal.
        self.journal.protect_from_disk(self.roster)

    def _require_roster(self) -> tuple[Roster, SubmissionJournal]:
        if self.roster is None or self.journal is None:
            raise ConflictError("site has no roster installed")
        return self.roster, self.journal

    # -- papers ------------------------------------------------------------
    def submit_paper(self, student_ref: str, paper_bytes: bytes,
                     package_id: str) -> dict:
        """Record a paper durably on the local disk.

        Allowed at any time before the barrier event is declared; the sealed
        roster still governs *who counts*.  A durable submission protects the
        student's ref from later roster removal/deactivation.
        """
        r, j = self._require_roster()
        student = r.by_ref(student_ref) or r.resolve_ref(student_ref)
        if student is None:
            raise ConflictError(f"unknown student {student_ref}")
        if not student.active:
            raise ConflictError(
                f"student {student_ref} is inactive (replaced); paper refused")
        rec = j.submit(package_id, student.student_ref, paper_bytes)
        # Keep the paper bytes beside the journal so a sealed paper can later
        # be handed to a remote grader without the student identity.
        self._save_paper(package_id, student.student_ref, paper_bytes)
        r.protect_submitted(student.student_ref)
        return {"student_ref": student.student_ref,
                "paper_commitment": rec["paper_commitment"],
                "count": j.count(package_id)}

    def _paper_path(self, package_id: str, student_ref: str) -> str:
        tag = digest_obj({"package_id": package_id,
                          "student_ref": student_ref})[:32]
        return os.path.join(self.root, "papers", package_id, tag + ".paper")

    def _save_paper(self, package_id: str, student_ref: str,
                    paper_bytes: bytes) -> None:
        path = self._paper_path(package_id, student_ref)
        atomic_write_bytes(path, paper_bytes, mode=0o600)

    def read_paper(self, package_id: str, student_ref: str) -> bytes:
        """Read a durably recorded paper for a student in this package."""
        _, j = self._require_roster()
        rec = j.record_for(package_id, student_ref)
        if rec is None:
            raise ConflictError(
                f"no durable submission for {student_ref} in {package_id}")
        path = self._paper_path(package_id, student_ref)
        if not os.path.exists(path):
            raise ConflictError("paper bytes missing from the site disk")
        return read_bytes(path)

    def count_report(self, package_id: str) -> dict:
        """Identity-free count report (safe to send to peers)."""
        _, j = self._require_roster()
        return j.signed_count_report(package_id)

    # -- publication (sealing, not releasing) -----------------------------
    def publish(self, package_id: str, identity: dict, public_sections: dict,
                answer_doc: dict, authority_key: SigningKey,
                node_ids: list[str], node_publics: dict[str, bytes],
                n: int = 3, k: int = 2, created_at: int = 0) -> dict:
        """Seal the answer and write the offline-readable public package.

        Requires the roster to be sealed first; no submissions are needed.
        """
        if package_id in self.published:
            raise ConflictError("package already published; first issuance is "
                                "final and cannot be sealed twice")
        r, _ = self._require_roster()
        if not r.sealed:
            raise SecurityViolation(
                "answer may only be sealed against a finalized roster")
        # First issuance number is allocated exactly once, append-only.
        issuance = self.ledger.issue(package_id, identity, created_at)
        sealed = V.seal_exam(package_id, identity, public_sections, answer_doc,
                             r.latest.hash(), self.site_key, authority_key,
                             node_ids, node_publics, n=n, k=k,
                             created_at=created_at)
        manifest = sealed["manifest"]
        attestation = self.site_key.sign({
            "kind": "site-release-attestation",
            "site_id": self.site_id,
            "package_id": package_id,
            "identity": identity,
            "manifest_digest": digest_obj(manifest),
            "roster_hash": r.latest.hash(),
            "created_at": now_ms(),
        }, V.SEAL_DOMAIN + ":site-release", "site")
        self.published[package_id] = PublishedPackage(
            public_sections=copy.deepcopy(public_sections),
            seal_manifest=manifest, site_attestation=attestation,
            package_id=package_id, identity=copy.deepcopy(identity),
            answer_envelope=sealed["answer_envelope"])
        atomic_write_json(os.path.join(self.root, "packages",
                                       package_id + ".public.json"),
                          {"public_sections": public_sections,
                           "seal_manifest": manifest,
                           "site_attestation": attestation,
                           "identity": identity,
                           "answer_envelope": sealed["answer_envelope"],
                           "first_issuance_number": issuance["number"]})
        self._set_status(
            package_id, identity=identity, roster_hash=r.latest.hash(),
            published=True, released=False, recovered=False,
            state="sealed", node_ids=list(node_ids), k=k,
            exam_commitment=manifest["exam_commitment"],
            answer_commitment=manifest["answer_commitment"],
            first_issuance_number=issuance["number"])
        return {"manifest": manifest, "first_issuance_number": issuance["number"],
                "share_envelopes": sealed["share_envelopes"],
                "attestation": attestation}

    def read_public_offline(self, package_id: str) -> dict:
        """Read the licensed chapters from local disk with no network."""
        path = os.path.join(self.root, "packages",
                            package_id + ".public.json")
        if not os.path.exists(path):
            raise SecurityViolation("public package is not on this disk")
        return read_json(path)

    # -- barrier / evidence -----------------------------------------------
    def seal_roster(self, created_at: int = 0) -> RosterVersion:
        r, _ = self._require_roster()
        return r.seal(self.site_key, created_at)

    def collected_event(self, package_id: str) -> dict:
        r, j = self._require_roster()
        if package_id not in self.published:
            raise SecurityViolation("package not published by this site")
        return build_collected_event(
            r, j, package_id,
            digest_obj(self.published[package_id].seal_manifest),
            self.site_key)

    def roster_snapshot(self) -> dict:
        r, _ = self._require_roster()
        return signed_roster_snapshot(r, self.site_key)

    # -- classroom queries -------------------------------------------------
    def query_status(self, package_id: str) -> dict:
        """Report sealed-not-opened / recovered / re-fetchable state."""
        rec = dict(self.state.get(package_id, {}))
        if not rec.get("published"):
            state = "unknown"
        elif rec.get("released"):
            state = "recovered"
        else:
            state = "sealed_not_opened"
        return {
            "package_id": package_id,
            "state": state,
            "published": bool(rec.get("published")),
            "sealed": bool(rec.get("published")),
            "sealed_not_opened": bool(rec.get("published")
                                      and not rec.get("released")),
            "released": bool(rec.get("released")),
            "recovered": bool(rec.get("recovered")),
            "can_refetch": bool(rec.get("recovered")),
            "first_issuance_number": rec.get("first_issuance_number"),
            "exam_commitment": rec.get("exam_commitment"),
            "answer_commitment": rec.get("answer_commitment"),
        }


# ---------------------------------------------------------------------------
# Answer node
# ---------------------------------------------------------------------------

class AnswerNode:
    """Isolated holder of exactly one share.  Owns its own disk."""

    def __init__(self, node_id: str, root: str, network: Network,
                 signing_key: SigningKey, decrypt_key: EncryptionKey,
                 authority_pub: bytes, site_pub_future: bytes):
        self.node_id = node_id
        self.root = os.path.abspath(root)
        self.net = network
        self.signing_key = signing_key
        self.decrypt_key = decrypt_key
        self.authority_pub = authority_pub
        self.site_pub = site_pub_future
        os.makedirs(self.root, exist_ok=True)
        self.shares: dict[str, dict] = {}
        self._load()

    def _share_path(self, package_id: str) -> str:
        return os.path.join(self.root, "shares", package_id + ".json")

    def _load(self) -> None:
        d = os.path.join(self.root, "shares")
        if not os.path.isdir(d):
            return
        for name in sorted(os.listdir(d)):
            if name.endswith(".json"):
                env = read_json(os.path.join(d, name))
                self.shares[env["package_id"]] = env

    def receive_share(self, envelope: dict) -> None:
        """Accept a share envelope only if it opens with this node's key."""
        if envelope.get("node_id") != self.node_id:
            raise SecurityViolation("share envelope is addressed to another node")
        share = V.open_share_envelope(envelope, self.decrypt_key.private)
        if int(envelope["x"]) != int(share["x"]):
            raise IntegrityError("share x mismatch")
        atomic_write_json(self._share_path(envelope["package_id"]), envelope)
        self.shares[envelope["package_id"]] = envelope

    def has_share(self, package_id: str) -> bool:
        return package_id in self.shares

    def handle_open_request(self, request: dict) -> dict | None:
        """Release this node's share only under a valid open token.

        The share is re-wrapped to the requesting site's X25519 key inside the
        node; it never appears in plaintext on the wire.
        """
        token = request.get("token")
        manifest = request.get("manifest")
        if token is None or manifest is None:
            raise SecurityViolation("open request must carry token and manifest")
        package_id = token.get("package_id")
        envelope = self.shares.get(package_id)
        if envelope is None:
            raise SecurityViolation("node holds no share for this package")
        try:
            resp = V.node_response(
                self.node_id, self.signing_key, self.decrypt_key.private,
                token, envelope, request["site_encryption_public"], manifest,
                self.authority_pub, self.site_pub)
        except SecurityViolation:
            raise
        self.net.send(self.node_id, request["requester"], resp)
        return resp


# ---------------------------------------------------------------------------
# Main school
# ---------------------------------------------------------------------------

class MainSchool:
    """Holds the roster-adjustment authority and the exam authority key."""

    def __init__(self, main_id: str, root: str, network: Network,
                 signing_key: SigningKey,
                 authority_key: SigningKey | None = None):
        self.main_id = main_id
        self.root = os.path.abspath(root)
        self.net = network
        self.key = signing_key
        self.authority_key = authority_key or SigningKey.generate()
        os.makedirs(self.root, exist_ok=True)

    # -- roster adjustments while the site is asynchronously undecided -----
    def rename_student(self, site: TeachingSite, ref: str, new_name: str,
                       created_at: int) -> dict:
        if site.roster is None or site.roster.sealed:
            raise SecurityViolation("roster is finalized; cannot rename")
        v = site.roster.rename(self.key, ref, new_name, created_at)
        return v.to_dict()

    def replace_student(self, site: TeachingSite, old_ref: str, new_ref: str,
                        new_name: str, created_at: int) -> dict:
        if site.roster is None or site.roster.sealed:
            raise SecurityViolation("roster is finalized; cannot replace")
        v = site.roster.replace(self.key, old_ref, new_ref, new_name,
                                created_at)
        return v.to_dict()

    # -- release -----------------------------------------------------------
    def authorize_open(self, site: TeachingSite, package_id: str,
                       token_nonce: str | None = None,
                       issued_at: int = 0) -> dict:
        published = site.published.get(package_id)
        if published is None:
            raise SecurityViolation("package not published by this site")
        event = site.collected_event(package_id)
        snapshot = site.roster_snapshot()
        self.net.send(site.site_id, self.main_id,
                      {"kind": "collected-event", "event": event,
                       "snapshot": snapshot})
        token = V.make_open_token(published.seal_manifest, site.site_id,
                                  event, snapshot, site.site_key.public,
                                  self.authority_key,
                                  token_nonce=token_nonce,
                                  issued_at=now_ms())
        self.net.send(self.main_id, site.site_id,
                      {"kind": "open-token", "token": token})
        atomic_write_json(os.path.join(self.root, "tokens",
                                       package_id + ".token.json"), token)
        return token
