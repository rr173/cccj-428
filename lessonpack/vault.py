"""Answer vault: sealing, threshold shares, open tokens, recovery.

Threat model encoded here:

* **Seal time is independent of collection.**  A random answer key encrypts
  the synthesized answer into an AEAD envelope; the answer key is wrapped
  under a random 32-byte *share secret* that is split k-of-n (default 2-of-3)
  across isolated answer nodes.  Sealing reveals no answer information and
  works before any paper exists.
* The public manifest commits to the two public chapters *and* the answer
  (``exam_commitment``), the package identity, the sharing threshold and the
  share set.  The exam authority signs it; the site countersigns it.  A
  substituted answer or a swapped package therefore cannot pose as the sealed
  original.
* Each node receives exactly one share, AEAD-wrapped to its X25519 key with
  package-bound associated data.  A node's disk plus its entire conversation
  is one share: below threshold, and share tags authenticate only against the
  reconstructed secret, so the answer is unrecoverable.  Losing one node
  still leaves k shares for recovery.
* An *open token* can only be issued after the site's signed
  ``all-collected-event`` exists for this exact package and the finalized
  roster.  Nodes independently verify the token and its embedded event before
  re-wrapping their share to the requesting site's X25519 key.  Plaintext
  shares never travel on the wire.
* Envelopes, tokens and shares are bound to the package identity (site +
  course code + term + exam uuid), so material sealed for one "Mathematics"
  course can never unwrap material from another identically named course.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import time

from .canonical import canonical_bytes, digest_obj
from .crypto import (
    aead_decrypt, aead_encrypt, hkdf_sha256, shamir_combine, shamir_split,
    secret_commitment, unwrap_key_for_recipient, wrap_key_for_recipient,
)
from .model import (
    IntegrityError, SecurityViolation, SigningKey, verify_object_sig,
)
from .submission import COLLECTED_DOMAIN

SEAL_DOMAIN = "lessonpack/answer-seal-v1"
TOKEN_DOMAIN = "lessonpack/open-token-v1"
NODE_RESPONSE_DOMAIN = "lessonpack/node-response-v1"
RECOVERY_DOMAIN = "lessonpack/recovery-receipt-v1"
ROSTER_SNAPSHOT_DOMAIN = "lessonpack/roster-snapshot-v1"

DEFAULT_N = 3
DEFAULT_K = 2


def _aad(package_id: str, *parts: str) -> bytes:
    return canonical_bytes({"pkg": package_id, "parts": list(parts)})


def _mix(secret: bytes, package_id: str, label: str) -> bytes:
    return hkdf_sha256(secret, b"lessonpack/answer-vault",
                       f"{label}|{package_id}".encode(), 32)


def exam_commitment(package_id: str, public_sections: dict,
                    answer_doc: dict) -> str:
    """Content + identity commitment: unusable for any other package."""
    return digest_obj({"package_id": package_id,
                       "public_sections": public_sections,
                       "answer": answer_doc})


def make_share_envelopes(package_id: str, shares: list[dict],
                         node_public_keys: dict[str, bytes],
                         node_ids: list[str]) -> list[dict]:
    out = []
    for share, node_id in zip(shares, node_ids):
        ctx = f"share|{package_id}|{node_id}|{share['x']}"
        env = wrap_key_for_recipient(node_public_keys[node_id],
                                     canonical_bytes(share), ctx)
        out.append({"kind": "share-envelope", "package_id": package_id,
                    "node_id": node_id, "x": share["x"], "envelope": env})
    return out


def open_share_envelope(se_env: dict, node_private: bytes,
                        package_id: str | None = None) -> dict:
    if se_env.get("kind") != "share-envelope":
        raise IntegrityError("not a share envelope")
    if package_id is not None and se_env.get("package_id") != package_id:
        raise SecurityViolation("share envelope belongs to another package")
    ctx = f"share|{se_env['package_id']}|{se_env['node_id']}|{se_env['x']}"
    try:
        plain = unwrap_key_for_recipient(node_private, se_env["envelope"], ctx)
    except ValueError as exc:
        raise IntegrityError("share envelope failed to open (wrong package, "
                             "wrong node, or tampering)") from exc
    share = json.loads(plain.decode("ascii"))
    if int(share["x"]) != int(se_env["x"]):
        raise IntegrityError("share x mismatch")
    return share


def seal_exam(package_id: str, identity: dict, public_sections: dict,
              answer_doc: dict, sealed_roster_hash: str,
              site_key: SigningKey,
              authority_key: SigningKey, node_ids: list[str],
              node_public_keys: dict[str, bytes], n: int = DEFAULT_N,
              k: int = DEFAULT_K, created_at: int = 0) -> dict:
    """Seal the answer package.  Returns signed manifest and node envelopes.

    ``sealed_roster_hash`` is accepted for call-site compatibility and is
    recorded in the manifest; recovery does not rely on it, since only the
    site can legitimately pair its roster with its seal.
    """
    if not 1 <= k <= n <= 255 or len(node_ids) != n:
        raise ValueError("invalid threshold or node list")
    if len(node_public_keys) != n:
        raise ValueError("need one public key per node")
    if identity.get("package_id") != package_id:
        raise ValueError("identity does not match package id")

    answer_key = secrets.token_bytes(32)
    answer_ct = aead_encrypt(answer_key, canonical_bytes(answer_doc),
                             _aad(package_id, "answer"))
    share_secret = secrets.token_bytes(32)
    share_set_id = f"share-set|{package_id}"
    shares = shamir_split(share_secret, n, k, share_set_id)
    kwk = _mix(share_secret, package_id, "answer-key-wrap")
    wrapped = aead_encrypt(kwk, answer_key,
                           _aad(package_id, "wrapped-answer-key"))
    manifest = {
        "kind": "answer-seal-manifest",
        "package_id": package_id,
        "identity": identity,
        "sealed_roster_hash": sealed_roster_hash,
        "exam_commitment": exam_commitment(package_id, public_sections,
                                           answer_doc),
        "public_sections_commitment": hashlib.sha256(
            canonical_bytes(public_sections)).hexdigest(),
        "answer_commitment": hashlib.sha256(
            canonical_bytes(answer_doc)).hexdigest(),
        "answer_key_wrapped": wrapped,
        "answer_envelope_digest": hashlib.sha256(
            canonical_bytes(answer_ct)).hexdigest(),
        "share_set_id": share_set_id,
        "share_commitment": secret_commitment(share_secret).hex(),
        "n": n,
        "k": k,
        "node_ids": list(node_ids),
        "release_policy": "all-collected-event-required",
        "created_at": created_at,
    }
    manifest = authority_key.sign(manifest, SEAL_DOMAIN, "exam-authority")
    manifest = site_key.sign(manifest, SEAL_DOMAIN, "site")
    envelopes = make_share_envelopes(package_id, shares, node_public_keys,
                                     node_ids)
    # The sealed answer blob is a public artifact (ciphertext only) shipped
    # beside the manifest and authenticated by answer_envelope_digest.
    answer_blob = {"kind": "answer-envelope", "package_id": package_id,
                   "envelope": answer_ct}
    return {"manifest": manifest, "share_envelopes": envelopes,
            "answer_envelope": answer_blob}


def verify_manifest(manifest: dict, authority_pub: bytes,
                    site_pub: bytes | None = None) -> None:
    if manifest.get("kind") != "answer-seal-manifest":
        raise IntegrityError("not a seal manifest")
    if not verify_object_sig(manifest, SEAL_DOMAIN, authority_pub,
                             role="exam-authority"):
        raise IntegrityError("seal manifest authority signature invalid")
    if site_pub is not None and not verify_object_sig(
            manifest, SEAL_DOMAIN, site_pub, role="site"):
        raise IntegrityError("seal manifest site countersignature invalid")
    if manifest.get("release_policy") != "all-collected-event-required":
        raise IntegrityError("unknown release policy")
    if int(manifest.get("k", 0)) < 1 or int(manifest.get("n", 0)) < \
            int(manifest.get("k", 0)):
        raise IntegrityError("invalid threshold in manifest")


def check_package_binding(manifest: dict, identity: dict) -> None:
    """Reject a manifest belonging to a differently identified package."""
    if manifest.get("identity") != identity:
        raise SecurityViolation(
            "seal manifest identity does not match this course package; "
            "refusing to use another course's sealed material")
    if identity.get("package_id") != manifest.get("package_id"):
        raise SecurityViolation("package id binding mismatch")
    if identity.get("package_id") == manifest.get("identity", {}).get(
            "package_id") and manifest.get("package_id") != \
            identity.get("package_id"):
        raise SecurityViolation("package id mismatch")


def make_open_token(manifest: dict, site_id: str, collected_event: dict,
                    roster_snapshot: dict, site_pub: bytes,
                    authority_key: SigningKey,
                    token_nonce: str | None = None,
                    issued_at: int = 0) -> dict:
    """Authority permission to open, grounded in the barrier event."""
    package_id = manifest["package_id"]
    if not verify_object_sig(manifest, SEAL_DOMAIN, authority_key.public,
                             role="exam-authority"):
        raise SecurityViolation("cannot issue a token for an unverifiable seal")
    if collected_event.get("kind") != "all-collected-event":
        raise SecurityViolation("not an all-collected event")
    if collected_event.get("package_id") != package_id:
        raise SecurityViolation("collected event is for another package")
    if not verify_object_sig(collected_event, COLLECTED_DOMAIN, site_pub,
                             role="site"):
        raise SecurityViolation("collected event signature invalid")
    if collected_event.get("manifest_digest") != digest_obj(manifest):
        raise SecurityViolation("collected event references a different seal")
    if not verify_object_sig(roster_snapshot, ROSTER_SNAPSHOT_DOMAIN, site_pub,
                             role="site"):
        raise SecurityViolation("roster snapshot signature invalid")
    if roster_snapshot.get("roster_hash") != collected_event.get(
            "roster_hash"):
        raise SecurityViolation("snapshot does not match the collected event")
    if not roster_snapshot.get("finalized"):
        raise SecurityViolation("roster snapshot is not finalized")
    active = [s for s in roster_snapshot.get("students", []) if s.get("active")]
    if len(active) != collected_event.get("submission_count"):
        raise SecurityViolation("submission count does not match roster")
    if collected_event.get("submission_count", 0) < 1:
        raise SecurityViolation("empty class cannot trigger release")
    token = {
        "kind": "open-token",
        "package_id": package_id,
        "identity": manifest["identity"],
        "site_id": site_id,
        "manifest_digest": digest_obj(manifest),
        "exam_commitment": manifest["exam_commitment"],
        "share_commitment": manifest["share_commitment"],
        "share_set_id": manifest["share_set_id"],
        "node_ids": manifest["node_ids"],
        "k": manifest["k"],
        "collected_event": collected_event,
        "roster_snapshot": roster_snapshot,
        "nonce": token_nonce or secrets.token_hex(16),
        "issued_at": issued_at,
    }
    return authority_key.sign(token, TOKEN_DOMAIN, "exam-authority")


def verify_open_token(token: dict, manifest: dict, authority_pub: bytes,
                      site_pub: bytes) -> None:
    if token.get("kind") != "open-token":
        raise IntegrityError("not an open token")
    if not verify_object_sig(token, TOKEN_DOMAIN, authority_pub,
                             role="exam-authority"):
        raise IntegrityError("open token signature invalid")
    if token.get("package_id") != manifest.get("package_id"):
        raise SecurityViolation("open token is for a different package")
    if token.get("manifest_digest") != digest_obj(manifest):
        raise SecurityViolation("open token authorizes a different seal")
    if token.get("identity") != manifest.get("identity"):
        raise SecurityViolation("open token identity mismatch")
    if token.get("share_commitment") != manifest.get("share_commitment") or \
            token.get("share_set_id") != manifest.get("share_set_id"):
        raise SecurityViolation("open token does not authorize this share set")
    if token.get("exam_commitment") != manifest.get("exam_commitment"):
        raise SecurityViolation("open token exam commitment mismatch")
    ev = token.get("collected_event", {})
    if ev.get("kind") != "all-collected-event":
        raise SecurityViolation("token carries no collected event")
    if not verify_object_sig(ev, COLLECTED_DOMAIN, site_pub, role="site"):
        raise SecurityViolation("token carries an invalid collected event")
    if ev.get("package_id") != manifest.get("package_id"):
        raise SecurityViolation("token carries an event for another package")
    if ev.get("manifest_digest") != digest_obj(manifest):
        raise SecurityViolation("token event references another seal")
    snap = token.get("roster_snapshot", {})
    if not verify_object_sig(snap, ROSTER_SNAPSHOT_DOMAIN, site_pub,
                             role="site"):
        raise SecurityViolation("token carries an invalid roster snapshot")
    if snap.get("roster_hash") != ev.get("roster_hash"):
        raise SecurityViolation("token snapshot roster mismatch")
    if not snap.get("finalized"):
        raise SecurityViolation("token roster is not finalized")
    active = [s for s in snap.get("students", []) if s.get("active")]
    if len(active) != ev.get("submission_count"):
        raise SecurityViolation("token count does not match roster")


def node_response(node_id: str, node_key: SigningKey,
                  node_encryption_private: bytes, token: dict,
                  share_envelope: dict, site_encrypt_public: bytes,
                  manifest: dict, authority_pub: bytes,
                  site_pub: bytes) -> dict:
    """After checking evidence, re-wrap one share to the requesting site."""
    if share_envelope.get("package_id") != token.get("package_id"):
        raise SecurityViolation("token is for a different package than my share")
    if node_id not in token.get("node_ids", []):
        raise SecurityViolation("this node is not named in the open token")
    verify_open_token(token, manifest, authority_pub, site_pub)
    share = open_share_envelope(share_envelope, node_encryption_private,
                                token["package_id"])
    ctx = (f"open|{token['package_id']}|{node_id}|{token['nonce']}|"
           f"{share['x']}")
    wrapped = wrap_key_for_recipient(site_encrypt_public,
                                     canonical_bytes(share), ctx)
    resp = {
        "kind": "node-open-response",
        "node_id": node_id,
        "package_id": token["package_id"],
        "token_nonce": token["nonce"],
        "wrapped_share": wrapped,
        "share_x": share["x"],
        "node_nonce": secrets.token_hex(16),
    }
    return node_key.sign(resp, NODE_RESPONSE_DOMAIN, "answer-node")


def open_node_response(resp: dict, site_encryption_private: bytes) -> dict:
    """Site-side: unwrap the share returned by a node, bound to the token."""
    ctx = (f"open|{resp['package_id']}|{resp['node_id']}|"
           f"{resp['token_nonce']}|{resp['share_x']}")
    try:
        plain = unwrap_key_for_recipient(site_encryption_private,
                                         resp["wrapped_share"], ctx)
    except ValueError as exc:
        raise IntegrityError("node share did not unwrap (wrong site/token)") \
            from exc
    share = json.loads(plain.decode("ascii"))
    if int(share["x"]) != int(resp["share_x"]):
        raise IntegrityError("node share x mismatch")
    return share


def verify_node_response(resp: dict, node_pub: bytes, token_nonce: str) -> None:
    if resp.get("kind") != "node-open-response":
        raise IntegrityError("not a node response")
    if resp.get("token_nonce") != token_nonce:
        raise IntegrityError("node response is for a different token")
    if not verify_object_sig(resp, NODE_RESPONSE_DOMAIN, node_pub,
                             role="answer-node"):
        raise IntegrityError("node response signature invalid")


def recover_answer(manifest: dict, opened_shares: list[dict],
                   authority_pub: bytes, site_pub: bytes | None = None,
                   answer_envelope: dict | None = None,
                   ) -> tuple[dict, dict]:
    """Reconstruct the answer from at least k opened shares.

    ``answer_envelope`` is the ciphertext blob from the package; its digest
    must match the manifest before it is trusted.
    """
    verify_manifest(manifest, authority_pub, site_pub)
    k = int(manifest["k"])
    if len(opened_shares) < k:
        raise SecurityViolation(
            f"only {len(opened_shares)} of {k} required shares available")
    if answer_envelope is None:
        answer_ct = manifest.get("answer_envelope")
    else:
        if answer_envelope.get("kind") != "answer-envelope" or \
                answer_envelope.get("package_id") != manifest["package_id"]:
            raise IntegrityError("answer envelope does not belong to this seal")
        answer_ct = answer_envelope["envelope"]
        if hashlib.sha256(canonical_bytes(answer_ct)).hexdigest() != \
                manifest["answer_envelope_digest"]:
            raise IntegrityError("answer envelope digest mismatch")
    if answer_ct is None:
        raise SecurityViolation("no answer envelope available")
    secret = shamir_combine(opened_shares, manifest["share_set_id"], k,
                            bytes.fromhex(manifest["share_commitment"]))
    kwk = _mix(secret, manifest["package_id"], "answer-key-wrap")
    try:
        answer_key = aead_decrypt(kwk, manifest["answer_key_wrapped"],
                                  _aad(manifest["package_id"],
                                       "wrapped-answer-key"))
    except ValueError as exc:
        raise IntegrityError("wrapped answer key failed to open") from exc
    try:
        plain = aead_decrypt(answer_key, answer_ct,
                             _aad(manifest["package_id"], "answer"))
    except ValueError as exc:
        raise IntegrityError("answer envelope failed to open") from exc
    answer = json.loads(plain.decode("ascii"))
    if hashlib.sha256(canonical_bytes(answer)).hexdigest() != \
            manifest["answer_commitment"]:
        raise IntegrityError("recovered answer does not match commitment")
    receipt = {
        "kind": "recovery-receipt",
        "package_id": manifest["package_id"],
        "share_commitment": manifest["share_commitment"],
        "answer_commitment": manifest["answer_commitment"],
        "shares_used": [int(s["x"]) for s in opened_shares],
        "recovered_at": time.time(),
    }
    return answer, receipt
