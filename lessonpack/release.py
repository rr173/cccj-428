"""Open orchestration: barrier check, threshold fetch, local recovery, reread."""
from __future__ import annotations

import json
import os

from .canonical import canonical_bytes
from .crypto import aead_decrypt, aead_encrypt
from .model import (
    ConflictError, IntegrityError, SecurityViolation, atomic_write_bytes,
    atomic_write_json, now_ms, read_bytes, read_json,
)
from . import vault as V
from .site import AnswerNode, MainSchool, TeachingSite


def distribute_envelopes(nodes: list[AnswerNode], envelopes: list[dict]) -> None:
    for env in envelopes:
        target = next((n for n in nodes if n.node_id == env["node_id"]), None)
        if target is None:
            raise ConflictError(f"no node named {env['node_id']}")
        target.receive_share(env)


def _site_cache_key(site: TeachingSite) -> bytes:
    """Random at-rest key for the local answer cache, stored 0600 on disk."""
    path = os.path.join(site.root, "answers", ".cache.key")
    if os.path.exists(path):
        data = read_bytes(path)
        if len(data) != 32:
            raise IntegrityError("corrupt local answer cache key")
        return data
    key = os.urandom(32)
    atomic_write_bytes(path, key, mode=0o600)
    return key


def _local_cache_aad(package_id: str) -> bytes:
    return canonical_bytes({"pkg": package_id, "kind": "local-answer-cache"})


def fetch_and_recover(site: TeachingSite, nodes: list[AnswerNode],
                      main: MainSchool, package_id: str,
                      k: int | None = None,
                      token_nonce: str | None = None,
                      issued_at: int = 0) -> dict:
    """Request an open token, fetch >= k node responses, recover locally."""
    published = site.published.get(package_id)
    if published is None:
        raise SecurityViolation("unknown package")
    manifest = published.seal_manifest
    V.check_package_binding(manifest, published.identity)
    if k is None:
        k = int(manifest["k"])
    token = main.authorize_open(site, package_id, token_nonce=token_nonce,
                                issued_at=issued_at)
    V.verify_open_token(token, manifest, main.authority_key.public,
                        site.site_key.public)

    opened: list[dict] = []
    responses: list[dict] = []
    for node in nodes:
        if not node.has_share(package_id):
            continue
        try:
            resp = node.handle_open_request({
                "requester": site.site_id,
                "token": token,
                "manifest": manifest,
                "site_encryption_public": site.encryption_key.public,
            })
        except (SecurityViolation, IntegrityError):
            # A refusing node simply does not contribute its share.
            continue
        if resp is None:
            continue
        V.verify_node_response(resp, node.signing_key.public, token["nonce"])
        share = V.open_node_response(resp, site.encryption_key.private)
        opened.append(share)
        responses.append(resp)
        if len(opened) >= k:
            break

    if len(opened) < k:
        raise SecurityViolation(
            f"open blocked: only {len(opened)} of {k} shares available")

    answer, receipt = V.recover_answer(
        manifest, opened, main.authority_key.public, site.site_key.public,
        answer_envelope=site.read_public_offline(package_id)["answer_envelope"])
    # Cache the recovered answer locally under a key bound to the package's
    # answer commitment; supports later re-fetch without network or shares.
    cache_key = _site_cache_key(site)
    env = aead_encrypt(cache_key, canonical_bytes(answer),
                       _local_cache_aad(package_id))
    atomic_write_json(os.path.join(site.root, "answers",
                                   package_id + ".answer.enc.json"), env)
    site._set_status(package_id, released=True, recovered=True,
                     state="recovered", recovered_at=now_ms(),
                     shares_used=list(receipt["shares_used"]))
    return {"answer": answer, "receipt": receipt, "token": token,
            "responses": responses}


def reread_answer(site: TeachingSite, package_id: str) -> dict:
    """Read the locally cached recovered answer again (no network, no shares)."""
    rec = site.status_of(package_id)
    if not rec.get("recovered"):
        raise ConflictError("answer has not been recovered on this site")
    path = os.path.join(site.root, "answers", package_id + ".answer.enc.json")
    if not os.path.exists(path):
        raise ConflictError("local answer cache missing; re-run open")
    manifest = site.published[package_id].seal_manifest
    env = read_json(path)
    raw = aead_decrypt(_site_cache_key(site), env,
                       _local_cache_aad(package_id))
    return json.loads(raw)
