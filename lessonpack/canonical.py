"""Deterministic serialization used for every signature and digest.

All signed/verifiable objects in this project are first reduced to canonical
JSON bytes (ASCII, sorted keys, no whitespace).  Never serialize security
relevant data with ``repr`` or insertion-ordered JSON.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any


def canonical_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest_obj(obj: Any) -> str:
    return sha256_hex(canonical_bytes(obj))


def domain_digest(domain: str, obj: Any) -> str:
    return sha256_hex(canonical_bytes({"d": domain, "v": obj}))


def bytes_hex(data: bytes) -> dict:
    """Wrapper that makes raw bytes safe inside canonical JSON."""
    return {"h": data.hex()}
