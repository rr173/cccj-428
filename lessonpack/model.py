"""Shared primitives: keys, signatures, atomic durable writes, identities."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .canonical import canonical_bytes, digest_obj
from .crypto.ed25519 import (
    ed25519_keypair_from_seed,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
)


class LessonPackError(Exception):
    """Base class for all domain errors."""


class SecurityViolation(LessonPackError):
    """Raised when a protocol guard refuses an unsafe action."""


class IntegrityError(LessonPackError):
    """Raised when signed/anchored data fails verification."""


class ConflictError(LessonPackError):
    """Raised when a roster or submission operation would lose state."""


# ---------------------------------------------------------------------------
# Signatures
# ---------------------------------------------------------------------------

def _signed_payload(obj: dict) -> dict:
    return {k: v for k, v in obj.items() if k != "sigs"}


def sign_object(obj: dict, seed: bytes, domain: str, role: str,
                pub: bytes | None = None) -> dict:
    """Return a copy of ``obj`` with an Ed25519 signature over ``domain``."""
    body = _signed_payload(obj)
    message = domain.encode() + b"\x00" + canonical_bytes(body)
    pub = pub or ed25519_public_key(seed)
    sig = ed25519_sign(seed, message)
    out = dict(body)
    sigs = list(obj.get("sigs", []))
    sigs.append({"role": role, "pub": pub.hex(), "sig": sig.hex(),
                 "domain": domain})
    out["sigs"] = sigs
    return out


def verify_object_sig(obj: dict, domain: str, pub: bytes | None = None,
                      role: str | None = None) -> bool:
    body = _signed_payload(obj)
    message = domain.encode() + b"\x00" + canonical_bytes(body)
    for entry in obj.get("sigs", []):
        if entry.get("domain") != domain:
            continue
        if pub is not None and entry.get("pub") != bytes(pub).hex():
            continue
        if role is not None and entry.get("role") != role:
            continue
        try:
            entry_pub = bytes.fromhex(entry["pub"])
            sig = bytes.fromhex(entry["sig"])
        except (KeyError, ValueError, TypeError):
            continue
        if ed25519_verify(entry_pub, message, sig):
            return True
    return False


# ---------------------------------------------------------------------------
# Key files
# ---------------------------------------------------------------------------

@dataclass
class SigningKey:
    seed: bytes

    @classmethod
    def generate(cls) -> "SigningKey":
        return cls(secrets.token_bytes(32))

    @property
    def public(self) -> bytes:
        return ed25519_public_key(self.seed)

    @property
    def public_hex(self) -> str:
        return self.public.hex()

    def sign(self, obj: dict, domain: str, role: str) -> dict:
        return sign_object(obj, self.seed, domain, role)

    def save(self, path: str) -> None:
        atomic_write_bytes(path, self.seed, mode=0o600)

    @classmethod
    def load(cls, path: str) -> "SigningKey":
        return cls(read_bytes(path))

    def assert_public(self, pub_hex: str) -> None:
        if self.public_hex != pub_hex:
            raise IntegrityError("key does not match pinned public key")


@dataclass
class EncryptionKey:
    """X25519 key used to receive wrapped key material."""
    private: bytes

    @classmethod
    def generate(cls) -> "EncryptionKey":
        return cls(secrets.token_bytes(32))

    @property
    def public(self) -> bytes:
        from .crypto.ed25519 import x25519_public_key
        return x25519_public_key(self.private)

    @property
    def public_hex(self) -> str:
        return self.public.hex()

    def save(self, path: str) -> None:
        atomic_write_bytes(path, self.private, mode=0o600)

    @classmethod
    def load(cls, path: str) -> "EncryptionKey":
        return cls(read_bytes(path))


# ---------------------------------------------------------------------------
# Durable filesystem helpers (write -> fsync -> rename -> fsync dir)
# ---------------------------------------------------------------------------

def fsync_dir(path: str) -> None:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write_bytes(path: str, data: bytes, mode: int = 0o600) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    tmp = os.path.join(directory, ".tmp-" + secrets.token_hex(8))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    fsync_dir(directory)


def atomic_write_json(path: str, obj: Any, mode: int = 0o600) -> None:
    atomic_write_bytes(path, canonical_bytes(obj), mode=mode)


def append_jsonl_durable(path: str, obj: Any) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    line = canonical_bytes(obj) + b"\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line)
        os.fsync(fd)
    finally:
        os.close(fd)
    fsync_dir(directory)


def read_bytes(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


def read_json(path: str) -> Any:
    with open(path, "rb") as fh:
        return json.loads(fh.read().decode("ascii"))


def read_jsonl(path: str) -> list[dict]:
    if not os.path.exists(path):
        return []
    records = []
    with open(path, "rb") as fh:
        for line in fh:
            if line.strip():
                records.append(json.loads(line))
    return records


def now_ms() -> int:
    return int(time.time() * 1000)


# ---------------------------------------------------------------------------
# Package identity (never keyed on course name alone)
# ---------------------------------------------------------------------------

def package_identity(site_id: str, course_name: str, course_code: str,
                     term: str, exam_uuid: str) -> dict:
    if not site_id or not exam_uuid:
        raise ValueError("site_id and exam_uuid are required")
    return {
        "site_id": site_id,
        "course_name": course_name,
        "course_code": course_code,
        "term": term,
        "exam_uuid": exam_uuid,
    }


def package_id_for(identity: dict) -> str:
    return "LP-" + hashlib.sha256(canonical_bytes(identity)).hexdigest()[:24]
