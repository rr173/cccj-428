"""High-level AEAD sealing and X25519 recipient key wrapping."""
from __future__ import annotations

import os

from .aes import AES256GCM
from .ed25519 import x25519
from .kdf import hkdf_sha256


def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"",
                 nonce: bytes | None = None) -> dict:
    no = nonce or os.urandom(12)
    sealed = AES256GCM(key).encrypt(no, plaintext, aad)
    return {"nonce": no.hex(), "ct": sealed.hex()}


def aead_decrypt(key: bytes, envelope: dict, aad: bytes = b"") -> bytes:
    return AES256GCM(key).decrypt(
        bytes.fromhex(envelope["nonce"]), bytes.fromhex(envelope["ct"]), aad)


def _wrap_key(shared: bytes, context: str) -> bytes:
    return hkdf_sha256(shared, b"lessonpack/x25519", context.encode(), 32)


def wrap_key_for_recipient(recipient_public: bytes, key: bytes,
                           context: str, ephemeral_private: bytes | None = None,
                           nonce: bytes | None = None) -> dict:
    eph_priv = ephemeral_private or os.urandom(32)
    from .ed25519 import x25519_public_key
    eph_pub = x25519_public_key(eph_priv)
    shared = x25519(eph_priv, recipient_public)
    wrap_key = _wrap_key(shared, context)
    env = aead_encrypt(wrap_key, key, context.encode(), nonce)
    env["eph"] = eph_pub.hex()
    return env


def unwrap_key_for_recipient(recipient_private: bytes, envelope: dict,
                             context: str) -> bytes:
    eph_pub = bytes.fromhex(envelope["eph"])
    shared = x25519(recipient_private, eph_pub)
    wrap_key = _wrap_key(shared, context)
    return aead_decrypt(wrap_key, envelope, context.encode())
