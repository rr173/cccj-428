"""Shamir secret sharing over GF(2^8) with per-share authentication.

Splits a 32-byte secret into ``n`` shares, any ``k`` of which reconstruct it.
Each share carries an HMAC tag bound to (share set identity, x-coordinate,
y-bytes), so shares from a *different* sealed exam (or swapped x positions)
cannot be silently combined.  The tag key is derived from the master secret
itself, which means a threshold set can both reconstruct and verify; fewer
than ``k`` shares reveal nothing about the secret or the tags.
"""
from __future__ import annotations

import secrets

from .kdf import hkdf_sha256, hmac_sha256

_EXP = [0] * 512
_LOG = [0] * 256


def _init_tables() -> None:
    # GF(2^8) with the AES polynomial 0x11b, generator 3.
    x = 1
    for i in range(255):
        _EXP[i] = x
        _LOG[x] = i
        x ^= (x << 1) ^ (0x11b if x & 0x80 else 0)
        x &= 0xff
    for i in range(255, 512):
        _EXP[i] = _EXP[i - 255]


_init_tables()


def _mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError("division by zero in GF(256)")
    if a == 0:
        return 0
    return _EXP[(_LOG[a] - _LOG[b]) % 255]


def _eval_poly(coeffs: list[list[int]], x: int) -> list[int]:
    # Horner evaluation per byte lane; coeffs[0] is the constant term.
    out = [0] * 32
    for lane in range(32):
        acc = 0
        for c in reversed(coeffs[lane]):
            acc = _mul(acc, x) ^ c
        out[lane] = acc
    return out


class InsufficientShares(Exception):
    pass


def _tag_key(secret: bytes) -> bytes:
    return hkdf_sha256(secret, b"lessonpack/shamir", b"share-auth-v1", 32)


def _share_tag(tag_key: bytes, share_set_id: str, x: int, y: bytes) -> str:
    mac = hmac_sha256(
        tag_key, f"share|{share_set_id}|{x}|".encode() + y
    )
    return mac.hex()


def shamir_split(
    secret: bytes, n: int, k: int, share_set_id: str, rng=None
) -> list[dict]:
    """Return ``n`` share dicts ``{"x", "y", "tag"}`` for any-``k`` recovery."""
    if not (1 <= k <= n <= 255):
        raise ValueError("need 1 <= k <= n <= 255")
    if len(secret) != 32:
        raise ValueError("secret must be 32 bytes")
    rng = rng or secrets.SystemRandom()
    coeffs = [[0] * (k) for _ in range(32)]
    for lane in range(32):
        coeffs[lane][0] = secret[lane]
        for power in range(1, k):
            coeffs[lane][power] = rng.randrange(1, 256) if k > 1 else 0
    # ensure no accidental zero polynomial for powers >= 1 across all lanes
    tag_key = _tag_key(secret)
    shares = []
    for x in range(1, n + 1):
        yb = bytes(_eval_poly(coeffs, x))
        shares.append(
            {"x": x, "y": yb.hex(), "tag": _share_tag(tag_key, share_set_id, x, yb)}
        )
    return shares


def shamir_combine(
    shares: list[dict], share_set_id: str, k: int, secret_commitment: bytes
) -> bytes:
    """Reconstruct and authenticate the secret from ``k`` matching shares.

    ``secret_commitment`` must be ``sha256(b"share-secret|" + secret)`` as
    carried in the sealed exam manifest.  Verification chains share tags ->
    tag key -> secret.
    """
    if len(shares) < k:
        raise InsufficientShares(f"need {k} shares, got {len(shares)}")
    xs = [int(s["x"]) for s in shares]
    if len(set(xs)) != len(xs):
        raise ValueError("duplicate share x-coordinate")
    ys = [bytes.fromhex(s["y"]) for s in shares]
    if any(len(y) != 32 for y in ys):
        raise ValueError("malformed share")
    secret = bytearray(32)
    for lane in range(32):
        acc = 0
        for i in range(k):
            xi = xs[i]
            num = 1
            den = 1
            for j in range(k):
                if i == j:
                    continue
                num = _mul(num, xs[j])
                den = _mul(den, xi ^ xs[j])
            basis = _div(num, den)
            acc ^= _mul(ys[i][lane], basis)
        secret[lane] = acc
    secret_b = bytes(secret)
    # Verify all supplied shares authenticate under the reconstructed secret.
    tag_key = _tag_key(secret_b)
    for s, yb in zip(shares, ys):
        if not secrets.compare_digest(
            _share_tag(tag_key, share_set_id, int(s["x"]), yb), str(s["tag"])
        ):
            raise ValueError("share authentication failed")
    if secrets.compare_digest(secret_bytes_commitment(secret_b),
                             secret_commitment):
        return secret_b
    raise ValueError("reconstructed secret does not match commitment")


def secret_bytes_commitment(secret: bytes) -> bytes:
    import hashlib
    return hashlib.sha256(b"share-secret|" + secret).digest()


# Public alias used by callers.
secret_commitment = secret_bytes_commitment
