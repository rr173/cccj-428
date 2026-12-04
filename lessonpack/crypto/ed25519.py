"""Pure-Python Ed25519 signatures (RFC 8032) and X25519 (RFC 7748).

Scalar multiplication is written in extended coordinates?  Simplicity over
speed: only ``ed25519``/``x25519`` operations needed by an offline tool are
provided.  This is a careful straight-from-the-RFC implementation, not a
hardened library.
"""
from __future__ import annotations

import hashlib
import os

_p = 2 ** 255 - 19
_q = 2 ** 252 + 27742317777372353535851937790883648493  # group order

_d = -121665 * pow(121666, _p - 2, _p) % _p
_d2 = 2 * _d % _p
_I = pow(2, (_p - 1) // 4, _p)


# ---------------------------------------------------------------------------
# Ed25519
# ---------------------------------------------------------------------------

def _sha512_int(data: bytes) -> int:
    return int.from_bytes(hashlib.sha512(data).digest(), "little")


def _edwards_add(P, Q):
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Q
    a = (y1 - x1) * (y2 - x2) % _p
    b = (y1 + x1) * (y2 + x2) % _p
    c = t1 * _d2 * t2 % _p
    dd = z1 * 2 * z2 % _p
    e = b - a
    f = dd - c
    g = dd + c
    h = b + a
    return (e * f % _p, g * h % _p, f * g % _p, e * h % _p)


def _edwards_double(P):
    x1, y1, z1, t1 = P
    a = x1 * x1 % _p
    b = y1 * y1 % _p
    c = 2 * z1 * z1 % _p
    e = (x1 + y1) * (x1 + y1) % _p - a - b
    g = -a + b
    f = g - c
    h = -a - b
    return (e * f % _p, g * h % _p, f * g % _p, e * h % _p)


def _edwards_scalarmult(P, e: int):
    Q = (0, 1, 1, 0)
    R = P
    while e > 0:
        if e & 1:
            Q = _edwards_add(Q, R)
        R = _edwards_double(R)
        e >>= 1
    return Q


def _recover_x(y: int, sign: int) -> int:
    if y >= _p:
        raise ValueError("invalid point")
    x2 = (y * y - 1) * pow(_d * y * y + 1, _p - 2, _p) % _p
    if x2 == 0:
        if sign:
            raise ValueError("invalid point")
        return 0
    x = pow(x2, (_p + 3) // 8, _p)
    if (x * x - x2) % _p != 0:
        x = x * _I % _p
    if (x * x - x2) % _p != 0:
        raise ValueError("invalid point")
    if (x & 1) != sign:
        x = _p - x
    return x


def _base_point():
    gy = 4 * pow(5, _p - 2, _p) % _p
    gx = _recover_x(gy, 0)
    return (gx, gy, 1, gx * gy % _p)


_ED_BASE = _base_point()


def _encode_point(P) -> bytes:
    x, y, z, _t = P
    zinv = pow(z, _p - 2, _p)
    x = x * zinv % _p
    y = y * zinv % _p
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _decode_point(s: bytes):
    if len(s) != 32:
        raise ValueError("point must be 32 bytes")
    val = int.from_bytes(s, "little")
    y = val & ((1 << 255) - 1)
    sign = val >> 255
    if y >= _p:
        raise ValueError("non-canonical point")
    x = _recover_x(y, sign)
    return (x, y, 1, x * y % _p)


def _hash_to_point(r: bytes) -> int:
    return _sha512_int(r) % _q


def _clamp_scalar(h: bytes) -> int:
    a = bytearray(h[:32])
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    return int.from_bytes(a, "little")


def ed25519_keypair_from_seed(seed: bytes) -> tuple[bytes, bytes]:
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = _clamp_scalar(h)
    A = _encode_point(_edwards_scalarmult(_ED_BASE, a))
    return A, seed


def ed25519_public_key(seed: bytes) -> bytes:
    return ed25519_keypair_from_seed(seed)[0]


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    A, _ = ed25519_keypair_from_seed(seed)
    h = hashlib.sha512(seed).digest()
    a = _clamp_scalar(h)
    prefix = h[32:]
    r = _hash_to_point(prefix + message)
    R = _encode_point(_edwards_scalarmult(_ED_BASE, r))
    k = _hash_to_point(R + A + message)
    S = (r + k * a) % _q
    return R + S.to_bytes(32, "little")


def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    try:
        A = _decode_point(public)
    except ValueError:
        return False
    R_enc = signature[:32]
    try:
        R = _decode_point(R_enc)
    except ValueError:
        return False
    S = int.from_bytes(signature[32:], "little")
    if S >= _q:
        return False
    k = _hash_to_point(R_enc + public + message)
    # Check S*B == R + k*A  <=>  S*B - k*A == R
    SB = _edwards_scalarmult(_ED_BASE, S)
    kA = _edwards_scalarmult(A, k)
    # negate kA: (-x, y, z, -t)
    neg_kA = ((_p - kA[0]) % _p, kA[1], kA[2], (_p - kA[3]) % _p)
    lhs = _edwards_add(SB, neg_kA)
    return _encode_point(lhs) == _encode_point(R)


def ed25519_keypair() -> tuple[bytes, bytes]:
    seed = os.urandom(32)
    return ed25519_keypair_from_seed(seed)


# ---------------------------------------------------------------------------
# X25519 (RFC 7748)
# ---------------------------------------------------------------------------

_A24 = 121665


def _x25519_clamp(k: bytes) -> int:
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return int.from_bytes(k, "little")


def x25519(scalar: bytes, u_point: bytes) -> bytes:
    if len(scalar) != 32 or len(u_point) != 32:
        raise ValueError("x25519 inputs must be 32 bytes")
    k = _x25519_clamp(scalar)
    u = bytearray(u_point)
    u[31] &= 127
    x1 = int.from_bytes(u, "little") % _p
    x2, z2 = 1, 0
    x3, z3 = x1, 1
    swap = 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        a = (x2 + z2) % _p
        aa = a * a % _p
        b = (x2 - z2) % _p
        bb = b * b % _p
        e = (aa - bb) % _p
        c = (x3 + z3) % _p
        dd = (x3 - z3) % _p
        da = dd * a % _p
        cb = c * b % _p
        x3 = (da + cb) * (da + cb) % _p
        z3 = x1 * (da - cb) * (da - cb) % _p
        x2 = aa * bb % _p
        z2 = e * (aa + _A24 * e) % _p
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * pow(z2, _p - 2, _p) % _p).to_bytes(32, "little")


_X25519_BASE = (9).to_bytes(32, "little")


def x25519_public_key(private: bytes) -> bytes:
    return x25519(private, _X25519_BASE)


def x25519_keypair() -> tuple[bytes, bytes]:
    private = os.urandom(32)
    return x25519_public_key(private), private


def _selftest() -> None:
    """RFC 8032 test vector 1 and RFC 7748 Diffie-Hellman vector."""
    seed = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pub = bytes.fromhex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    msg = b""
    sig = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert ed25519_public_key(seed) == pub
    assert ed25519_sign(seed, msg) == sig
    assert ed25519_verify(pub, msg, sig)
    assert not ed25519_verify(pub, b"x", sig)

    # RFC 7748 section 5.2 vector 1 (private, public, peer, shared)
    alice_priv = bytes.fromhex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    alice_pub = bytes.fromhex(
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    bob_pub = bytes.fromhex(
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    shared = bytes.fromhex(
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
    assert x25519_public_key(alice_priv) == alice_pub
    assert x25519(alice_priv, bob_pub) == shared


_selftest()
