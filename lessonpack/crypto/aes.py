"""Pure-Python AES-256 block cipher and GCM authenticated encryption.

Only the standard library is available in this environment, so the cipher core
is implemented here.  It follows FIPS-197 (AES) and NIST SP 800-38D (GCM).
GCM here is used with 96-bit random nonces (one-shot keys) and 128-bit tags.
The implementation is constant-time in operations on secret indices?  Not
strictly; table lookups on S-box are data dependent.  This module is therefore
only appropriate for the offline, non-interactive distribution tool in this
repository, never for an online TLS-like oracle exposed to attackers.
"""
from __future__ import annotations

import struct


# ---------------------------------------------------------------------------
# AES core (FIPS-197)
# ---------------------------------------------------------------------------

_SBOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b,
    0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26,
    0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
    0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed,
    0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f,
    0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec,
    0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14,
    0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
    0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f,
    0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
    0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f,
    0xb0, 0x54, 0xbb, 0x16,
]

_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]


def _xtime(a: int) -> int:
    a <<= 1
    if a & 0x100:
        a ^= 0x11b
    return a & 0xff


def _gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a = _xtime(a)
        b >>= 1
    return p


def _build_inv_sbox() -> list[int]:
    inv = [0] * 256
    for i, v in enumerate(_SBOX):
        inv[v] = i
    return inv


_INV_SBOX = _build_inv_sbox()
_MUL2 = [_gmul(i, 2) for i in range(256)]
_MUL3 = [_gmul(i, 3) for i in range(256)]
_MUL9 = [_gmul(i, 9) for i in range(256)]
_MUL11 = [_gmul(i, 11) for i in range(256)]
_MUL13 = [_gmul(i, 13) for i in range(256)]
_MUL14 = [_gmul(i, 14) for i in range(256)]


class AES256:
    """AES with a 32-byte (256-bit) key.  Block size is 16 bytes."""

    ROUNDS = 14
    BLOCK = 16

    def __init__(self, key: bytes):
        if len(key) != 32:
            raise ValueError("AES256 requires a 32-byte key")
        self._rk = self._expand(key)

    # -- key schedule ------------------------------------------------------
    def _expand(self, key: bytes) -> list[int]:
        nk = 8
        total = 4 * (self.ROUNDS + 1)
        w = list(key)  # big-endian bytes -> words
        for i in range(nk, total):
            temp = w[4 * (i - 1): 4 * i]
            if i % nk == 0:
                temp = temp[1:] + temp[:1]
                temp = [_SBOX[b] for b in temp]
                temp[0] ^= _RCON[i // nk - 1]
            elif i % nk == 4:
                temp = [_SBOX[b] for b in temp]
            base = 4 * (i - nk)
            for j in range(4):
                w.append(w[base + j] ^ temp[j])
        return w

    # -- block operations --------------------------------------------------
    def _add_round_key(self, s: list[int], rnd: int) -> None:
        rk = self._rk
        off = 16 * rnd
        for i in range(16):
            s[i] ^= rk[off + i]

    @staticmethod
    def _shift_rows(s: list[int]) -> None:
        # state is column-major: index = row + 4*col
        t = s[:]
        for r in range(1, 4):
            for c in range(4):
                s[r + 4 * c] = t[r + 4 * ((c + r) % 4)]

    @staticmethod
    def _inv_shift_rows(s: list[int]) -> None:
        t = s[:]
        for r in range(1, 4):
            for c in range(4):
                s[r + 4 * c] = t[r + 4 * ((c - r) % 4)]

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("block must be 16 bytes")
        s = list(block)
        self._add_round_key(s, 0)
        for rnd in range(1, self.ROUNDS):
            for i in range(16):
                s[i] = _SBOX[s[i]]
            self._shift_rows(s)
            for c in range(4):
                a0, a1, a2, a3 = s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]
                s[4 * c] = _MUL2[a0] ^ _MUL3[a1] ^ a2 ^ a3
                s[4 * c + 1] = a0 ^ _MUL2[a1] ^ _MUL3[a2] ^ a3
                s[4 * c + 2] = a0 ^ a1 ^ _MUL2[a2] ^ _MUL3[a3]
                s[4 * c + 3] = _MUL3[a0] ^ a1 ^ a2 ^ _MUL2[a3]
            self._add_round_key(s, rnd)
        for i in range(16):
            s[i] = _SBOX[s[i]]
        self._shift_rows(s)
        self._add_round_key(s, self.ROUNDS)
        return bytes(s)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("block must be 16 bytes")
        s = list(block)
        self._add_round_key(s, self.ROUNDS)
        for rnd in range(self.ROUNDS - 1, 0, -1):
            self._inv_shift_rows(s)
            for i in range(16):
                s[i] = _INV_SBOX[s[i]]
            self._add_round_key(s, rnd)
            for c in range(4):
                a0, a1, a2, a3 = s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]
                s[4 * c] = _MUL14[a0] ^ _MUL11[a1] ^ _MUL13[a2] ^ _MUL9[a3]
                s[4 * c + 1] = _MUL9[a0] ^ _MUL14[a1] ^ _MUL11[a2] ^ _MUL13[a3]
                s[4 * c + 2] = _MUL13[a0] ^ _MUL9[a1] ^ _MUL14[a2] ^ _MUL11[a3]
                s[4 * c + 3] = _MUL11[a0] ^ _MUL13[a1] ^ _MUL9[a2] ^ _MUL14[a3]
        self._inv_shift_rows(s)
        for i in range(16):
            s[i] = _INV_SBOX[s[i]]
        self._add_round_key(s, 0)
        return bytes(s)


# ---------------------------------------------------------------------------
# GHASH / GCM (NIST SP 800-38D)
# ---------------------------------------------------------------------------

def _gf_mult(x: int, y: int) -> int:
    """Multiplication in GF(2^128) with GCM's reversed bit convention."""
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ (0xe1 << 120)
        else:
            v >>= 1
    return z


def _ghash(h: bytes, data: bytes) -> bytes:
    y = 0
    h_int = int.from_bytes(h, "big")
    for i in range(0, len(data), 16):
        block = data[i: i + 16]
        if len(block) < 16:
            block = block + b"\x00" * (16 - len(block))
        y = _gf_mult(y ^ int.from_bytes(block, "big"), h_int)
    return y.to_bytes(16, "big")


def _gcm_tag(h: bytes, j0: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    # GHASH over AAD || Ciphertext with 64-bit length block, then E(K, J0)
    aad_len = len(aad) * 8
    ct_len = len(ciphertext) * 8
    padded_aad = aad + b"\x00" * ((16 - len(aad) % 16) % 16)
    padded_ct = ciphertext + b"\x00" * ((16 - len(ciphertext) % 16) % 16)
    lengths = struct.pack(">QQ", aad_len, ct_len)
    return _ghash(h, padded_aad + padded_ct + lengths)


class AES256GCM:
    """AES-256-GCM with a fresh random per-message nonce.

    ``encrypt``/``decrypt`` are class level helpers; construction with
    ``AES256GCM(key)`` binds a key for repeated use.  A 128-bit tag is used.
    """

    TAG_LEN = 16
    NONCE_LEN = 12

    def __init__(self, key: bytes):
        self._aes = AES256(key)
        self._key = bytes(key)

    def _tag(self, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
        h = self._aes.encrypt_block(b"\x00" * 16)
        j0 = nonce + b"\x00\x00\x00\x01"
        s = _gcm_tag(h, j0, ciphertext, aad)
        return bytes(a ^ b for a, b in zip(s, self._aes.encrypt_block(j0)))

    def encrypt(self, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
        if len(nonce) != self.NONCE_LEN:
            raise ValueError("GCM nonce must be 12 bytes")
        j0 = nonce + b"\x00\x00\x00\x01"
        out = bytearray()
        ctr = 2
        for i in range(0, len(plaintext), 16):
            block = j0[:12] + struct.pack(">I", ctr & 0xffffffff)
            ks = self._aes.encrypt_block(block)
            chunk = plaintext[i: i + 16]
            out.extend(bytes(a ^ b for a, b in zip(chunk, ks)))
            ctr += 1
        ct = bytes(out)
        return ct + self._tag(nonce, ct, aad)

    def decrypt(self, nonce: bytes, sealed: bytes, aad: bytes = b"") -> bytes:
        if len(nonce) != self.NONCE_LEN or len(sealed) < self.TAG_LEN:
            raise ValueError("bad GCM input")
        ct, tag = sealed[:-self.TAG_LEN], sealed[-self.TAG_LEN:]
        expected = self._tag(nonce, ct, aad)
        if not _hmac_compare(tag, expected):
            raise ValueError("GCM authentication failed")
        j0 = nonce + b"\x00\x00\x00\x01"
        out = bytearray()
        ctr = 2
        for i in range(0, len(ct), 16):
            block = j0[:12] + struct.pack(">I", ctr & 0xffffffff)
            ks = self._aes.encrypt_block(block)
            chunk = ct[i: i + 16]
            out.extend(bytes(a ^ b for a, b in zip(chunk, ks)))
            ctr += 1
        return bytes(out)


def _hmac_compare(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


def _selftest() -> None:
    """FIPS-197 Appendix C.3 known-answer test for AES-256."""
    key = bytes.fromhex(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    ct = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
    aes = AES256(key)
    assert aes.encrypt_block(pt) == ct, "AES-256 known answer failed"
    assert aes.decrypt_block(ct) == pt, "AES-256 inverse known answer failed"


_selftest()
