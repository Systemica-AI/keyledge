"""Pure stdlib RFC 8032 Ed25519 signature generation and verification."""
from __future__ import annotations

import hashlib

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_D2, _SQRT_M1, _NEUTRAL = (2 * _D) % _P, pow(2, (_P - 1) // 4, _P), (0, 1, 1, 0)


def _recover_x(y: int, sign: int) -> int | None:
    y2 = (y * y) % _P
    u, v = (y2 - 1) % _P, (_D * y2 + 1) % _P
    v3 = (v * v * v) % _P
    x = (u * v3 * pow((u * v3 * v3 * v) % _P, (_P - 5) // 8, _P)) % _P
    vx2 = (v * x * x) % _P
    if vx2 != u:
        if vx2 != (-u) % _P:
            return None
        x = (x * _SQRT_M1) % _P
    if x == 0 and sign == 1:
        return None
    return _P - x if (x & 1) != sign else x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _recover_x(_BY, 0)
assert _BX is not None
_BASE = (_BX, _BY, 1, (_BX * _BY) % _P)


def _add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a, b = ((y1 - x1) * (y2 - x2)) % _P, ((y1 + x1) * (y2 + x2)) % _P
    c, d = (t1 * _D2 * t2) % _P, (z1 * 2 * z2) % _P
    e, f, g, h = (b - a) % _P, (d - c) % _P, (d + c) % _P, (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _mul(k: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    acc, add = _NEUTRAL, pt
    while k > 0:
        if k & 1:
            acc = _add(acc, add)
        add = _add(add, add)
        k >>= 1
    return acc


def _encode(pt: tuple[int, int, int, int]) -> bytes:
    zi = pow(pt[2], _P - 2, _P)
    ax, ay = (pt[0] * zi) % _P, (pt[1] * zi) % _P
    out = bytearray(ay.to_bytes(32, "little"))
    if ax & 1:
        out[31] |= 0x80
    return bytes(out)


def _decode(enc: bytes) -> tuple[int, int, int, int] | None:
    if len(enc) != 32:
        return None
    buf = bytearray(enc)
    sign_bit, buf[31] = (buf[31] >> 7) & 1, buf[31] & 0x7F
    y = int.from_bytes(buf, "little")
    x = None if y >= _P else _recover_x(y, sign_bit)
    return None if x is None else (x, y, 1, (x * y) % _P)


def _clamp(low32: bytes) -> int:
    c = bytearray(low32)
    c[0] &= 248
    c[31] = (c[31] & 127) | 64
    return int.from_bytes(c, "little")


def public_key_from_seed(seed32: bytes) -> bytes:
    """Derive 32-byte RFC 8032 public key from 32-byte seed."""
    if len(seed32) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    return _encode(_mul(_clamp(hashlib.sha512(seed32).digest()[:32]), _BASE))


def sign(seed32: bytes, message: bytes) -> bytes:
    """Produce a deterministic 64-byte RFC 8032 Ed25519 signature."""
    if len(seed32) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed32).digest()
    a = _clamp(h[:32])
    pub = _encode(_mul(a, _BASE))
    r = int.from_bytes(hashlib.sha512(h[32:] + message).digest(), "little") % _L
    r_enc = _encode(_mul(r, _BASE))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), "little") % _L
    return r_enc + ((r + k * a) % _L).to_bytes(32, "little")


def verify(public_key32: bytes, message: bytes, signature64: bytes) -> bool:
    """Verify a 64-byte RFC 8032 Ed25519 signature."""
    if len(public_key32) != 32 or len(signature64) != 64:
        return False
    a_pt, r_pt = _decode(public_key32), _decode(signature64[:32])
    s = int.from_bytes(signature64[32:], "little")
    if a_pt is None or r_pt is None or s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(signature64[:32] + public_key32 + message).digest(), "little") % _L
    lhs, rhs = _mul(s, _BASE), _add(r_pt, _mul(k, a_pt))
    return (lhs[0] * rhs[2] - rhs[0] * lhs[2]) % _P == 0 and (lhs[1] * rhs[2] - rhs[1] * lhs[2]) % _P == 0
