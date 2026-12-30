"""Byte-identical RFC 8785 integer-only canonical JSON, strict parser, and keyed HMAC commitments."""
from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any


class KeyledgeFormatError(ValueError):
    """Raised when wire JSON or schema input is malformed."""


class KeyledgeCanonicalizationError(ValueError):
    """Raised when a value cannot be serialized to canonical integer-only JSON."""


class KeyledgeCustodyViolationError(ValueError):
    """Raised when a strict v1.0 custody invariant is violated."""


def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise KeyledgeFormatError(f"duplicate object key {k!r}")
        out[k] = v
    return out


def _no_float(tok: str) -> Any:
    raise KeyledgeCanonicalizationError(f"non-integer number {tok!r} is forbidden")


def _no_const(tok: str) -> Any:
    raise KeyledgeFormatError(f"non-JSON constant {tok!r} is forbidden")


def _check_types(v: Any, *, allow_float: bool = False) -> None:
    if v is None or isinstance(v, (bool, int)):
        return
    if isinstance(v, float):
        if allow_float:
            return
        raise KeyledgeCanonicalizationError(f"non-integer float {v!r} is forbidden")
    if isinstance(v, str):
        try:
            v.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise KeyledgeCanonicalizationError("string contains a lone surrogate") from exc
        return
    if isinstance(v, list):
        for item in v:
            _check_types(item, allow_float=allow_float)
        return
    if isinstance(v, dict):
        for k, val in v.items():
            if not isinstance(k, str):
                raise KeyledgeCanonicalizationError("object keys must be strings")
            _check_types(k, allow_float=allow_float)
            _check_types(val, allow_float=allow_float)
        return
    raise KeyledgeCanonicalizationError(f"unsupported value type {type(v).__name__}")


def parse_json(data: bytes | str, *, allow_non_int: bool = False) -> Any:
    """Strictly parse UTF-8 JSON rejecting BOM, duplicate keys, lone surrogates, and non-integers."""
    if isinstance(data, bytes):
        if data.startswith(b"\xef\xbb\xbf"):
            raise KeyledgeFormatError("UTF-8 BOM is forbidden")
        try:
            text = data.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise KeyledgeFormatError(f"invalid UTF-8: {exc}") from exc
    else:
        if data.startswith("\ufeff"):
            raise KeyledgeFormatError("UTF-8 BOM is forbidden")
        text = data
    try:
        obj = json.loads(text, object_pairs_hook=_no_dups, parse_float=None if allow_non_int else _no_float, parse_constant=_no_const)
    except (KeyledgeFormatError, KeyledgeCanonicalizationError):
        raise
    except ValueError as exc:
        raise KeyledgeFormatError(f"invalid JSON: {exc}") from exc
    try:
        _check_types(obj, allow_float=allow_non_int)
    except KeyledgeCanonicalizationError as exc:
        raise KeyledgeFormatError(str(exc)) from exc
    return obj


def canonical_json_str(value: Any) -> str:
    """Serialize value to canonical integer-only RFC 8785 JSON string."""
    _check_types(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def canonical_json(value: Any) -> bytes:
    """Serialize value to canonical UTF-8 bytes."""
    return canonical_json_str(value).encode("utf-8", errors="strict")


def sha256_hex(data: bytes | str) -> str:
    """Lowercase hex SHA-256 digest."""
    return hashlib.sha256(data.encode("utf-8", errors="strict") if isinstance(data, str) else data).hexdigest()


def chain_hash(prev_hash_hex: str, body: dict[str, Any]) -> str:
    """Compute chain hash: sha256_hex(utf8(prev_hash_hex) || canonical(body))."""
    return sha256_hex(prev_hash_hex.encode("utf-8") + canonical_json(body))


def commit(blinding_key: bytes, domain: str, field_path: str, canonical_bytes: bytes) -> str:
    """Compute domain-separated keyed HMAC-SHA256 commitment."""
    if len(blinding_key) < 32:
        raise ValueError("blinding_key must be >= 32 bytes")
    if not domain or not field_path:
        raise ValueError("domain and field_path required")
    prefix = f"keyledge:v1:{domain}:{field_path}".encode("utf-8", errors="strict")
    return "hmac256:" + hmac.new(blinding_key, prefix + b"\x00" + canonical_bytes, hashlib.sha256).hexdigest()


def commit_value(blinding_key: bytes, domain: str, field_path: str, value: Any) -> str:
    """Compute domain-separated commitment over canonical JSON of value."""
    return commit(blinding_key, domain, field_path, canonical_json(value))


def type_strict_equals(a: Any, b: Any) -> bool:
    """Type-strict structural equality (1 != True, 14.0 != 14)."""
    try:
        return canonical_json_str(a) == canonical_json_str(b)
    except KeyledgeCanonicalizationError:
        return False


def display_json(value: Any) -> str:
    """ASCII indented JSON matching json.dumps(indent=2, sort_keys=True)."""
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True)
