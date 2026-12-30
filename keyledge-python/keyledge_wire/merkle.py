"""RFC 6962 Merkle tree root and selective-disclosure field inclusion proofs."""
from __future__ import annotations

import hashlib
from typing import Any, Iterable, Mapping, Sequence

from .canonical import KeyledgeFormatError
from .schemas import FIELD_PROOF_SCHEMA_V1, is_prefixed_hex


def _lh(d: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + d).digest()


def _nh(l: bytes, r: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + l + r).digest()


def _split(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def _node(leaves: Sequence[bytes]) -> bytes:
    if len(leaves) == 1:
        return _lh(leaves[0])
    k = _split(len(leaves))
    return _nh(_node(leaves[:k]), _node(leaves[k:]))


def merkle_root(hex_leaves: Iterable[str]) -> str:
    """Compute lowercase hex RFC 6962 Merkle root over raw 32-byte hex leaves."""
    leaves = [bytes.fromhex(h) for h in hex_leaves]
    return hashlib.sha256(b"").hexdigest() if not leaves else _node(leaves).hex()


def build_proof(hex_leaves: Sequence[str], index: int) -> list[str]:
    """Build the RFC 6962 audit inclusion path for leaf index."""
    if not (0 <= index < len(hex_leaves)):
        raise IndexError(f"leaf index {index} out of range")
    leaves, path = [bytes.fromhex(h) for h in hex_leaves], []

    def rec(sub: Sequence[bytes], idx: int) -> None:
        if len(sub) == 1:
            return
        k = _split(len(sub))
        if idx < k:
            rec(sub[:k], idx)
            path.append(_node(sub[k:]).hex())
        else:
            rec(sub[k:], idx - k)
            path.append(_node(sub[:k]).hex())

    rec(leaves, index)
    return path


def verify_proof(leaf_hex: str, index: int, tree_size: int, audit_path_hex: Sequence[str], expected_root_hex: str) -> bool:
    """Verify an RFC 6962 audit inclusion proof against expected_root_hex."""
    if tree_size <= 0 or not (0 <= index < tree_size):
        return False
    try:
        lh, sibs = _lh(bytes.fromhex(leaf_hex)), [bytes.fromhex(h) for h in audit_path_hex]
    except ValueError:
        return False

    def rec(idx: int, sz: int, s: Sequence[bytes]) -> bytes | None:
        if sz == 1:
            return lh if not s else None
        if not s:
            return None
        k, sib = _split(sz), s[-1]
        if idx < k:
            left = rec(idx, k, s[:-1])
            return None if left is None else _nh(left, sib)
        right = rec(idx - k, sz - k, s[:-1])
        return None if right is None else _nh(sib, right)

    out = rec(index, tree_size, sibs)
    return out is not None and out.hex() == expected_root_hex


def field_leaf_sha256(field_path: str, commitment: str) -> str:
    """Compute 32-byte hex leaf binding field_path and commitment."""
    return hashlib.sha256(field_path.encode("utf-8") + b"\x00" + commitment.encode("utf-8")).hexdigest()


def build_field_tree(field_commitments: Mapping[str, str]) -> tuple[str, list[tuple[str, str, str]]]:
    """Build sha256:<root> over field commitments ordered by Unicode code point."""
    ordered = [(fp, field_commitments[fp], field_leaf_sha256(fp, field_commitments[fp])) for fp in sorted(field_commitments)]
    return f"sha256:{merkle_root(x[2] for x in ordered)}", ordered


def build_field_proof(field_commitments: Mapping[str, str], disclosed_paths: Iterable[str], event_id: str, event_seq: int, event_hash: str) -> dict[str, Any]:
    """Build a keyledge-field-proof/1 document exposing only disclosed_paths."""
    root, leaves = build_field_tree(field_commitments)
    hex_leaves, idx_map, proofs = [x[2] for x in leaves], {x[0]: i for i, x in enumerate(leaves)}, []
    for path in sorted(set(disclosed_paths)):
        if path not in idx_map:
            raise KeyledgeFormatError(f"unknown field path {path!r}")
        idx = idx_map[path]
        fp, cm, leaf = leaves[idx]
        proofs.append({"audit_path": build_proof(hex_leaves, idx), "commitment": cm, "field_path": fp, "leaf_index": idx, "leaf_sha256": leaf})
    return {"event_hash": event_hash, "event_id": event_id, "event_seq": event_seq, "field_merkle_root": root, "proofs": proofs, "schema": FIELD_PROOF_SCHEMA_V1, "tree_size": len(leaves)}


def verify_field_proof(doc: Mapping[str, Any], expected_field_merkle_root: str) -> bool:
    """Verify every selective field inclusion proof inside a keyledge-field-proof/1 document."""
    root, ts, proofs = doc.get("field_merkle_root"), doc.get("tree_size"), doc.get("proofs")
    if doc.get("schema") != FIELD_PROOF_SCHEMA_V1 or root != expected_field_merkle_root or not is_prefixed_hex(root, "sha256:") or type(ts) is not int or ts <= 0 or not isinstance(proofs, list) or not proofs:
        return False
    for p in proofs:
        if not isinstance(p, dict):
            return False
        fp, cm, leaf, idx, ap = p.get("field_path"), p.get("commitment"), p.get("leaf_sha256"), p.get("leaf_index"), p.get("audit_path")
        if not (isinstance(fp, str) and isinstance(cm, str) and isinstance(leaf, str) and type(idx) is int and 0 <= idx < ts and isinstance(ap, list) and all(isinstance(x, str) for x in ap)):
            return False
        if field_leaf_sha256(fp, cm) != leaf or not verify_proof(leaf, idx, ts, ap, root[7:]):
            return False
    return True
