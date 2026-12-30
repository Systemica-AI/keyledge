"""Normative Keyledge v1 schemas, M-1 namespace validation, and strict v1.0 custody lock."""
from __future__ import annotations

import hashlib
import re
from typing import Any, Mapping, Sequence

from .canonical import KeyledgeCustodyViolationError, KeyledgeFormatError

ENVELOPE_SCHEMA_URL = "https://schemas.keyledge.com/envelope/1"
ENVELOPE_SCHEMA_V1 = "keyledge-envelope/1"
EPOCH_FENCE_SCHEMA_V1 = "keyledge-epoch-fence/1"
BUNDLE_SCHEMA_V1 = "keyledge-bundle/1"
RECEIPT_SCHEMA_V1 = "keyledge-receipt/1"
FIELD_PROOF_SCHEMA_V1 = "keyledge-field-proof/1"
LEGACY_BUNDLE_SCHEMA_V1 = "notary-bundle/1"
LEGACY_BUNDLE_SCHEMA_V2 = "notary-bundle/2"
LEGACY_RECEIPT_SCHEMA_V1 = "notary-receipt/1"
GENESIS_HASH = "0" * 64
DEFERRED_CMK_VAULT_SCHEME = "keyledge-cmk-vault"
ALLOWED_WORM_SCHEMES = frozenset({"azure-blob-immutable", "gcs-bucket-lock", "s3-object-lock"})
EVENT_KINDS = frozenset({"assert", "supersede", "derive", "retract", "crypto_shred", "release_attest", "action"})
RELEASE_ATTEST_REQUIRED_FIELDS = (
    "release_id", "vendor_id", "product_id", "model_digest", "prompt_digest", "tool_manifest_sha256",
    "eval_report_sha256", "sbom_cyclonedx_sha256", "processing_regions", "subprocessor_manifest_sha256",
    "invalidates_passports", "affected_baseline_ids",
)
_TIME_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", re.ASCII)
_HEX64_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
_SEAT_NS_RE = re.compile(r"ns:seat\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.ASCII)
_SLUG_NS_RE = re.compile(r"ns:(?:project|division|org)\.[a-z0-9][a-z0-9._-]{0,63}", re.ASCII)


def is_canonical_time(v: Any) -> bool:
    return isinstance(v, str) and _TIME_RE.fullmatch(v) is not None


def is_raw_hex64(v: Any) -> bool:
    return isinstance(v, str) and _HEX64_RE.fullmatch(v) is not None


def is_prefixed_hex(v: Any, prefix: str) -> bool:
    return isinstance(v, str) and len(v) == len(prefix) + 64 and v.startswith(prefix) and _HEX64_RE.fullmatch(v[len(prefix):]) is not None


def is_valid_ns_id(ns_id: Any, scope_tier: str | None = None) -> bool:
    if not isinstance(ns_id, str) or not ns_id or (scope_tier is not None and not ns_id.startswith(f"ns:{scope_tier}.")):
        return False
    return (_SEAT_NS_RE if ns_id.startswith("ns:seat.") else _SLUG_NS_RE).fullmatch(ns_id) is not None


def is_code_point_sorted(items: Sequence[str]) -> bool:
    return all(items[i - 1] <= items[i] for i in range(1, len(items)))


def validate_worm_scheme(scheme: Any) -> None:
    if scheme == DEFERRED_CMK_VAULT_SCHEME:
        raise KeyledgeCustodyViolationError("worm_ref.storage_scheme 'keyledge-cmk-vault' is strictly forbidden in v1.0 builds")
    if not isinstance(scheme, str) or scheme not in ALLOWED_WORM_SCHEMES:
        raise KeyledgeFormatError(f"unsupported worm_ref.storage_scheme {scheme!r}")


def validate_worm_ref(w: Any) -> None:
    if not isinstance(w, Mapping):
        raise KeyledgeFormatError("worm_ref must be object")
    validate_worm_scheme(w.get("storage_scheme"))
    if not is_prefixed_hex(w.get("object_uri_commit"), "hmac256:") or not isinstance(w.get("dek_key_id"), str) or not w["dek_key_id"] or not is_prefixed_hex(w.get("ciphertext_sha256"), "sha256:"):
        raise KeyledgeFormatError("invalid worm_ref fields")


def validate_release_attest_payload(p: Mapping[str, Any]) -> None:
    for f in RELEASE_ATTEST_REQUIRED_FIELDS:
        if f not in p:
            raise KeyledgeFormatError(f"release_attest missing {f!r}")
    if any(not isinstance(p[f], str) or not p[f] for f in ("release_id", "vendor_id", "product_id")):
        raise KeyledgeFormatError("release_attest id fields required")
    if any(not is_prefixed_hex(p[f], "sha256:") for f in ("model_digest", "tool_manifest_sha256", "eval_report_sha256", "sbom_cyclonedx_sha256", "subprocessor_manifest_sha256")):
        raise KeyledgeFormatError("release_attest sha256 field invalid")
    if not (is_prefixed_hex(p["prompt_digest"], "hmac256:") or is_prefixed_hex(p["prompt_digest"], "sha256:")):
        raise KeyledgeFormatError("release_attest.prompt_digest invalid")
    for f in ("processing_regions", "invalidates_passports", "affected_baseline_ids"):
        arr = p[f]
        if not isinstance(arr, list) or any(not isinstance(x, str) or not x for x in arr) or (f == "processing_regions" and not arr) or not is_code_point_sorted(arr):
            raise KeyledgeFormatError(f"release_attest.{f} invalid or unsorted")


def validate_envelope(env: Mapping[str, Any]) -> None:
    tier, ns_id, kind, p = env.get("scope_tier"), env.get("ns_id"), env.get("kind"), env.get("payload")
    if env.get("$schema") != ENVELOPE_SCHEMA_URL or env.get("schema") != ENVELOPE_SCHEMA_V1 or not isinstance(env.get("tenant_id"), str) or not env["tenant_id"] or not isinstance(env.get("stream_id"), str) or not env["stream_id"]:
        raise KeyledgeFormatError("invalid envelope header")
    if tier not in ("seat", "project", "division", "org") or not is_valid_ns_id(ns_id, tier) or type(env.get("seq")) is not int or env["seq"] < 0 or not is_canonical_time(env.get("tx_time")) or not is_canonical_time(env.get("valid_time")) or kind not in EVENT_KINDS or not isinstance(p, Mapping):
        raise KeyledgeFormatError("invalid M-1 ns_id/seq/timestamps/kind/payload")
    if p.get("worm_ref") is not None:
        validate_worm_ref(p["worm_ref"])
    if kind in ("assert", "supersede"):
        if any(not isinstance(p.get(f), str) or not p[f] for f in ("belief_id", "source_id", "attribute_tag")) or (kind == "supersede" and (not isinstance(p.get("supersedes"), str) or not p["supersedes"])) or not (is_prefixed_hex(p.get("subject_commit"), "hmac256:") and is_prefixed_hex(p.get("value_commit"), "hmac256:") and is_prefixed_hex(p.get("field_merkle_root"), "sha256:")):
            raise KeyledgeFormatError(f"invalid {kind} payload")
    elif kind == "derive":
        if any(not isinstance(p.get(f), str) or not p[f] for f in ("belief_id", "rule_id", "attribute_tag")) or not isinstance(p.get("premises"), list) or not p["premises"] or any(not isinstance(x, str) for x in p["premises"]) or not (is_prefixed_hex(p.get("subject_commit"), "hmac256:") and is_prefixed_hex(p.get("value_commit"), "hmac256:") and is_prefixed_hex(p.get("field_merkle_root"), "sha256:")):
            raise KeyledgeFormatError("invalid derive payload")
    elif kind == "retract":
        if not isinstance(p.get("source_id"), str) or not p["source_id"] or not isinstance(p.get("reason_code"), str) or not p["reason_code"] or (p.get("effective_from") is not None and not is_canonical_time(p.get("effective_from"))) or type(p.get("epoch_increment")) is not int or p["epoch_increment"] < 1:
            raise KeyledgeFormatError("invalid retract payload")
    elif kind == "crypto_shred":
        if not (is_prefixed_hex(p.get("subject_commit"), "hmac256:") and isinstance(p.get("dek_key_id"), str) and p["dek_key_id"] and is_prefixed_hex(p.get("kms_destruction_attestation_sha256"), "sha256:") and isinstance(p.get("reason_code"), str) and p["reason_code"] and isinstance(p.get("affected_worm_refs"), list) and all(isinstance(x, str) for x in p["affected_worm_refs"])):
            raise KeyledgeFormatError("invalid crypto_shred payload")
    elif kind == "release_attest":
        validate_release_attest_payload(p)
    elif kind == "action":
        ef = p.get("epoch_fence")
        if not (isinstance(p.get("action_id"), str) and p["action_id"] and is_prefixed_hex(p.get("actor_commit"), "hmac256:") and isinstance(p.get("action_class"), str) and p["action_class"] and p.get("impact_tier") in ("low", "medium", "high", "critical") and isinstance(p.get("relied_on"), list) and all(isinstance(x, str) for x in p["relied_on"]) and isinstance(ef, Mapping) and type(ef.get("required_epoch")) is int and type(ef.get("observed_epoch")) is int and ef.get("fence_mode") in ("shadow", "enforce") and ef.get("verdict") in ("allow", "would_block", "block")):
            raise KeyledgeFormatError("invalid action payload")


def validate_epoch_fence(t: Mapping[str, Any]) -> None:
    if t.get("schema") != EPOCH_FENCE_SCHEMA_V1 or not isinstance(t.get("tenant_id"), str) or not t["tenant_id"] or not isinstance(t.get("scope_id"), str) or not t["scope_id"] or not is_valid_ns_id(t.get("ns_id")):
        raise KeyledgeFormatError("invalid epoch fence header")
    if type(t.get("epoch")) is not int or t["epoch"] < 0 or not is_canonical_time(t.get("issued_at")) or not is_canonical_time(t.get("expires_at")) or t["issued_at"] > t["expires_at"]:
        raise KeyledgeFormatError("invalid epoch or timestamps")
    if t.get("fail_mode") not in ("open_with_alert", "closed") or not isinstance(t.get("reason_code"), str) or not t["reason_code"] or not isinstance(t.get("key_id"), str) or not t["key_id"] or not isinstance(t.get("sig_ed25519_b64"), str) or not t["sig_ed25519_b64"] or not isinstance(t.get("revoked_belief_bloom_b64"), str):
        raise KeyledgeFormatError("invalid epoch fence metadata")
    if any(not isinstance(t.get(f), list) or any(not isinstance(x, str) for x in t[f]) for f in ("revoked_sources", "revoked_releases", "revoked_action_classes")):
        raise KeyledgeFormatError("epoch fence revoked lists invalid")


def validate_receipt_shape(r: Mapping[str, Any]) -> None:
    if r.get("schema") != RECEIPT_SCHEMA_V1:
        raise KeyledgeFormatError("invalid receipt schema")
    kind = r.get("kind")
    if kind == "crypto_shred":
        if r.get("ledger_tree_mutated") is not False or type(r.get("affected_worm_refs_count")) is not int or not is_prefixed_hex(r.get("subject_commit"), "hmac256:") or not is_prefixed_hex(r.get("kms_destruction_attestation_sha256"), "sha256:") or not isinstance(r.get("dek_key_id"), str) or not r["dek_key_id"] or not isinstance(r.get("reason_code"), str) or not r["reason_code"] or not is_canonical_time(r.get("recorded_at")):
            raise KeyledgeFormatError("invalid crypto_shred receipt or ledger_tree_mutated != false")
    elif kind != "retract":
        raise KeyledgeFormatError(f"unknown receipt kind {kind!r}")


def receipt_filename(key: str) -> str:
    """Injective receipts/<readable>-<h16>.json naming rule (ASCII A-Z lowercase only)."""
    readable = "".join(
        chr(o + 32) if 65 <= o <= 90 else (chr(o) if (97 <= o <= 122) or (48 <= o <= 57) or o in (46, 95, 45) else "_")
        for o in map(ord, key)
    )[:48]
    return f"receipts/{readable}-{hashlib.sha256(key.encode('utf-8')).hexdigest()[:16]}.json"
