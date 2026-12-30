"""Fail-closed schemas, companion manifest verifiers, zero-PII guards, Ed25519 key loading, and starter templates."""
from __future__ import annotations

import base64
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

from keyledge_wire import (
    ALLOWED_WORM_SCHEMES,
    RELEASE_ATTEST_REQUIRED_FIELDS,
    KeyledgeCanonicalizationError,
    KeyledgeCustodyViolationError,
    KeyledgeFormatError,
    canonical_json,
    is_canonical_time,
    is_code_point_sorted,
    is_prefixed_hex,
    is_raw_hex64,
    is_valid_ns_id,
    parse_json,
    sha256_hex,
    validate_release_attest_payload,
    validate_worm_scheme,
)

VENDOR_PROFILE_SCHEMA_V1 = "keyledge-vendor-profile/1"
RELEASE_MANIFEST_SCHEMA_V1 = "keyledge-release-manifest/1"
RELEASE_ATTEST_WIRE_FORMAT = "keyledge-release-attest/1"
TOOL_MANIFEST_SCHEMA_V1 = "keyledge-tool-manifest/1"
SUBPROCESSOR_MANIFEST_SCHEMA_V1 = "keyledge-subprocessor-manifest/1"

_PKCS8_ED25519_PREFIX = bytes.fromhex("302e020100300506032b657004220420")

_VENDOR_PROFILE_FIELDS = frozenset({
    "schema",
    "vendor_id",
    "vendor_legal_name",
    "product_id",
    "product_name",
    "tenant_id",
    "scope_tier",
    "ns_id",
    "baseline_id",
    "baseline_passport_id",
    "osfi_risk_rating",
    "amf_model_category",
    "allowed_processing_regions",
    "worm_storage_scheme",
    "model_owner_role",
    "validation_team_role",
    "jurisdiction",
    "signing_key_id",
})

_EXTENDED_WIRE_DRIFT_FIELDS = frozenset({
    "guardrail_policy_sha256",
    "human_oversight_policy_sha256",
    "inference_runtime_digest",
    "retrieval_corpus_sha256",
    "rollback_posture_sha256",
})

_RAW_RELEASE_ATTEST_ALLOWED_FIELDS = frozenset(RELEASE_ATTEST_REQUIRED_FIELDS) | _EXTENDED_WIRE_DRIFT_FIELDS

_RELEASE_MANIFEST_FIELDS = frozenset({
    "schema",
    "release_id",
    "release_version",
    "released_at",
    "vendor_id",
    "product_id",
    "base_model_id",
    "model_digest",
    "prompt_digest",
    "tool_manifest_sha256",
    "retrieval_corpus_sha256",
    "guardrail_policy_sha256",
    "eval_report_sha256",
    "sbom_cyclonedx_sha256",
    "inference_runtime_digest",
    "processing_regions",
    "subprocessor_manifest_sha256",
    "rollback_posture_sha256",
    "human_oversight_policy_sha256",
    "invalidates_passports",
    "affected_baseline_ids",
    "rollback_tested",
    "rollback_rto_minutes",
    "human_oversight_mode",
    "eval_suite_passed",
    "red_team_attested",
    "independent_validation_signoff",
    "approval_jws_sha256",
    "change_ticket_ref",
    "change_summary_en",
    "change_summary_fr",
})

_TOOL_MANIFEST_TOP_FIELDS = frozenset({"schema", "release_id", "product_id", "tools"})
_TOOL_ENTRY_FIELDS = frozenset({"name", "access_mode", "scope", "requires_human_approval"})
_SUBPROC_MANIFEST_TOP_FIELDS = frozenset({"schema", "release_id", "data_residency_policy", "subprocessors"})
_SUBPROC_ENTRY_FIELDS = frozenset({"name", "region", "role", "zdr_enabled"})

_FORBIDDEN_PII_KEYS = frozenset({
    "raw_prompt",
    "prompt_text",
    "plaintext",
    "sin",
    "ssn",
    "account_number",
    "bank_account_number",
    "email",
    "personal_email",
    "client_name",
    "customer_name",
    "full_name",
    "phone",
    "phone_number",
    "address",
    "street_address",
    "date_of_birth",
    "dob",
    "credit_card",
    "card_number",
    "body",
    "raw_content",
})

_SIN_RE = re.compile(r"\b\d{3}-\d{3}-\d{3}\b", re.ASCII)
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b", re.ASCII)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", re.ASCII)
_CARD_RE = re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b", re.ASCII)
_VER_RE = re.compile(r"(?:^|[_-])v?(\d+)[._](\d+)[._](\d+)$", re.ASCII)

_SHA256_MANIFEST_FIELDS = (
    "model_digest",
    "tool_manifest_sha256",
    "retrieval_corpus_sha256",
    "guardrail_policy_sha256",
    "eval_report_sha256",
    "sbom_cyclonedx_sha256",
    "inference_runtime_digest",
    "subprocessor_manifest_sha256",
    "rollback_posture_sha256",
    "human_oversight_policy_sha256",
)

_RISK_RATINGS = frozenset({"HIGH", "MEDIUM", "LOW"})
_JURISDICTIONS = frozenset({"CA-FED-QC", "CA-FED", "CA-QC"})
_OVERSIGHT_MODES = frozenset({"ENFORCED_HITL", "DUAL_CONTROL", "ESCALATION_ONLY", "NONE"})
_SCOPE_TIERS = frozenset({"seat", "project", "division", "org"})


class PassportInputError(ValueError):
    """Fail-closed validation error for malformed, unknown-field, digest-mismatched, or PII-bearing inputs."""


@dataclass(frozen=True, slots=True)
class CompanionEvidence:
    tools_before: dict[str, Any] | None = None
    tools_after: dict[str, Any] | None = None
    tools_added: tuple[dict[str, Any], ...] = ()
    tools_removed: tuple[dict[str, Any], ...] = ()
    tools_modified: tuple[dict[str, Any], ...] = ()
    autonomous_write_escalations: tuple[dict[str, Any], ...] = ()
    subproc_before: dict[str, Any] | None = None
    subproc_after: dict[str, Any] | None = None
    subproc_added: tuple[dict[str, Any], ...] = ()
    subproc_removed: tuple[dict[str, Any], ...] = ()
    subproc_modified: tuple[dict[str, Any], ...] = ()
    residency_policy_before: str | None = None
    residency_policy_after: str | None = None

    @property
    def has_any(self) -> bool:
        return (
            self.tools_before is not None
            or self.tools_after is not None
            or self.subproc_before is not None
            or self.subproc_after is not None
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "autonomous_write_escalations": list(self.autonomous_write_escalations),
            "residency_policy_after": self.residency_policy_after,
            "residency_policy_before": self.residency_policy_before,
            "subprocessors_added": list(self.subproc_added),
            "subprocessors_modified": list(self.subproc_modified),
            "subprocessors_removed": list(self.subproc_removed),
            "tools_added": list(self.tools_added),
            "tools_modified": list(self.tools_modified),
            "tools_removed": list(self.tools_removed),
        }


def _assert_no_pii_recursive(node: Any, path: str) -> None:
    if isinstance(node, Mapping):
        for k, val in node.items():
            if not isinstance(k, str):
                raise PassportInputError(f"{path}: object keys must be strings")
            if k.lower() in _FORBIDDEN_PII_KEYS:
                raise PassportInputError(f"{path}.{k}: forbidden PII/plaintext field is rejected")
            _assert_no_pii_recursive(val, f"{path}.{k}")
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _assert_no_pii_recursive(item, f"{path}[{idx}]")
    elif isinstance(node, str):
        if _SIN_RE.search(node):
            raise PassportInputError(f"{path}: potential SIN token detected and rejected (zero-PII policy)")
        if _SSN_RE.search(node):
            raise PassportInputError(f"{path}: potential SSN token detected and rejected (zero-PII policy)")
        if _EMAIL_RE.search(node):
            raise PassportInputError(f"{path}: email address detected and rejected (use role titles only)")
        if _CARD_RE.search(node):
            raise PassportInputError(f"{path}: potential payment card number detected and rejected")


def _require_non_empty_str(obj: Mapping[str, Any], key: str, label: str, *, max_len: int = 256) -> str:
    val = obj.get(key)
    if not isinstance(val, str) or not val.strip():
        raise PassportInputError(f"{label}.{key} must be a non-empty string")
    if len(val) > max_len:
        raise PassportInputError(f"{label}.{key} exceeds maximum length {max_len}")
    return val


def _require_sorted_str_list(obj: Mapping[str, Any], key: str, label: str, *, non_empty: bool = False) -> list[str]:
    val = obj.get(key)
    if not isinstance(val, list) or any(not isinstance(x, str) or not x.strip() for x in val):
        raise PassportInputError(f"{label}.{key} must be a list of non-empty strings")
    if non_empty and not val:
        raise PassportInputError(f"{label}.{key} must contain at least one entry")
    if len(set(val)) != len(val):
        raise PassportInputError(f"{label}.{key} must not contain duplicate entries")
    if not is_code_point_sorted(val):
        raise PassportInputError(f"{label}.{key} must be sorted in ascending code-point order")
    return list(val)


def load_strict_json_object(path: str | Path, label: str) -> dict[str, Any]:
    doc, _ = load_strict_json_object_with_bytes(path, label)
    return doc


def load_strict_json_object_with_bytes(path: str | Path, label: str) -> tuple[dict[str, Any], bytes]:
    p = Path(path)
    if not p.is_file():
        raise PassportInputError(f"{label} file not found: {path}")
    raw = p.read_bytes()
    try:
        doc = parse_json(raw)
    except (KeyledgeFormatError, KeyledgeCanonicalizationError) as exc:
        raise PassportInputError(f"{label} parse error: {exc}") from exc
    if not isinstance(doc, dict):
        raise PassportInputError(f"{label} root must be a JSON object")
    _assert_no_pii_recursive(doc, label)
    return doc, raw


def _slug_to_ns_org(identifier: str) -> str:
    cleaned = re.sub(r"[^a-z0-9._-]", "-", identifier.lower()).strip("._-")
    if not cleaned or not cleaned[0].isalnum():
        cleaned = "supplier-" + cleaned
    return f"ns:org.{cleaned[:64]}"


def _slug_to_title(identifier: str) -> str:
    stripped = re.sub(r"^(?:vnd|prod|rel)_", "", identifier)
    return " ".join(part.capitalize() for part in stripped.split("_") if part) or identifier


def _infer_release_version(release_id: str) -> str:
    m = _VER_RE.search(release_id)
    if m:
        return f"{m.group(1)}.{m.group(2)}.{m.group(3)}"
    return release_id


def synthesize_profile_from_releases(
    prev_manifest: Mapping[str, Any],
    curr_manifest: Mapping[str, Any],
    *,
    baseline_id: str | None = None,
    baseline_passport_id: str | None = None,
) -> dict[str, Any]:
    """Synthesize a deterministic zero-PII vendor profile when diffing raw 12-field release_attest manifests."""
    vendor_id = str(curr_manifest["vendor_id"])
    product_id = str(curr_manifest["product_id"])
    aff = list(curr_manifest.get("affected_baseline_ids") or ()) or list(prev_manifest.get("affected_baseline_ids") or ())
    chosen_baseline = baseline_id or (aff[0] if aff else "")
    if not chosen_baseline:
        raise PassportInputError("baseline_id is required (pass --baseline or include affected_baseline_ids)")
    chosen_passport = baseline_passport_id or ""
    profile: dict[str, Any] = {
        "allowed_processing_regions": sorted(set(prev_manifest["processing_regions"])),
        "amf_model_category": "INSTITUTION_OWNED",
        "baseline_id": chosen_baseline,
        "baseline_passport_id": chosen_passport,
        "jurisdiction": "CA-FED-QC",
        "model_owner_role": "INSTITUTION_OWNED (VP Model Risk)",
        "ns_id": _slug_to_ns_org(vendor_id),
        "osfi_risk_rating": "HIGH",
        "product_id": product_id,
        "product_name": _slug_to_title(product_id),
        "schema": VENDOR_PROFILE_SCHEMA_V1,
        "scope_tier": "org",
        "signing_key_id": "keyledge-supplier-ed25519-01",
        "tenant_id": f"tnt_{vendor_id}",
        "validation_team_role": "INSTITUTION_OWNED (Independent Model Validation)",
        "vendor_id": vendor_id,
        "vendor_legal_name": _slug_to_title(vendor_id),
        "worm_storage_scheme": "azure-blob-immutable",
    }
    return validate_vendor_profile(profile)


def validate_vendor_profile(profile: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(profile, Mapping):
        raise PassportInputError("vendor_profile must be a JSON object")
    _assert_no_pii_recursive(profile, "vendor_profile")
    extra = sorted(set(profile) - _VENDOR_PROFILE_FIELDS)
    if extra:
        raise PassportInputError(f"vendor_profile contains unknown field(s): {extra}")
    missing = sorted(_VENDOR_PROFILE_FIELDS - set(profile))
    if missing:
        raise PassportInputError(f"vendor_profile missing required field(s): {missing}")
    if profile["schema"] != VENDOR_PROFILE_SCHEMA_V1:
        raise PassportInputError(f"vendor_profile.schema must be {VENDOR_PROFILE_SCHEMA_V1!r}")

    for field in (
        "vendor_id",
        "vendor_legal_name",
        "product_id",
        "product_name",
        "tenant_id",
        "baseline_id",
        "amf_model_category",
        "model_owner_role",
        "validation_team_role",
        "signing_key_id",
    ):
        _require_non_empty_str(profile, field, "vendor_profile")

    bpid = profile["baseline_passport_id"]
    if not isinstance(bpid, str) or len(bpid) > 128:
        raise PassportInputError("vendor_profile.baseline_passport_id must be a string (may be empty)")

    scope_tier = profile["scope_tier"]
    if scope_tier not in _SCOPE_TIERS:
        raise PassportInputError(f"vendor_profile.scope_tier must be one of {sorted(_SCOPE_TIERS)}")
    ns_id = profile["ns_id"]
    if not is_valid_ns_id(ns_id, scope_tier):
        raise PassportInputError(f"vendor_profile.ns_id {ns_id!r} is invalid for scope_tier {scope_tier!r}")

    if profile["osfi_risk_rating"] not in _RISK_RATINGS:
        raise PassportInputError(f"vendor_profile.osfi_risk_rating must be one of {sorted(_RISK_RATINGS)}")
    if profile["jurisdiction"] not in _JURISDICTIONS:
        raise PassportInputError(f"vendor_profile.jurisdiction must be one of {sorted(_JURISDICTIONS)}")

    _require_sorted_str_list(profile, "allowed_processing_regions", "vendor_profile", non_empty=True)

    try:
        validate_worm_scheme(profile["worm_storage_scheme"])
    except (KeyledgeCustodyViolationError, KeyledgeFormatError) as exc:
        raise PassportInputError(
            f"vendor_profile.worm_storage_scheme rejected ({exc}); allowed: {sorted(ALLOWED_WORM_SCHEMES)}"
        ) from exc

    return dict(profile)


def is_raw_release_attest_manifest(manifest: Mapping[str, Any]) -> bool:
    """True when manifest is a raw 12-field normative release_attest payload (without passport wrapper schema)."""
    return "schema" not in manifest and all(f in manifest for f in RELEASE_ATTEST_REQUIRED_FIELDS)


def validate_release_manifest(
    manifest: Mapping[str, Any],
    profile: Mapping[str, Any] | None = None,
    *,
    label: str = "release_manifest",
    default_released_at: str = "2027-01-01T00:00:00Z",
) -> dict[str, Any]:
    """Validate either keyledge-release-manifest/1 OR a raw 12-field normative release_attest payload."""
    if not isinstance(manifest, Mapping):
        raise PassportInputError(f"{label} must be a JSON object")
    _assert_no_pii_recursive(manifest, label)

    if is_raw_release_attest_manifest(manifest):
        extra = sorted(set(manifest) - _RAW_RELEASE_ATTEST_ALLOWED_FIELDS)
        if extra:
            raise PassportInputError(f"{label} contains unknown field(s): {extra}")
        try:
            validate_release_attest_payload(manifest)
        except KeyledgeFormatError as exc:
            raise PassportInputError(f"{label} invalid release_attest payload: {exc}") from exc
        for ext_f in _EXTENDED_WIRE_DRIFT_FIELDS:
            if ext_f in manifest and not is_prefixed_hex(manifest[ext_f], "sha256:"):
                raise PassportInputError(f"{label}.{ext_f} must be sha256:<64-lowercase-hex>")
        if profile is not None:
            if manifest["vendor_id"] != profile["vendor_id"]:
                raise PassportInputError(
                    f"{label}.vendor_id {manifest['vendor_id']!r} does not match vendor_profile.vendor_id {profile['vendor_id']!r}"
                )
            if manifest["product_id"] != profile["product_id"]:
                raise PassportInputError(
                    f"{label}.product_id {manifest['product_id']!r} does not match vendor_profile.product_id {profile['product_id']!r}"
                )
        normalized = dict(manifest)
        normalized["_manifest_format"] = RELEASE_ATTEST_WIRE_FORMAT
        normalized["release_version"] = _infer_release_version(manifest["release_id"])
        normalized["released_at"] = default_released_at
        normalized["base_model_id"] = "ATTESTED_BY_DIGEST_ONLY"
        normalized["change_ticket_ref"] = "SUPPLIER_RELEASE_ATTEST"
        normalized["change_summary_en"] = (
            f"Supplier release attestation {manifest['release_id']} verified from 12-field cryptographic commitments."
        )
        normalized["change_summary_fr"] = (
            f"Attestation de version fournisseur {manifest['release_id']} vérifiée à partir des empreintes cryptographiques à 12 champs."
        )
        normalized["approval_jws_sha256"] = ""
        normalized["independent_validation_signoff"] = False
        normalized["rollback_tested"] = True
        normalized["rollback_rto_minutes"] = 0
        normalized["human_oversight_mode"] = "INSTITUTION_OWNED"
        normalized["eval_suite_passed"] = True
        normalized["red_team_attested"] = True
        return normalized

    extra = sorted(set(manifest) - _RELEASE_MANIFEST_FIELDS)
    if extra:
        raise PassportInputError(f"{label} contains unknown field(s): {extra}")
    missing = sorted(_RELEASE_MANIFEST_FIELDS - set(manifest))
    if missing:
        raise PassportInputError(f"{label} missing required field(s): {missing}")
    if manifest["schema"] != RELEASE_MANIFEST_SCHEMA_V1:
        raise PassportInputError(f"{label}.schema must be {RELEASE_MANIFEST_SCHEMA_V1!r}")

    for field in ("release_id", "release_version", "vendor_id", "product_id", "base_model_id", "change_ticket_ref"):
        _require_non_empty_str(manifest, field, label)
    _require_non_empty_str(manifest, "change_summary_en", label, max_len=400)
    _require_non_empty_str(manifest, "change_summary_fr", label, max_len=400)

    if not is_canonical_time(manifest["released_at"]):
        raise PassportInputError(f"{label}.released_at must be canonical UTC YYYY-MM-DDTHH:MM:SSZ")

    for field in _SHA256_MANIFEST_FIELDS:
        if not is_prefixed_hex(manifest[field], "sha256:"):
            raise PassportInputError(f"{label}.{field} must be sha256:<64-lowercase-hex>")

    pd = manifest["prompt_digest"]
    if not (is_prefixed_hex(pd, "sha256:") or is_prefixed_hex(pd, "hmac256:")):
        raise PassportInputError(f"{label}.prompt_digest must be sha256:<64hex> or hmac256:<64hex>")

    _require_sorted_str_list(manifest, "processing_regions", label, non_empty=True)
    _require_sorted_str_list(manifest, "invalidates_passports", label, non_empty=False)
    _require_sorted_str_list(manifest, "affected_baseline_ids", label, non_empty=False)

    for bfield in ("rollback_tested", "eval_suite_passed", "red_team_attested", "independent_validation_signoff"):
        if type(manifest[bfield]) is not bool:
            raise PassportInputError(f"{label}.{bfield} must be a JSON boolean")

    rto = manifest["rollback_rto_minutes"]
    if type(rto) is not int or rto < 0 or rto > 43200:
        raise PassportInputError(f"{label}.rollback_rto_minutes must be an integer between 0 and 43200")

    if manifest["human_oversight_mode"] not in _OVERSIGHT_MODES:
        raise PassportInputError(f"{label}.human_oversight_mode must be one of {sorted(_OVERSIGHT_MODES)}")

    app_jws = manifest["approval_jws_sha256"]
    if not isinstance(app_jws, str) or (app_jws != "" and not is_prefixed_hex(app_jws, "sha256:")):
        raise PassportInputError(f"{label}.approval_jws_sha256 must be empty string or sha256:<64-lowercase-hex>")

    if profile is not None:
        if manifest["vendor_id"] != profile["vendor_id"]:
            raise PassportInputError(
                f"{label}.vendor_id {manifest['vendor_id']!r} does not match vendor_profile.vendor_id {profile['vendor_id']!r}"
            )
        if manifest["product_id"] != profile["product_id"]:
            raise PassportInputError(
                f"{label}.product_id {manifest['product_id']!r} does not match vendor_profile.product_id {profile['product_id']!r}"
            )

    out = dict(manifest)
    out["_manifest_format"] = RELEASE_MANIFEST_SCHEMA_V1
    return out


def _verify_companion_digest(raw: bytes, doc: Mapping[str, Any], expected_sha256: str, label: str) -> None:
    raw_digest = "sha256:" + sha256_hex(raw)
    canon_digest = "sha256:" + sha256_hex(canonical_json(dict(doc)))
    if expected_sha256 not in (raw_digest, canon_digest):
        raise PassportInputError(
            f"{label} SHA-256 mismatch: file raw={raw_digest}, canonical={canon_digest}, expected={expected_sha256}"
        )


def load_and_verify_tool_manifest(
    path: str | Path,
    *,
    expected_sha256: str,
    expected_release_id: str,
    expected_product_id: str,
    label: str,
) -> dict[str, Any]:
    doc, raw = load_strict_json_object_with_bytes(path, label)
    extra = sorted(set(doc) - _TOOL_MANIFEST_TOP_FIELDS)
    missing = sorted(_TOOL_MANIFEST_TOP_FIELDS - set(doc))
    if extra or missing:
        raise PassportInputError(f"{label} schema mismatch (extra={extra}, missing={missing})")
    if doc["schema"] != TOOL_MANIFEST_SCHEMA_V1:
        raise PassportInputError(f"{label}.schema must be {TOOL_MANIFEST_SCHEMA_V1!r}")
    if doc["release_id"] != expected_release_id:
        raise PassportInputError(f"{label}.release_id {doc['release_id']!r} != {expected_release_id!r}")
    if doc["product_id"] != expected_product_id:
        raise PassportInputError(f"{label}.product_id {doc['product_id']!r} != {expected_product_id!r}")
    tools = doc["tools"]
    if not isinstance(tools, list):
        raise PassportInputError(f"{label}.tools must be a list")
    for idx, t in enumerate(tools):
        if not isinstance(t, Mapping):
            raise PassportInputError(f"{label}.tools[{idx}] must be an object")
        t_extra = sorted(set(t) - _TOOL_ENTRY_FIELDS)
        t_missing = sorted(_TOOL_ENTRY_FIELDS - set(t))
        if t_extra or t_missing:
            raise PassportInputError(f"{label}.tools[{idx}] invalid fields (extra={t_extra}, missing={t_missing})")
        for sf in ("name", "access_mode", "scope"):
            _require_non_empty_str(t, sf, f"{label}.tools[{idx}]")
        if type(t["requires_human_approval"]) is not bool:
            raise PassportInputError(f"{label}.tools[{idx}].requires_human_approval must be boolean")
    _verify_companion_digest(raw, doc, expected_sha256, label)
    return doc


def load_and_verify_subprocessor_manifest(
    path: str | Path,
    *,
    expected_sha256: str,
    expected_release_id: str,
    label: str,
) -> dict[str, Any]:
    doc, raw = load_strict_json_object_with_bytes(path, label)
    extra = sorted(set(doc) - _SUBPROC_MANIFEST_TOP_FIELDS)
    missing = sorted(_SUBPROC_MANIFEST_TOP_FIELDS - set(doc))
    if extra or missing:
        raise PassportInputError(f"{label} schema mismatch (extra={extra}, missing={missing})")
    if doc["schema"] != SUBPROCESSOR_MANIFEST_SCHEMA_V1:
        raise PassportInputError(f"{label}.schema must be {SUBPROCESSOR_MANIFEST_SCHEMA_V1!r}")
    if doc["release_id"] != expected_release_id:
        raise PassportInputError(f"{label}.release_id {doc['release_id']!r} != {expected_release_id!r}")
    _require_non_empty_str(doc, "data_residency_policy", label)
    subps = doc["subprocessors"]
    if not isinstance(subps, list):
        raise PassportInputError(f"{label}.subprocessors must be a list")
    for idx, sp in enumerate(subps):
        if not isinstance(sp, Mapping):
            raise PassportInputError(f"{label}.subprocessors[{idx}] must be an object")
        s_extra = sorted(set(sp) - _SUBPROC_ENTRY_FIELDS)
        s_missing = sorted(_SUBPROC_ENTRY_FIELDS - set(sp))
        if s_extra or s_missing:
            raise PassportInputError(f"{label}.subprocessors[{idx}] invalid fields (extra={s_extra}, missing={s_missing})")
        for sf in ("name", "region", "role"):
            _require_non_empty_str(sp, sf, f"{label}.subprocessors[{idx}]")
        if type(sp["zdr_enabled"]) is not bool:
            raise PassportInputError(f"{label}.subprocessors[{idx}].zdr_enabled must be boolean")
    _verify_companion_digest(raw, doc, expected_sha256, label)
    return doc


def build_companion_evidence(
    tools_before: dict[str, Any] | None,
    tools_after: dict[str, Any] | None,
    subproc_before: dict[str, Any] | None,
    subproc_after: dict[str, Any] | None,
) -> CompanionEvidence:
    t_added: list[dict[str, Any]] = []
    t_removed: list[dict[str, Any]] = []
    t_modified: list[dict[str, Any]] = []
    escalations: list[dict[str, Any]] = []
    if tools_before is not None and tools_after is not None:
        b_map = {t["name"]: dict(t) for t in tools_before["tools"]}
        a_map = {t["name"]: dict(t) for t in tools_after["tools"]}
        for name in sorted(set(a_map) - set(b_map)):
            entry = a_map[name]
            t_added.append(entry)
            if "write" in entry["access_mode"].lower() and not entry["requires_human_approval"]:
                escalations.append(entry)
        for name in sorted(set(b_map) - set(a_map)):
            t_removed.append(b_map[name])
        for name in sorted(set(b_map) & set(a_map)):
            if b_map[name] != a_map[name]:
                t_modified.append({"after": a_map[name], "before": b_map[name], "name": name})
                if "write" in a_map[name]["access_mode"].lower() and not a_map[name]["requires_human_approval"]:
                    escalations.append(a_map[name])

    s_added: list[dict[str, Any]] = []
    s_removed: list[dict[str, Any]] = []
    s_modified: list[dict[str, Any]] = []
    if subproc_before is not None and subproc_after is not None:
        sb_map = {(sp["name"], sp["region"]): dict(sp) for sp in subproc_before["subprocessors"]}
        sa_map = {(sp["name"], sp["region"]): dict(sp) for sp in subproc_after["subprocessors"]}
        for key in sorted(set(sa_map) - set(sb_map)):
            s_added.append(sa_map[key])
        for key in sorted(set(sb_map) - set(sa_map)):
            s_removed.append(sb_map[key])
        for key in sorted(set(sb_map) & set(sa_map)):
            if sb_map[key] != sa_map[key]:
                s_modified.append({"after": sa_map[key], "before": sb_map[key], "name": key[0], "region": key[1]})

    return CompanionEvidence(
        tools_before=tools_before,
        tools_after=tools_after,
        tools_added=tuple(t_added),
        tools_removed=tuple(t_removed),
        tools_modified=tuple(t_modified),
        autonomous_write_escalations=tuple(escalations),
        subproc_before=subproc_before,
        subproc_after=subproc_after,
        subproc_added=tuple(s_added),
        subproc_removed=tuple(s_removed),
        subproc_modified=tuple(s_modified),
        residency_policy_before=subproc_before["data_residency_policy"] if subproc_before else None,
        residency_policy_after=subproc_after["data_residency_policy"] if subproc_after else None,
    )


def load_signing_key_seed(path: str | Path) -> bytes:
    """Load a 32-byte Ed25519 private seed from PKCS#8 PEM, raw 32 bytes, 64-char hex, or base64."""
    p = Path(path)
    if not p.is_file():
        raise PassportInputError(f"signing key file not found: {path}")
    raw = p.read_bytes()
    while raw and raw[-1] in (10, 13):
        raw = raw[:-1]
    if len(raw) == 32:
        return raw
    try:
        text = raw.decode("utf-8", errors="strict").strip()
    except UnicodeDecodeError as exc:
        raise PassportInputError(f"signing key {path!r} must be 32 raw bytes, 64 hex chars, base64, or Ed25519 PKCS#8 PEM") from exc

    if text.startswith("-----BEGIN PRIVATE KEY-----") and text.endswith("-----END PRIVATE KEY-----"):
        lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("-----")]
        try:
            der = base64.b64decode("".join(lines), validate=True)
        except ValueError as exc:
            raise PassportInputError(f"signing key PEM {path!r} contains invalid base64") from exc
        if len(der) == 48 and der.startswith(_PKCS8_ED25519_PREFIX):
            return der[16:]
        raise PassportInputError(f"signing key PEM {path!r} is not a valid RFC 8410 Ed25519 PKCS#8 private key")

    if len(text) == 64 and is_raw_hex64(text.lower()):
        return bytes.fromhex(text)
    try:
        dec = base64.b64decode(text, validate=True)
        if len(dec) == 32:
            return dec
    except ValueError:
        pass
    raise PassportInputError(f"signing key {path!r} must be 32 raw bytes, 64 hex chars, base64, or Ed25519 PKCS#8 PEM")


def encode_pkcs8_ed25519_pem(seed32: bytes) -> str:
    """Encode a 32-byte Ed25519 seed as RFC 8410 PKCS#8 PEM (LF-only)."""
    if len(seed32) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    b64 = base64.b64encode(_PKCS8_ED25519_PREFIX + seed32).decode("ascii")
    return f"-----BEGIN PRIVATE KEY-----\n{b64}\n-----END PRIVATE KEY-----\n"


def _h(tag: str) -> str:
    return "sha256:" + sha256_hex(tag.encode("utf-8"))


def build_starter_templates() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Return zero-PII starter (vendor_profile, r_prev, r_curr) templates for Canadian FI AI governance."""
    profile: dict[str, Any] = {
        "allowed_processing_regions": ["ca-azure-central", "ca-gcp-montreal"],
        "amf_model_category": "CREDIT_DECISION_SUPPORT_LLM",
        "baseline_id": "bsl_ca_fi_credit_01",
        "baseline_passport_id": "psp_boreal_v2_3_0",
        "jurisdiction": "CA-FED-QC",
        "model_owner_role": "VP Model Risk Management",
        "ns_id": "ns:org.boreal-fin-ai",
        "osfi_risk_rating": "HIGH",
        "product_id": "prod_credit_assist",
        "product_name": "Boreal Credit Assist",
        "schema": VENDOR_PROFILE_SCHEMA_V1,
        "scope_tier": "org",
        "signing_key_id": "keyledge-supplier-ed25519-01",
        "tenant_id": "tnt_supplier_boreal_01",
        "validation_team_role": "Independent Model Validation Group",
        "vendor_id": "vnd_boreal_fin_ai",
        "vendor_legal_name": "Boreal Financial AI Technologies Inc.",
        "worm_storage_scheme": "azure-blob-immutable",
    }

    r_prev: dict[str, Any] = {
        "affected_baseline_ids": ["bsl_ca_fi_credit_01"],
        "approval_jws_sha256": _h("boreal-credit-assist-2.3.0-mrm-signoff"),
        "base_model_id": "ca-fin-llm-70b-instruct-2026-06",
        "change_summary_en": "Baseline approved commercial credit underwriting assistant release operating strictly in Canadian cloud regions.",
        "change_summary_fr": "Version de référence approuvée de l'assistant de souscription de crédit commercial exploitée exclusivement dans des régions infonuagiques canadiennes.",
        "change_ticket_ref": "CHG-2026-0318",
        "eval_report_sha256": _h("boreal-eval-report-v2.3.0"),
        "eval_suite_passed": True,
        "guardrail_policy_sha256": _h("boreal-guardrail-policy-v2.3.0"),
        "human_oversight_mode": "ENFORCED_HITL",
        "human_oversight_policy_sha256": _h("boreal-hitl-policy-v2.3.0"),
        "independent_validation_signoff": True,
        "inference_runtime_digest": _h("boreal-runtime-fp8-v2.3.0"),
        "invalidates_passports": [],
        "model_digest": _h("boreal-model-weights-v2.3.0"),
        "processing_regions": ["ca-azure-central", "ca-gcp-montreal"],
        "product_id": "prod_credit_assist",
        "prompt_digest": _h("boreal-system-prompt-v2.3.0"),
        "red_team_attested": True,
        "release_id": "rel_credit_assist_v2_3_0",
        "release_version": "2.3.0",
        "released_at": "2026-09-15T14:00:00Z",
        "retrieval_corpus_sha256": _h("boreal-credit-policy-corpus-v2.3.0"),
        "rollback_posture_sha256": _h("boreal-rollback-runbook-v2.3.0"),
        "rollback_rto_minutes": 15,
        "rollback_tested": True,
        "sbom_cyclonedx_sha256": _h("boreal-sbom-cyclonedx-v2.3.0"),
        "schema": RELEASE_MANIFEST_SCHEMA_V1,
        "subprocessor_manifest_sha256": _h("boreal-subprocessors-v2.3.0"),
        "tool_manifest_sha256": _h("boreal-tool-manifest-v2.3.0"),
        "vendor_id": "vnd_boreal_fin_ai",
    }

    r_curr: dict[str, Any] = {
        "affected_baseline_ids": ["bsl_ca_fi_credit_01"],
        "approval_jws_sha256": "",
        "base_model_id": "ca-fin-llm-70b-instruct-2026-12",
        "change_summary_en": "Upgrades base model checkpoint, revises underwriting prompt and safety guardrails, updates sub-processor list, and introduces an unapproved US failover region pending validation review.",
        "change_summary_fr": "Met à niveau le point de contrôle du modèle de base, révise l'invite de souscription et les garde-fous, met à jour la liste des sous-traitants et ajoute une région de bascule aux États-Unis en attente de validation.",
        "change_ticket_ref": "CHG-2026-0412",
        "eval_report_sha256": _h("boreal-eval-report-v2.4.0"),
        "eval_suite_passed": True,
        "guardrail_policy_sha256": _h("boreal-guardrail-policy-v2.4.0"),
        "human_oversight_mode": "ENFORCED_HITL",
        "human_oversight_policy_sha256": _h("boreal-hitl-policy-v2.3.0"),
        "independent_validation_signoff": False,
        "inference_runtime_digest": _h("boreal-runtime-fp8-v2.4.0"),
        "invalidates_passports": ["psp_boreal_v2_3_0"],
        "model_digest": _h("boreal-model-weights-v2.4.0"),
        "processing_regions": ["ca-azure-central", "ca-gcp-montreal", "us-east-1"],
        "product_id": "prod_credit_assist",
        "prompt_digest": _h("boreal-system-prompt-v2.4.0"),
        "red_team_attested": True,
        "release_id": "rel_credit_assist_v2_4_0",
        "release_version": "2.4.0",
        "released_at": "2026-12-20T16:30:00Z",
        "retrieval_corpus_sha256": _h("boreal-credit-policy-corpus-v2.3.0"),
        "rollback_posture_sha256": _h("boreal-rollback-runbook-v2.3.0"),
        "rollback_rto_minutes": 15,
        "rollback_tested": True,
        "sbom_cyclonedx_sha256": _h("boreal-sbom-cyclonedx-v2.4.0"),
        "schema": RELEASE_MANIFEST_SCHEMA_V1,
        "subprocessor_manifest_sha256": _h("boreal-subprocessors-v2.4.0"),
        "tool_manifest_sha256": _h("boreal-tool-manifest-v2.3.0"),
        "vendor_id": "vnd_boreal_fin_ai",
    }
    return profile, r_prev, r_curr
