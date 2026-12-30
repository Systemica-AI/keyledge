"""Deterministic 4-state Side-A release_attest drift classifier (AT-09 + 12-field OSFI E-23/AMF parity)."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping

from keyledge_wire import KeyledgeFormatError, is_prefixed_hex, validate_release_attest_payload

EXTENDED_DRIFT_SHA256_FIELDS = (
    "guardrail_policy_sha256",
    "human_oversight_policy_sha256",
    "inference_runtime_digest",
    "retrieval_corpus_sha256",
    "rollback_posture_sha256",
)


class ReleaseDriftState(str, Enum):
    CHANGE_OBSERVED = "CHANGE_OBSERVED"
    REQUIREMENT_AFFECTED = "REQUIREMENT_AFFECTED"
    REVIEW_REQUIRED = "REVIEW_REQUIRED"
    ACCEPTED = "ACCEPTED"


@dataclass(frozen=True, slots=True)
class ReleaseDriftResult:
    baseline_id: str
    from_release_id: str
    to_release_id: str
    state: ReleaseDriftState
    changed_fields: tuple[str, ...]
    reasons: tuple[str, ...]

    @property
    def state_code(self) -> str:
        return self.state.value

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline_id": self.baseline_id,
            "changed_fields": list(self.changed_fields),
            "from_release_id": self.from_release_id,
            "reasons": list(self.reasons),
            "state": self.state.value,
            "to_release_id": self.to_release_id,
        }


def classify_release_drift(
    baseline_release: Mapping[str, Any],
    candidate_release: Mapping[str, Any],
    baseline_id: str,
    *,
    baseline_passport_id: str | None = None,
    human_approval_accepted: bool = False,
    approval_jws_sha256: str | None = None,
) -> ReleaseDriftResult:
    validate_release_attest_payload(baseline_release)
    validate_release_attest_payload(candidate_release)
    if not baseline_id:
        raise KeyledgeFormatError("baseline_id must be non-empty")
    from_id, to_id = baseline_release["release_id"], candidate_release["release_id"]
    changed: list[str] = []
    for f in (
        "model_digest",
        "prompt_digest",
        "tool_manifest_sha256",
        "eval_report_sha256",
        "sbom_cyclonedx_sha256",
        "subprocessor_manifest_sha256",
    ):
        if baseline_release[f] != candidate_release[f]:
            changed.append(f)
    if list(baseline_release["processing_regions"]) != list(candidate_release["processing_regions"]):
        changed.append("processing_regions")
    for f in EXTENDED_DRIFT_SHA256_FIELDS:
        in_base, in_cand = f in baseline_release, f in candidate_release
        if in_base or in_cand:
            bv, cv = baseline_release.get(f), candidate_release.get(f)
            if in_base and not is_prefixed_hex(bv, "sha256:"):
                raise KeyledgeFormatError(f"baseline_release.{f} must be sha256:<64-hex>")
            if in_cand and not is_prefixed_hex(cv, "sha256:"):
                raise KeyledgeFormatError(f"candidate_release.{f} must be sha256:<64-hex>")
            if bv != cv:
                changed.append(f)
    changed.sort()

    passport_invalidated = (
        baseline_passport_id is not None and baseline_passport_id in candidate_release["invalidates_passports"]
    )
    affects_baseline = baseline_id in candidate_release["affected_baseline_ids"]
    model_chg = "model_digest" in changed
    tool_chg = "tool_manifest_sha256" in changed
    subp_chg = "subprocessor_manifest_sha256" in changed
    reg_chg = "processing_regions" in changed
    prompt_chg = "prompt_digest" in changed
    eval_updated = "eval_report_sha256" in changed
    sbom_chg = "sbom_cyclonedx_sha256" in changed
    guardrail_chg = "guardrail_policy_sha256" in changed
    oversight_chg = "human_oversight_policy_sha256" in changed
    rollback_chg = "rollback_posture_sha256" in changed
    retrieval_chg = "retrieval_corpus_sha256" in changed
    runtime_chg = "inference_runtime_digest" in changed

    if human_approval_accepted:
        if approval_jws_sha256 is not None and not is_prefixed_hex(approval_jws_sha256, "sha256:"):
            raise KeyledgeFormatError("approval_jws_sha256 must be sha256:<64-hex>")
        return ReleaseDriftResult(baseline_id, from_id, to_id, ReleaseDriftState.ACCEPTED, tuple(changed), ("HUMAN_APPROVAL_ATTESTED",))
    if not changed and not passport_invalidated:
        return ReleaseDriftResult(baseline_id, from_id, to_id, ReleaseDriftState.ACCEPTED, (), ("NO_DRIFT_FROM_BASELINE",))

    reasons: list[str] = []
    if model_chg:
        reasons.append("MODEL_DIGEST_CHANGED")
    if tool_chg:
        reasons.append("TOOL_MANIFEST_CHANGED")
    if subp_chg:
        reasons.append("SUBPROCESSOR_MANIFEST_CHANGED")
    if reg_chg:
        reasons.append("PROCESSING_REGIONS_CHANGED")
    if guardrail_chg:
        reasons.append("GUARDRAIL_POLICY_CHANGED")
    if oversight_chg:
        reasons.append("HUMAN_OVERSIGHT_POLICY_CHANGED")
    if rollback_chg:
        reasons.append("ROLLBACK_POSTURE_CHANGED")
    if passport_invalidated:
        reasons.append("PASSPORT_INVALIDATED")
    if affects_baseline and prompt_chg and not eval_updated:
        reasons.append("PROMPT_DRIFT_WITHOUT_UPDATED_EVAL")
    if affects_baseline and retrieval_chg and not eval_updated:
        reasons.append("RETRIEVAL_CORPUS_DRIFT_WITHOUT_EVAL")
    if reasons:
        reasons.sort()
        return ReleaseDriftResult(baseline_id, from_id, to_id, ReleaseDriftState.REVIEW_REQUIRED, tuple(changed), tuple(reasons))

    if affects_baseline and (prompt_chg or sbom_chg or eval_updated or retrieval_chg or runtime_chg):
        if prompt_chg:
            reasons.append("BASELINE_PROMPT_CHANGED_WITH_EVAL")
        if sbom_chg:
            reasons.append("BASELINE_SBOM_CHANGED")
        if eval_updated:
            reasons.append("BASELINE_EVAL_UPDATED")
        if retrieval_chg:
            reasons.append("BASELINE_RETRIEVAL_CORPUS_CHANGED")
        if runtime_chg:
            reasons.append("BASELINE_INFERENCE_RUNTIME_CHANGED")
        reasons.sort()
        return ReleaseDriftResult(baseline_id, from_id, to_id, ReleaseDriftState.REQUIREMENT_AFFECTED, tuple(changed), tuple(reasons))

    return ReleaseDriftResult(baseline_id, from_id, to_id, ReleaseDriftState.CHANGE_OBSERVED, tuple(changed), ("NON_BASELINE_METADATA_DRIFT",))
