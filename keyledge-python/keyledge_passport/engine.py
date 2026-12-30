"""Core offline engine for keyledge-passport init, attest, and diff."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Mapping
import zipfile

from keyledge_sealer import (
    EpochFenceDecision,
    KeyledgeBundleWriter,
    KeyledgeSealer,
    KeyledgeSealerOptions,
)
from keyledge_verify import (
    audit_egress_events_bytes,
    run_egress_dry_run,
    verify_bundle,
)
from keyledge_wire import (
    display_json,
    public_key_from_seed,
    sha256_hex,
)

from .csv_writer import render_osfi_e23_amf_csv
from .html_writer import render_release_dossier_html
from .pdf_writer import render_release_dossier_pdf
from .schemas import (
    CompanionEvidence,
    PassportInputError,
    RELEASE_ATTEST_WIRE_FORMAT,
    build_companion_evidence,
    build_starter_templates,
    is_raw_release_attest_manifest,
    load_and_verify_subprocessor_manifest,
    load_and_verify_tool_manifest,
    load_signing_key_seed,
    load_strict_json_object,
    synthesize_profile_from_releases,
    validate_release_manifest,
    validate_vendor_profile,
)
from .scoring import (
    VERBATIM_NON_CERT_FOOTER_EN,
    VERBATIM_NON_CERT_FOOTER_FR,
    assess_release_diff,
)

PASSPORT_SUMMARY_SCHEMA_V1 = "keyledge-passport-summary/1"
ATTESTATION_SUMMARY_SCHEMA_V1 = "keyledge-attestation-summary/1"
_DETERMINISTIC_ZIP_DATE = (2026, 1, 1, 0, 0, 0)


class PassportVerificationError(RuntimeError):
    """Raised when offline bundle self-verification or egress audit fails."""


def _write_lf_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _write_deterministic_zip(zip_path: Path, bundle_files: Mapping[str, bytes]) -> bytes:
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel in sorted(bundle_files):
            info = zipfile.ZipInfo(filename=rel, date_time=_DETERMINISTIC_ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, bundle_files[rel])
    return zip_path.read_bytes()


def _derive_blinding_key(seed32: bytes, tenant_id: str) -> bytes:
    return hashlib.sha256(b"keyledge:passport:blind:v1:" + seed32 + b":" + tenant_id.encode("utf-8")).digest()


def _resolve_signing_seed(signing_key_path: str | Path | None) -> tuple[bytes, bool]:
    if signing_key_path is not None:
        return load_signing_key_seed(signing_key_path), False
    return os.urandom(32), True


def init_workspace(out_dir: str | Path, *, force: bool = False) -> dict[str, Any]:
    """Scaffold starter vendor-profile.json, r_prev.json, and r_curr.json (zero PII)."""
    root = Path(out_dir)
    targets = ("vendor-profile.json", "r_prev.json", "r_curr.json")
    if not force:
        existing = [name for name in targets if (root / name).exists()]
        if existing:
            raise PassportInputError(f"target file(s) already exist in {root}: {existing} (use --force to overwrite)")
    profile, r_prev, r_curr = build_starter_templates()
    validate_vendor_profile(profile)
    validate_release_manifest(r_prev, profile, label="r_prev")
    validate_release_manifest(r_curr, profile, label="r_curr")

    written: dict[str, dict[str, Any]] = {}
    for name, doc in zip(targets, (profile, r_prev, r_curr), strict=True):
        raw = (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        dest = root / name
        _write_lf_bytes(dest, raw)
        written[name] = {"bytes": len(raw), "path": str(dest), "sha256": sha256_hex(raw)}
    return {"files": written, "ok": True, "out_dir": str(root)}


def attest_release(
    manifest_path: str | Path,
    profile_path: str | Path | None,
    out_dir: str | Path,
    *,
    signing_key_path: str | Path | None = None,
    baseline_id: str | None = None,
    baseline_passport_id: str | None = None,
) -> dict[str, Any]:
    """Validate, seal, sign, and offline-verify a single release manifest into keyledge-bundle/1."""
    raw_manifest = load_strict_json_object(manifest_path, "release_manifest")
    if profile_path is not None:
        profile = validate_vendor_profile(load_strict_json_object(profile_path, "vendor_profile"))
        if baseline_id:
            profile["baseline_id"] = baseline_id
        if baseline_passport_id is not None:
            profile["baseline_passport_id"] = baseline_passport_id
        manifest = validate_release_manifest(raw_manifest, profile)
    elif is_raw_release_attest_manifest(raw_manifest):
        manifest = validate_release_manifest(raw_manifest, None)
        profile = synthesize_profile_from_releases(
            manifest, manifest, baseline_id=baseline_id, baseline_passport_id=baseline_passport_id
        )
    else:
        raise PassportInputError("--profile VENDOR_PROFILE is required for keyledge-release-manifest/1 inputs")

    seed32, is_ephemeral = _resolve_signing_seed(signing_key_path)
    pub = public_key_from_seed(seed32)
    pub_hex = pub.hex()
    pub_sha256 = sha256_hex(pub)
    blinding_key = _derive_blinding_key(seed32, profile["tenant_id"])

    extra_controls: dict[str, Any] = {"release_format": manifest["_manifest_format"]}
    for ext_f in (
        "guardrail_policy_sha256",
        "human_oversight_policy_sha256",
        "inference_runtime_digest",
        "retrieval_corpus_sha256",
        "rollback_posture_sha256",
    ):
        if ext_f in manifest:
            extra_controls[ext_f] = manifest[ext_f]

    with KeyledgeSealer(
        KeyledgeSealerOptions(
            tenant_id=profile["tenant_id"],
            scope_tier=profile["scope_tier"],
            ns_id=profile["ns_id"],
            stream_id=f"passport:{profile['product_id']}",
            blinding_key=blinding_key,
            dry_run=True,
        )
    ) as sealer:
        sealer.seal_release_attest(
            manifest["release_id"],
            manifest["vendor_id"],
            manifest["product_id"],
            manifest["model_digest"],
            manifest["prompt_digest"],
            manifest["tool_manifest_sha256"],
            manifest["eval_report_sha256"],
            manifest["sbom_cyclonedx_sha256"],
            manifest["processing_regions"],
            manifest["subprocessor_manifest_sha256"],
            manifest["invalidates_passports"],
            manifest["affected_baseline_ids"],
            valid_time=manifest["released_at"],
            tx_time=manifest["released_at"],
        )
        belief_id = f"blf_attest_{manifest['release_id']}"
        sealer.seal_assert(
            belief_id,
            profile["product_id"],
            "release_controls_attest",
            manifest["release_version"],
            manifest["release_id"],
            valid_time=manifest["released_at"],
            tx_time=manifest["released_at"],
            extra_fields=extra_controls,
        )
        envelopes = sealer.sealed_envelopes
        commits = sealer.get_field_commitments(belief_id) or {}

    disclosed = [k for k in ("guardrail_policy_sha256", "rollback_posture_sha256") if k in commits] or ["release_format"]
    root = Path(out_dir)
    bundle_dir = root / "bundle"
    bundle_files = KeyledgeBundleWriter.write_bundle(
        bundle_dir,
        envelopes,
        seed32,
        profile["signing_key_id"],
        selective_disclosures={belief_id: (commits, disclosed)},
    )
    zip_path = root / "bundle.zip"
    zip_bytes = _write_deterministic_zip(zip_path, bundle_files)
    pub_path = root / "signing-public-key.pub"
    _write_lf_bytes(pub_path, (pub_hex + "\n").encode("ascii"))

    rep_dir = verify_bundle(bundle_dir, ed25519_public_key=pub)
    rep_zip = verify_bundle(zip_path, ed25519_public_key=pub)
    egress = audit_egress_events_bytes(bundle_files["events.jsonl"])
    if not rep_dir.ok or not rep_zip.ok:
        fd = rep_dir.first_divergence or rep_zip.first_divergence
        raise PassportVerificationError(f"bundle self-verification failed: {fd}")
    if not egress["ok"]:
        raise PassportVerificationError(f"egress audit failed: {egress}")

    manifest_sha256 = sha256_hex(bundle_files["manifest.json"])
    summary: dict[str, Any] = {
        "bundle_sha256": manifest_sha256,
        "bundle_zip_sha256": sha256_hex(zip_bytes),
        "egress_audit": egress,
        "outputs": {
            "bundle_dir": "bundle",
            "bundle_zip": "bundle.zip",
            "signing_public_key": "signing-public-key.pub",
            "summary_json": "attestation-summary.json",
        },
        "public_key_sha256": pub_sha256,
        "release_id": manifest["release_id"],
        "release_version": manifest["release_version"],
        "schema_version": ATTESTATION_SUMMARY_SCHEMA_V1,
        "signing_key_ephemeral": is_ephemeral,
        "signing_key_id": profile["signing_key_id"],
        "vendor_id": profile["vendor_id"],
        "verification_status": {
            "checks_passed": sum(1 for c in rep_dir.checks if c.ok),
            "checks_total": len(rep_dir.checks),
            "merkle_tree_size": len(envelopes),
            "ok": True,
            "schema": rep_dir.schema,
            "zip_ok": rep_zip.ok,
        },
        "zero_egress_verified": bool(egress["ok"]),
    }
    summary_bytes = (display_json(summary) + "\n").encode("utf-8")
    _write_lf_bytes(root / "attestation-summary.json", summary_bytes)
    return summary


def diff_releases(
    prev_manifest_path: str | Path,
    curr_manifest_path: str | Path,
    profile_path: str | Path | None,
    out_dir: str | Path,
    *,
    signing_key_path: str | Path | None = None,
    lang: str = "bilingual",
    verify_egress_dry_run_flag: bool = False,
    baseline_id: str | None = None,
    baseline_passport_id: str | None = None,
    tools_before_path: str | Path | None = None,
    tools_after_path: str | Path | None = None,
    subproc_before_path: str | Path | None = None,
    subproc_after_path: str | Path | None = None,
) -> dict[str, Any]:
    """Compare two release manifests (keyledge-release-manifest/1 or raw 12-field release_attest), seal & verify keyledge-bundle/1, and compile CSV + HTML + PDF + summary."""
    if lang not in ("bilingual", "en", "fr"):
        raise PassportInputError(f"unsupported --lang {lang!r} (expected bilingual, en, or fr)")
    if (tools_before_path is None) != (tools_after_path is None):
        raise PassportInputError("both --tools-before and --tools-after must be supplied together")
    if (subproc_before_path is None) != (subproc_after_path is None):
        raise PassportInputError("both --subproc-before and --subproc-after must be supplied together")

    raw_prev = load_strict_json_object(prev_manifest_path, "prev_manifest")
    raw_curr = load_strict_json_object(curr_manifest_path, "curr_manifest")

    if profile_path is not None:
        profile = validate_vendor_profile(load_strict_json_object(profile_path, "vendor_profile"))
        if baseline_id:
            profile["baseline_id"] = baseline_id
        if baseline_passport_id is not None:
            profile["baseline_passport_id"] = baseline_passport_id
        prev_m = validate_release_manifest(
            raw_prev, profile, label="prev_manifest", default_released_at="2027-01-01T00:00:00Z"
        )
        curr_m = validate_release_manifest(
            raw_curr, profile, label="curr_manifest", default_released_at="2027-01-02T00:00:00Z"
        )
    elif is_raw_release_attest_manifest(raw_prev) and is_raw_release_attest_manifest(raw_curr):
        prev_m = validate_release_manifest(
            raw_prev, None, label="prev_manifest", default_released_at="2027-01-01T00:00:00Z"
        )
        curr_m = validate_release_manifest(
            raw_curr, None, label="curr_manifest", default_released_at="2027-01-02T00:00:00Z"
        )
        if prev_m["vendor_id"] != curr_m["vendor_id"] or prev_m["product_id"] != curr_m["product_id"]:
            raise PassportInputError("prev_manifest and curr_manifest must share the same vendor_id and product_id")
        profile = synthesize_profile_from_releases(
            prev_m, curr_m, baseline_id=baseline_id, baseline_passport_id=baseline_passport_id
        )
    else:
        raise PassportInputError("--profile VENDOR_PROFILE is required for keyledge-release-manifest/1 inputs")

    if prev_m["released_at"] > curr_m["released_at"]:
        raise PassportInputError(
            f"prev_manifest.released_at ({prev_m['released_at']}) is later than curr_manifest.released_at ({curr_m['released_at']})"
        )

    # Validate & cryptographically bind optional companion tool / subprocessor manifests
    tools_b = (
        load_and_verify_tool_manifest(
            tools_before_path,
            expected_sha256=prev_m["tool_manifest_sha256"],
            expected_release_id=prev_m["release_id"],
            expected_product_id=prev_m["product_id"],
            label="tools_before",
        )
        if tools_before_path is not None
        else None
    )
    tools_a = (
        load_and_verify_tool_manifest(
            tools_after_path,
            expected_sha256=curr_m["tool_manifest_sha256"],
            expected_release_id=curr_m["release_id"],
            expected_product_id=curr_m["product_id"],
            label="tools_after",
        )
        if tools_after_path is not None
        else None
    )
    subp_b = (
        load_and_verify_subprocessor_manifest(
            subproc_before_path,
            expected_sha256=prev_m["subprocessor_manifest_sha256"],
            expected_release_id=prev_m["release_id"],
            label="subproc_before",
        )
        if subproc_before_path is not None
        else None
    )
    subp_a = (
        load_and_verify_subprocessor_manifest(
            subproc_after_path,
            expected_sha256=curr_m["subprocessor_manifest_sha256"],
            expected_release_id=curr_m["release_id"],
            label="subproc_after",
        )
        if subproc_after_path is not None
        else None
    )
    companion: CompanionEvidence = build_companion_evidence(tools_b, tools_a, subp_b, subp_a)

    seed32, is_ephemeral = _resolve_signing_seed(signing_key_path)
    pub = public_key_from_seed(seed32)
    pub_hex = pub.hex()
    pub_sha256 = sha256_hex(pub)
    blinding_key = _derive_blinding_key(seed32, profile["tenant_id"])

    assessment = assess_release_diff(
        prev_m, curr_m, profile, ephemeral_signing_key=is_ephemeral, companion=companion
    )
    impact_tier = {"CRITICAL": "critical", "MATERIAL": "high", "MINOR": "medium", "NONE": "low"}[assessment.materiality]

    extra_assert_fields: dict[str, Any] = {
        "materiality": assessment.materiality,
        "readiness_score": assessment.readiness_score,
        "release_format": curr_m["_manifest_format"],
    }
    for ext_f in (
        "guardrail_policy_sha256",
        "human_oversight_policy_sha256",
        "inference_runtime_digest",
        "retrieval_corpus_sha256",
        "rollback_posture_sha256",
    ):
        if ext_f in curr_m:
            extra_assert_fields[ext_f] = curr_m[ext_f]

    with KeyledgeSealer(
        KeyledgeSealerOptions(
            tenant_id=profile["tenant_id"],
            scope_tier=profile["scope_tier"],
            ns_id=profile["ns_id"],
            stream_id=f"passport:{profile['product_id']}",
            blinding_key=blinding_key,
            dry_run=True,
        )
    ) as sealer:
        sealer.seal_release_attest(
            prev_m["release_id"],
            prev_m["vendor_id"],
            prev_m["product_id"],
            prev_m["model_digest"],
            prev_m["prompt_digest"],
            prev_m["tool_manifest_sha256"],
            prev_m["eval_report_sha256"],
            prev_m["sbom_cyclonedx_sha256"],
            prev_m["processing_regions"],
            prev_m["subprocessor_manifest_sha256"],
            prev_m["invalidates_passports"],
            prev_m["affected_baseline_ids"],
            valid_time=prev_m["released_at"],
            tx_time=prev_m["released_at"],
        )
        if curr_m["release_id"] != prev_m["release_id"]:
            sealer.seal_release_attest(
                curr_m["release_id"],
                curr_m["vendor_id"],
                curr_m["product_id"],
                curr_m["model_digest"],
                curr_m["prompt_digest"],
                curr_m["tool_manifest_sha256"],
                curr_m["eval_report_sha256"],
                curr_m["sbom_cyclonedx_sha256"],
                curr_m["processing_regions"],
                curr_m["subprocessor_manifest_sha256"],
                curr_m["invalidates_passports"],
                curr_m["affected_baseline_ids"],
                valid_time=curr_m["released_at"],
                tx_time=curr_m["released_at"],
            )

        belief_id = f"blf_diff_{curr_m['release_id']}"
        sealer.seal_assert(
            belief_id,
            profile["product_id"],
            "release_drift_assessment",
            assessment.drift.state.value,
            curr_m["release_id"],
            valid_time=curr_m["released_at"],
            tx_time=curr_m["released_at"],
            extra_fields=extra_assert_fields,
        )

        has_unresolved = len(assessment.unresolved_conditions) > 0
        decision = EpochFenceDecision(
            allowed=True,
            verdict="would_block" if has_unresolved else "allow",
            shadow_verdict="WOULD_BLOCK" if has_unresolved else "ALLOW",
            fence_mode="shadow",
            required_epoch=1,
            observed_epoch=1,
            reason_code="EVIDENCE_CONDITION_UNRESOLVED" if has_unresolved else "RECORDED",
            token_key_id=profile["signing_key_id"],
            alert=has_unresolved,
        )
        action_id = f"act_passport_{curr_m['release_id']}"
        sealer.seal_action(
            action_id,
            profile["vendor_id"],
            "passport.release_diff",
            impact_tier,
            [belief_id],
            decision,
            sensitive_fields={
                "drift_state": assessment.drift.state.value,
                "materiality": assessment.materiality,
                "readiness_score": assessment.readiness_score,
                "unresolved_count": len(assessment.unresolved_conditions),
            },
            model_digest=curr_m["model_digest"],
            prompt_digest=curr_m["prompt_digest"],
            policy_bundle_sha256=curr_m.get("guardrail_policy_sha256"),
            valid_time=curr_m["released_at"],
            tx_time=curr_m["released_at"],
        )
        envelopes = sealer.sealed_envelopes
        act_commits = sealer.get_field_commitments(action_id) or {}

    out_target = Path(out_dir)
    explicit_html_file: Path | None = None
    if out_target.suffix.lower() == ".html":
        explicit_html_file = out_target
        root = out_target.parent / f"{out_target.stem}_passport"
    else:
        root = out_target

    bundle_dir = root / "bundle"
    bundle_files = KeyledgeBundleWriter.write_bundle(
        bundle_dir,
        envelopes,
        seed32,
        profile["signing_key_id"],
        selective_disclosures={action_id: (act_commits, ["drift_state", "readiness_score"])},
    )
    zip_path = root / "bundle.zip"
    zip_bytes = _write_deterministic_zip(zip_path, bundle_files)
    pub_path = root / "signing-public-key.pub"
    pub_bytes = (pub_hex + "\n").encode("ascii")
    _write_lf_bytes(pub_path, pub_bytes)

    rep_dir = verify_bundle(bundle_dir, ed25519_public_key=pub)
    rep_zip = verify_bundle(zip_path, ed25519_public_key=pub)
    if not rep_dir.ok or not rep_zip.ok or rep_dir.manifest is None:
        fd = rep_dir.first_divergence or rep_zip.first_divergence
        raise PassportVerificationError(f"bundle self-verification failed: {fd}")

    egress_bundle = audit_egress_events_bytes(bundle_files["events.jsonl"])
    egress_dry_run = run_egress_dry_run(100) if verify_egress_dry_run_flag else None
    zero_egress_ok = bool(egress_bundle["ok"]) and (egress_dry_run is None or bool(egress_dry_run["ok"]))
    if not zero_egress_ok:
        raise PassportVerificationError("zero-egress audit failed")

    manifest_sha256 = sha256_hex(bundle_files["manifest.json"])
    bundle_zip_sha256 = sha256_hex(zip_bytes)
    passport_id = f"psp_{rep_dir.manifest['head_hash'][:16]}"
    generated_utc = curr_m["released_at"]

    bundle_info = {
        "bundle_zip_sha256": bundle_zip_sha256,
        "checks_passed": sum(1 for c in rep_dir.checks if c.ok),
        "checks_total": len(rep_dir.checks),
        "final_state_digest": rep_dir.manifest["final_state_digest"],
        "head_hash": rep_dir.manifest["head_hash"],
        "manifest_sha256": manifest_sha256,
        "merkle_root": rep_dir.manifest["merkle_root"],
        "merkle_tree_size": len(envelopes),
        "public_key_sha256": pub_sha256,
        "schema": rep_dir.schema,
        "signing_key_ephemeral": is_ephemeral,
        "signing_key_id": profile["signing_key_id"],
        "verified": True,
        "zip_verified": True,
    }

    csv_bytes = render_osfi_e23_amf_csv(
        passport_id=passport_id,
        generated_utc=generated_utc,
        profile=profile,
        prev_manifest=prev_m,
        curr_manifest=curr_m,
        assessment=assessment,
        bundle_manifest_sha256=manifest_sha256,
    )
    html_bytes = render_release_dossier_html(
        lang=lang,
        passport_id=passport_id,
        generated_utc=generated_utc,
        profile=profile,
        prev_manifest=prev_m,
        curr_manifest=curr_m,
        assessment=assessment,
        bundle_info=bundle_info,
        egress_audit=egress_bundle,
        companion=companion,
    )
    pdf_bytes = render_release_dossier_pdf(
        lang=lang,
        passport_id=passport_id,
        generated_utc=generated_utc,
        profile=profile,
        prev_manifest=prev_m,
        curr_manifest=curr_m,
        assessment=assessment,
        bundle_info=bundle_info,
        egress_audit=egress_bundle,
        companion=companion,
    )

    csv_path = root / "osfi-e23-amf-register.csv"
    html_path = root / "release-change-dossier.html"
    pdf_path = root / "release-change-dossier.pdf"
    _write_lf_bytes(csv_path, csv_bytes)
    _write_lf_bytes(html_path, html_bytes)
    _write_lf_bytes(pdf_path, pdf_bytes)
    if explicit_html_file is not None:
        _write_lf_bytes(explicit_html_file, html_bytes)

    outputs_map: dict[str, Any] = {
        "bundle_dir": "bundle",
        "bundle_manifest": {"bytes": len(bundle_files["manifest.json"]), "path": "bundle/manifest.json", "sha256": manifest_sha256},
        "bundle_zip": {"bytes": len(zip_bytes), "path": "bundle.zip", "sha256": bundle_zip_sha256},
        "csv_register": {"bytes": len(csv_bytes), "path": "osfi-e23-amf-register.csv", "sha256": sha256_hex(csv_bytes)},
        "dossier_html": {"bytes": len(html_bytes), "path": "release-change-dossier.html", "sha256": sha256_hex(html_bytes)},
        "dossier_pdf": {"bytes": len(pdf_bytes), "path": "release-change-dossier.pdf", "sha256": sha256_hex(pdf_bytes)},
        "signing_public_key": {"bytes": len(pub_bytes), "path": "signing-public-key.pub", "sha256": sha256_hex(pub_bytes)},
        "summary_json": "passport-summary.json",
    }
    if explicit_html_file is not None:
        outputs_map["explicit_html_output"] = str(explicit_html_file)

    summary: dict[str, Any] = {
        "bundle_sha256": manifest_sha256,
        "bundle_zip_sha256": bundle_zip_sha256,
        "companion_evidence": companion.to_dict() if companion.has_any else None,
        "data_residency_status": assessment.data_residency_status,
        "drift_summary": assessment.to_drift_summary(),
        "egress_audit": egress_bundle,
        "egress_dry_run": egress_dry_run,
        "evidence_status_en": assessment.evidence_status_en,
        "evidence_status_fr": assessment.evidence_status_fr,
        "generated_utc": generated_utc,
        "lang": lang,
        "manifest_format": curr_m["_manifest_format"],
        "non_certification_notice": {
            "en": VERBATIM_NON_CERT_FOOTER_EN,
            "fr": VERBATIM_NON_CERT_FOOTER_FR,
        },
        "outputs": outputs_map,
        "passport_id": passport_id,
        "public_key_sha256": pub_sha256,
        "readiness_score": assessment.readiness_score,
        "schema_version": PASSPORT_SUMMARY_SCHEMA_V1,
        "signing_key_ephemeral": is_ephemeral,
        "signing_key_id": profile["signing_key_id"],
        "unresolved_conditions": [c.to_dict() for c in assessment.unresolved_conditions],
        "unresolved_count": len(assessment.unresolved_conditions),
        "verification_status": {
            "checks_passed": bundle_info["checks_passed"],
            "checks_total": bundle_info["checks_total"],
            "final_state_digest": bundle_info["final_state_digest"],
            "head_hash": bundle_info["head_hash"],
            "merkle_root": bundle_info["merkle_root"],
            "merkle_tree_size": bundle_info["merkle_tree_size"],
            "ok": True,
            "schema": bundle_info["schema"],
            "zip_ok": True,
        },
        "zero_egress_verified": zero_egress_ok,
    }
    summary_bytes = (display_json(summary) + "\n").encode("utf-8")
    _write_lf_bytes(root / "passport-summary.json", summary_bytes)
    return summary
