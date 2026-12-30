"""Exact 36-column OSFI E-23 Appendix 1 / Quebec AMF CSV register compiler (UTF-8 LF, RFC 4180)."""
from __future__ import annotations

import csv
import io
from typing import Any, Mapping

from .scoring import PassportAssessment

CSV_REGISTER_SCHEMA_V1 = "keyledge-osfi-e23-amf-csv/1"

OSFI_E23_AMF_CSV_COLUMNS: tuple[str, ...] = (
    "register_schema_version",
    "passport_id",
    "generated_utc",
    "jurisdiction_scope",
    "vendor_id",
    "vendor_legal_name",
    "product_id",
    "product_name",
    "baseline_id",
    "osfi_e23_risk_rating",
    "amf_model_category",
    "model_owner_role",
    "validation_team_role",
    "prev_release_id",
    "prev_release_version",
    "curr_release_id",
    "curr_release_version",
    "curr_released_utc",
    "base_model_id",
    "change_ticket_ref",
    "drift_state",
    "drift_materiality",
    "changed_field_count",
    "changed_fields_list",
    "drift_reason_codes",
    "readiness_score_0_100",
    "unresolved_condition_count",
    "unresolved_condition_codes",
    "evidence_status_en",
    "evidence_status_fr",
    "processing_regions_curr",
    "data_residency_status",
    "human_oversight_mode",
    "rollback_rto_minutes",
    "worm_storage_scheme",
    "bundle_manifest_sha256",
)

assert len(OSFI_E23_AMF_CSV_COLUMNS) == 36


def render_osfi_e23_amf_csv(
    *,
    passport_id: str,
    generated_utc: str,
    profile: Mapping[str, Any],
    prev_manifest: Mapping[str, Any],
    curr_manifest: Mapping[str, Any],
    assessment: PassportAssessment,
    bundle_manifest_sha256: str,
) -> bytes:
    """Compile the exact 36-column OSFI E-23 Appendix 1 / AMF CSV register as UTF-8 LF bytes."""
    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=",", quotechar='"', quoting=csv.QUOTE_MINIMAL, lineterminator="\n")
    writer.writerow(OSFI_E23_AMF_CSV_COLUMNS)
    row = (
        CSV_REGISTER_SCHEMA_V1,
        passport_id,
        generated_utc,
        profile["jurisdiction"],
        profile["vendor_id"],
        profile["vendor_legal_name"],
        profile["product_id"],
        profile["product_name"],
        profile["baseline_id"],
        profile["osfi_risk_rating"],
        profile["amf_model_category"],
        profile["model_owner_role"],
        profile["validation_team_role"],
        prev_manifest["release_id"],
        prev_manifest["release_version"],
        curr_manifest["release_id"],
        curr_manifest["release_version"],
        curr_manifest["released_at"],
        curr_manifest["base_model_id"],
        curr_manifest["change_ticket_ref"],
        assessment.drift.state.value,
        assessment.materiality,
        str(len(assessment.drift.changed_fields)),
        ";".join(assessment.drift.changed_fields),
        ";".join(assessment.drift.reasons),
        str(assessment.readiness_score),
        str(len(assessment.unresolved_conditions)),
        ";".join(c.code for c in assessment.unresolved_conditions),
        assessment.evidence_status_en,
        assessment.evidence_status_fr,
        ";".join(curr_manifest["processing_regions"]),
        assessment.data_residency_status,
        curr_manifest["human_oversight_mode"],
        str(curr_manifest["rollback_rto_minutes"]),
        profile["worm_storage_scheme"],
        bundle_manifest_sha256,
    )
    assert len(row) == 36
    writer.writerow(row)
    return buf.getvalue().encode("utf-8")
