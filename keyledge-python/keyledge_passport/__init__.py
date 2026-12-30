"""Offline Keyledge Supplier Release-Evidence Passport CLI and bilingual EN/FR compiler."""
from .engine import (
    attest_release,
    diff_releases,
    init_workspace,
)
from .schemas import (
    CompanionEvidence,
    PassportInputError,
    RELEASE_ATTEST_WIRE_FORMAT,
    RELEASE_MANIFEST_SCHEMA_V1,
    SUBPROCESSOR_MANIFEST_SCHEMA_V1,
    TOOL_MANIFEST_SCHEMA_V1,
    VENDOR_PROFILE_SCHEMA_V1,
    load_signing_key_seed,
    validate_release_manifest,
    validate_vendor_profile,
)
from .scoring import (
    TWELVE_DRIFT_FIELDS,
    VERBATIM_NON_CERT_FOOTER_EN,
    VERBATIM_NON_CERT_FOOTER_FR,
    DriftFieldRow,
    PassportAssessment,
    UnresolvedCondition,
    assess_release_diff,
)

__all__ = [
    "CompanionEvidence",
    "DriftFieldRow",
    "PassportAssessment",
    "PassportInputError",
    "RELEASE_ATTEST_WIRE_FORMAT",
    "RELEASE_MANIFEST_SCHEMA_V1",
    "SUBPROCESSOR_MANIFEST_SCHEMA_V1",
    "TOOL_MANIFEST_SCHEMA_V1",
    "TWELVE_DRIFT_FIELDS",
    "UnresolvedCondition",
    "VENDOR_PROFILE_SCHEMA_V1",
    "VERBATIM_NON_CERT_FOOTER_EN",
    "VERBATIM_NON_CERT_FOOTER_FR",
    "assess_release_diff",
    "attest_release",
    "diff_releases",
    "init_workspace",
    "load_signing_key_seed",
    "validate_release_manifest",
    "validate_vendor_profile",
]
