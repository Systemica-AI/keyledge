"""Deterministic 12-field OSFI E-23 / Quebec AMF drift classifier and 0-100 Evidence Readiness rubric."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from keyledge_sealer import ReleaseDriftResult, ReleaseDriftState, classify_release_drift

from .schemas import CompanionEvidence, RELEASE_ATTEST_WIRE_FORMAT

UNRESOLVED_STATUS_EN = "Evidence Condition Unresolved"
UNRESOLVED_STATUS_FR = "Condition de preuve non résolue"
RECORDED_STATUS_EN = "No Unresolved Evidence Conditions Recorded"
RECORDED_STATUS_FR = "Aucune condition de preuve non résolue consignée"

# Mandatory verbatim Non-Certification legal guardrails (KIT-KEY-BET1-V1 §4.1 & §4.2)
VERBATIM_NON_CERT_FOOTER_EN = (
    "TECHNICAL EVIDENCE ONLY — NOT LEGAL ADVICE, AUDIT OPINION, OR REGULATORY CERTIFICATION. "
    "Keyledge (a product of Systemica) generates deterministic technical release-change records, "
    "schema-aligned metadata inventories, and cryptographically verifiable offline evidence bundles "
    "(keyledge-bundle/1) strictly from hash commitments and manifests supplied by Customer. "
    "Systemica does not provide legal, regulatory, compliance, or accounting advice; does not perform "
    "an independent financial, SOC 2, or model-risk audit; and does not certify or guarantee compliance "
    "with OSFI Guideline E-23, OSFI Guidelines B-10/B-13, Quebec AMF Third-Party Risk Management or AI "
    "Guidelines, Quebec Law 25, FINRA rules, or any other statute or supervisory expectation. "
    "Model identification, inherent risk ratings, validation adequacy, regulatory notifications, and "
    "governance accountability remain exclusively the responsibility of Customer and its regulated "
    "institution clients. Keyledge processes zero Customer plaintext prompts, source code, or personal "
    "information during local CLI execution. Limitation of liability is strictly capped at fees paid "
    "by Customer to Systemica in the preceding twelve (12) months."
)

VERBATIM_NON_CERT_FOOTER_FR = (
    "PREUVE TECHNIQUE UNIQUEMENT — NE CONSTITUE PAS UN AVIS JURIDIQUE, UN AUDIT NI UNE CERTIFICATION RÉGLEMENTAIRE. "
    "Keyledge (un produit de Systemica) produit de façon déterministe des relevés techniques de changements "
    "de version, des inventaires de métadonnées structurés et des trousses de preuve vérifiables hors ligne "
    "(keyledge-bundle/1) exclusivement à partir des empreintes cryptographiques et manifestes fournis par le Client. "
    "Systemica ne fournit aucun avis juridique, réglementaire ou comptable, n'effectue aucun audit indépendant "
    "(ni rapport SOC 2) et ne certifie ni ne garantit la conformité à la ligne directrice E-23 du BSIF (OSFI), "
    "aux lignes directrices B-10/B-13 du BSIF, aux lignes directrices de l'Autorité des marchés financiers (AMF) "
    "sur la gestion des risques liés aux tiers ou sur l'IA, à la Loi 25 du Québec, aux règles de la FINRA ni à "
    "toute autre exigence réglementaire. L'identification des modèles, l'évaluation du risque inhérent, la "
    "validation indépendante et la gouvernance demeurent entièrement sous la responsabilité du Client et de ses "
    "institutions financières clientes. L'exécution locale de l'outil CLI ne transmet aucun texte en clair, code "
    "source ni renseignement personnel hors de l'infrastructure du Client."
)

DRIFT_STATE_LABELS_FR: dict[str, str] = {
    "ACCEPTED": "ACCEPTÉ",
    "CHANGE_OBSERVED": "CHANGEMENT OBSERVÉ",
    "REQUIREMENT_AFFECTED": "EXIGENCE AFFECTÉE",
    "REVIEW_REQUIRED": "RÉVISION REQUISE",
}

# Exact 12 structured OSFI E-23 (2027-05-01) / Quebec AMF TPRM (2027-04-01) & AI (2027-05-01) fields.
TWELVE_DRIFT_FIELDS: tuple[dict[str, str], ...] = (
    {
        "field": "model_digest",
        "label_en": "Base Model / Weights Checkpoint Digest",
        "label_fr": "Empreinte du modèle de base et des poids",
        "osfi_ref": "OSFI E-23 (2027-05-01) Principles 3.5-3.6 (Zero-Grace Vendor Change)",
        "amf_ref": "AMF IA (2027-05-01) — Inventaire et changements matériels",
        "base_materiality": "CRITICAL",
    },
    {
        "field": "prompt_digest",
        "label_en": "System Prompt / Policy Template Digest",
        "label_fr": "Empreinte de l'invite système et des directives",
        "osfi_ref": "OSFI E-23 (2027-05-01) §3.2 (Model Configuration & Logic)",
        "amf_ref": "AMF IA (2027-05-01) — Cohérence des directives et logique",
        "base_materiality": "MATERIAL",
    },
    {
        "field": "tool_manifest_sha256",
        "label_en": "Tool / Function-Calling Surface Manifest",
        "label_fr": "Manifeste des outils et permissions d'exécution",
        "osfi_ref": "OSFI E-23 & Agentic Controls / FINRA F1-F2 Boundary Review",
        "amf_ref": "AMF TPRM (2027-04-01) & IA — Permissions des outils",
        "base_materiality": "CRITICAL",
    },
    {
        "field": "retrieval_corpus_sha256",
        "label_en": "Retrieval / Index Corpus Digest",
        "label_fr": "Empreinte du corpus de récupération (RAG)",
        "osfi_ref": "OSFI E-23 §3.1 (Data Inputs & Provenance)",
        "amf_ref": "AMF IA (2027-05-01) — Qualité et traçabilité des données",
        "base_materiality": "MATERIAL",
    },
    {
        "field": "guardrail_policy_sha256",
        "label_en": "Guardrail / Safety Policy Digest",
        "label_fr": "Empreinte de la politique de garde-fous et sécurité",
        "osfi_ref": "OSFI E-23 §3.3 (Controls & Limitations)",
        "amf_ref": "AMF IA (2027-05-01) — Maîtrise des risques et limites d'usage",
        "base_materiality": "CRITICAL",
    },
    {
        "field": "eval_report_sha256",
        "label_en": "Evaluation & Benchmark Report Digest",
        "label_fr": "Empreinte du rapport d'évaluation et bancs d'essai",
        "osfi_ref": "OSFI E-23 §3.3 (Independent Validation & Testing)",
        "amf_ref": "AMF IA (2027-05-01) — Validation indépendante et performance",
        "base_materiality": "MINOR",
    },
    {
        "field": "sbom_cyclonedx_sha256",
        "label_en": "CycloneDX SBOM & Dependency Digest",
        "label_fr": "Nomenclature logicielle CycloneDX (SBOM)",
        "osfi_ref": "OSFI B-10 & B-13 (Technology & Supply Chain)",
        "amf_ref": "AMF TPRM (2027-04-01) — Chaîne d'approvisionnement logicielle",
        "base_materiality": "MINOR",
    },
    {
        "field": "inference_runtime_digest",
        "label_en": "Inference Runtime & Decoding Parameters",
        "label_fr": "Environnement d'inférence et paramètres de décodage",
        "osfi_ref": "OSFI E-23 §3.2 (Implementation & Execution)",
        "amf_ref": "AMF IA (2027-05-01) — Intégrité d'implantation en production",
        "base_materiality": "MATERIAL",
    },
    {
        "field": "processing_regions",
        "label_en": "Data Residency & Processing Regions",
        "label_fr": "Résidence des données et régions de traitement",
        "osfi_ref": "OSFI B-10 (Location of Data & Cross-Border Risk)",
        "amf_ref": "AMF TPRM (2027-04-01) & Loi 25 Québec — Transfert hors Québec (EFVP)",
        "base_materiality": "CRITICAL",
    },
    {
        "field": "subprocessor_manifest_sha256",
        "label_en": "Third-Party Sub-Processors Manifest",
        "label_fr": "Manifeste des sous-traitants tiers",
        "osfi_ref": "OSFI B-10 (Subcontracting & Fourth-Party Risk)",
        "amf_ref": "AMF TPRM (2027-04-01) — Impartition et chaîne de sous-traitance",
        "base_materiality": "CRITICAL",
    },
    {
        "field": "rollback_posture_sha256",
        "label_en": "Rollback / Kill-Switch Containment Posture",
        "label_fr": "Posture de retour arrière et d'arrêt d'urgence",
        "osfi_ref": "OSFI E-23 & E-21 (Operational Resilience)",
        "amf_ref": "AMF TPRM (2027-04-01) — Continuité opérationnelle et confinement",
        "base_materiality": "CRITICAL",
    },
    {
        "field": "human_oversight_policy_sha256",
        "label_en": "Human-Oversight & Escalation Controls",
        "label_fr": "Contrôles de supervision humaine et d'escalade",
        "osfi_ref": "OSFI E-23 §2.2 (Governance & Accountability)",
        "amf_ref": "AMF IA (2027-05-01) — Gouvernance et intervention humaine",
        "base_materiality": "CRITICAL",
    },
)

assert len(TWELVE_DRIFT_FIELDS) == 12


@dataclass(frozen=True, slots=True)
class DriftFieldRow:
    index: int
    field: str
    label_en: str
    label_fr: str
    osfi_ref: str
    amf_ref: str
    prev_value: str
    curr_value: str
    changed: bool
    materiality: str
    drift_state: str
    reason_code: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "amf_ref": self.amf_ref,
            "changed": self.changed,
            "curr_value": self.curr_value,
            "drift_state": self.drift_state,
            "field": self.field,
            "index": self.index,
            "label_en": self.label_en,
            "label_fr": self.label_fr,
            "materiality": self.materiality,
            "osfi_ref": self.osfi_ref,
            "prev_value": self.prev_value,
            "reason_code": self.reason_code,
        }


@dataclass(frozen=True, slots=True)
class UnresolvedCondition:
    code: str
    severity: str
    deduction: int
    status_en: str
    status_fr: str
    title_en: str
    title_fr: str
    detail_en: str
    detail_fr: str
    remediation_en: str
    remediation_fr: str
    regulatory_ref: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "deduction": self.deduction,
            "detail_en": self.detail_en,
            "detail_fr": self.detail_fr,
            "regulatory_ref": self.regulatory_ref,
            "remediation_en": self.remediation_en,
            "remediation_fr": self.remediation_fr,
            "severity": self.severity,
            "status_en": self.status_en,
            "status_fr": self.status_fr,
            "title_en": self.title_en,
            "title_fr": self.title_fr,
        }


@dataclass(frozen=True, slots=True)
class PassportAssessment:
    drift: ReleaseDriftResult
    materiality: str
    field_rows: tuple[DriftFieldRow, ...]
    readiness_score: int
    unresolved_conditions: tuple[UnresolvedCondition, ...]
    disallowed_regions: tuple[str, ...]

    @property
    def data_residency_status(self) -> str:
        return "OUTSIDE_ALLOWED_REGIONS" if self.disallowed_regions else "WITHIN_ALLOWED_REGIONS"

    @property
    def evidence_status_en(self) -> str:
        return UNRESOLVED_STATUS_EN if self.unresolved_conditions else RECORDED_STATUS_EN

    @property
    def evidence_status_fr(self) -> str:
        return UNRESOLVED_STATUS_FR if self.unresolved_conditions else RECORDED_STATUS_FR

    @property
    def drift_state_fr(self) -> str:
        return DRIFT_STATE_LABELS_FR.get(self.drift.state.value, self.drift.state.value)

    def to_drift_summary(self) -> dict[str, Any]:
        return {
            "baseline_id": self.drift.baseline_id,
            "changed_count": len(self.drift.changed_fields),
            "changed_fields": list(self.drift.changed_fields),
            "fields": [r.to_dict() for r in self.field_rows],
            "from_release_id": self.drift.from_release_id,
            "materiality": self.materiality,
            "reasons": list(self.drift.reasons),
            "state": self.drift.state.value,
            "state_fr": self.drift_state_fr,
            "to_release_id": self.drift.to_release_id,
        }


def _fmt_field_val(val: Any) -> str:
    if val is None:
        return "NOT_DECLARED_IN_WIRE_ATTEST"
    if isinstance(val, list):
        return ", ".join(str(x) for x in val)
    return str(val)


def _overall_materiality(state: ReleaseDriftState, changed_fields: tuple[str, ...]) -> str:
    if state == ReleaseDriftState.REVIEW_REQUIRED:
        return "CRITICAL"
    if state == ReleaseDriftState.REQUIREMENT_AFFECTED:
        return "MATERIAL"
    if state == ReleaseDriftState.CHANGE_OBSERVED:
        return "MINOR"
    return "NONE" if not changed_fields else "MINOR"


def _field_reason_and_state(
    field: str,
    changed: bool,
    base_materiality: str,
    affects_baseline: bool,
    eval_updated: bool,
) -> tuple[str, str, str]:
    if not changed:
        return "NONE", ReleaseDriftState.ACCEPTED.value, "UNCHANGED"
    if field == "model_digest":
        return "CRITICAL", ReleaseDriftState.REVIEW_REQUIRED.value, "MODEL_DIGEST_CHANGED"
    if field == "tool_manifest_sha256":
        return "CRITICAL", ReleaseDriftState.REVIEW_REQUIRED.value, "TOOL_MANIFEST_CHANGED"
    if field == "guardrail_policy_sha256":
        return "CRITICAL", ReleaseDriftState.REVIEW_REQUIRED.value, "GUARDRAIL_POLICY_CHANGED"
    if field == "processing_regions":
        return "CRITICAL", ReleaseDriftState.REVIEW_REQUIRED.value, "PROCESSING_REGIONS_CHANGED"
    if field == "subprocessor_manifest_sha256":
        return "CRITICAL", ReleaseDriftState.REVIEW_REQUIRED.value, "SUBPROCESSOR_MANIFEST_CHANGED"
    if field == "rollback_posture_sha256":
        return "CRITICAL", ReleaseDriftState.REVIEW_REQUIRED.value, "ROLLBACK_POSTURE_CHANGED"
    if field == "human_oversight_policy_sha256":
        return "CRITICAL", ReleaseDriftState.REVIEW_REQUIRED.value, "HUMAN_OVERSIGHT_POLICY_CHANGED"
    if field == "prompt_digest":
        if affects_baseline and not eval_updated:
            return "CRITICAL", ReleaseDriftState.REVIEW_REQUIRED.value, "PROMPT_DRIFT_WITHOUT_UPDATED_EVAL"
        if affects_baseline:
            return "MATERIAL", ReleaseDriftState.REQUIREMENT_AFFECTED.value, "BASELINE_PROMPT_CHANGED_WITH_EVAL"
        return "MINOR", ReleaseDriftState.CHANGE_OBSERVED.value, "NON_BASELINE_PROMPT_CHANGED"
    if field == "retrieval_corpus_sha256":
        if affects_baseline and not eval_updated:
            return "CRITICAL", ReleaseDriftState.REVIEW_REQUIRED.value, "RETRIEVAL_CORPUS_DRIFT_WITHOUT_EVAL"
        if affects_baseline:
            return "MATERIAL", ReleaseDriftState.REQUIREMENT_AFFECTED.value, "BASELINE_RETRIEVAL_CORPUS_CHANGED"
        return "MINOR", ReleaseDriftState.CHANGE_OBSERVED.value, "NON_BASELINE_RETRIEVAL_CHANGED"
    if field == "inference_runtime_digest":
        if affects_baseline:
            return "MATERIAL", ReleaseDriftState.REQUIREMENT_AFFECTED.value, "BASELINE_INFERENCE_RUNTIME_CHANGED"
        return "MINOR", ReleaseDriftState.CHANGE_OBSERVED.value, "NON_BASELINE_RUNTIME_CHANGED"
    if field == "eval_report_sha256":
        if affects_baseline:
            return "MINOR", ReleaseDriftState.REQUIREMENT_AFFECTED.value, "BASELINE_EVAL_UPDATED"
        return "MINOR", ReleaseDriftState.CHANGE_OBSERVED.value, "NON_BASELINE_EVAL_UPDATED"
    if field == "sbom_cyclonedx_sha256":
        if affects_baseline:
            return "MINOR", ReleaseDriftState.REQUIREMENT_AFFECTED.value, "BASELINE_SBOM_CHANGED"
        return "MINOR", ReleaseDriftState.CHANGE_OBSERVED.value, "NON_BASELINE_SBOM_CHANGED"
    return base_materiality, ReleaseDriftState.CHANGE_OBSERVED.value, "CHANGED"


def assess_release_diff(
    prev_manifest: Mapping[str, Any],
    curr_manifest: Mapping[str, Any],
    profile: Mapping[str, Any],
    *,
    ephemeral_signing_key: bool = False,
    companion: CompanionEvidence | None = None,
) -> PassportAssessment:
    baseline_id = profile["baseline_id"]
    baseline_passport_id = profile["baseline_passport_id"] or None
    approval_jws = curr_manifest.get("approval_jws_sha256") or None
    human_approved = bool(curr_manifest.get("independent_validation_signoff") and approval_jws)
    is_raw_wire = curr_manifest.get("_manifest_format") == RELEASE_ATTEST_WIRE_FORMAT

    raw_drift = classify_release_drift(
        prev_manifest,
        curr_manifest,
        baseline_id,
        baseline_passport_id=baseline_passport_id,
        human_approval_accepted=False,
    )
    effective_drift = (
        classify_release_drift(
            prev_manifest,
            curr_manifest,
            baseline_id,
            baseline_passport_id=baseline_passport_id,
            human_approval_accepted=True,
            approval_jws_sha256=approval_jws,
        )
        if human_approved
        else raw_drift
    )

    changed_set = set(raw_drift.changed_fields)
    affects_baseline = baseline_id in curr_manifest["affected_baseline_ids"]
    eval_updated = "eval_report_sha256" in changed_set

    rows: list[DriftFieldRow] = []
    for idx, meta in enumerate(TWELVE_DRIFT_FIELDS, start=1):
        fname = meta["field"]
        is_changed = fname in changed_set
        mat, dstate, reason = _field_reason_and_state(
            fname, is_changed, meta["base_materiality"], affects_baseline, eval_updated
        )
        rows.append(
            DriftFieldRow(
                index=idx,
                field=fname,
                label_en=meta["label_en"],
                label_fr=meta["label_fr"],
                osfi_ref=meta["osfi_ref"],
                amf_ref=meta["amf_ref"],
                prev_value=_fmt_field_val(prev_manifest.get(fname)),
                curr_value=_fmt_field_val(curr_manifest.get(fname)),
                changed=is_changed,
                materiality=mat,
                drift_state=dstate,
                reason_code=reason,
            )
        )

    allowed_regions = set(profile["allowed_processing_regions"])
    curr_regions = list(curr_manifest["processing_regions"])
    disallowed_regions = tuple(sorted(r for r in curr_regions if r not in allowed_regions))

    conditions: list[UnresolvedCondition] = []

    def add_cond(
        code: str,
        severity: str,
        deduction: int,
        title_en: str,
        title_fr: str,
        detail_en: str,
        detail_fr: str,
        rem_en: str,
        rem_fr: str,
        reg_ref: str,
    ) -> None:
        conditions.append(
            UnresolvedCondition(
                code=code,
                severity=severity,
                deduction=deduction,
                status_en=UNRESOLVED_STATUS_EN,
                status_fr=UNRESOLVED_STATUS_FR,
                title_en=title_en,
                title_fr=title_fr,
                detail_en=detail_en,
                detail_fr=detail_fr,
                remediation_en=rem_en,
                remediation_fr=rem_fr,
                regulatory_ref=reg_ref,
            )
        )

    # EC-01: Critical/review-required drift without independent validation signoff + JWS digest
    if raw_drift.state == ReleaseDriftState.REVIEW_REQUIRED and not human_approved:
        add_cond(
            "EC-01",
            "CRITICAL",
            -25,
            "Material Change Pending Independent Validation Signoff",
            "Changement matériel en attente de validation indépendante",
            f"Classifier returned REVIEW_REQUIRED ({', '.join(raw_drift.reasons)}) without attested independent validation signoff and approval_jws_sha256.",
            f"Le classificateur a retourné RÉVISION REQUISE ({', '.join(raw_drift.reasons)}) sans signature de validation indépendante ni empreinte approval_jws_sha256.",
            "Obtain 2nd-line Model Risk Management signoff, record approval_jws_sha256, and re-run keyledge-passport diff.",
            "Obtenir l'approbation de la gestion des risques de modèle (2e ligne), consigner approval_jws_sha256 et relancer keyledge-passport diff.",
            "OSFI E-23 (2027-05-01) Principles 3.5-3.6 / AMF IA (2027-05-01)",
        )

    # EC-02: Data residency violation outside profile.allowed_processing_regions
    if disallowed_regions:
        bad_str = ", ".join(disallowed_regions)
        allow_str = ", ".join(sorted(allowed_regions))
        add_cond(
            "EC-02",
            "CRITICAL",
            -20,
            "Processing Regions Outside Approved Residency Perimeter",
            "Régions de traitement hors du périmètre de résidence autorisé",
            f"Candidate release declares region(s) [{bad_str}] outside allowed perimeter [{allow_str}].",
            f"La version candidate déclare la ou les régions [{bad_str}] hors du périmètre autorisé [{allow_str}].",
            "Remove non-approved regions from deployment configuration or execute formal cross-border privacy/residency transfer assessment before promotion.",
            "Retirer les régions non autorisées de la configuration ou effectuer une évaluation des facteurs relatifs à la vie privée (EFVP) avant la mise en production.",
            "OSFI B-10 / AMF TPRM (2027-04-01) / Quebec Law 25",
        )

    # EC-03: Functional/model/prompt/tool/RAG/guardrail/runtime drift without updated evaluation report
    functional_drift = changed_set & {
        "model_digest",
        "prompt_digest",
        "tool_manifest_sha256",
        "retrieval_corpus_sha256",
        "guardrail_policy_sha256",
        "inference_runtime_digest",
    }
    if functional_drift and not eval_updated:
        f_list = ", ".join(sorted(functional_drift))
        add_cond(
            "EC-03",
            "HIGH",
            -15,
            "Evaluation Report Digest Unchanged After Functional Drift",
            "Empreinte du rapport d'évaluation inchangée après dérive fonctionnelle",
            f"Changed field(s) [{f_list}] while eval_report_sha256 remained identical to baseline release.",
            f"Champ(s) modifié(s) [{f_list}] alors que eval_report_sha256 est demeuré identique à la version de référence.",
            "Execute full regression and bias/safety benchmark suite on the candidate build and bind the new eval_report_sha256 digest.",
            "Exécuter la suite complète d'évaluation de régression, biais et sécurité sur la version candidate et lier la nouvelle empreinte eval_report_sha256.",
            "OSFI E-23 (2027-05-01) §3.3 / AMF IA (2027-05-01)",
        )

    # EC-04 / EC-05 / EC-07 apply when full release-manifest metadata is supplied
    if not is_raw_wire:
        if not curr_manifest["eval_suite_passed"]:
            add_cond(
                "EC-04",
                "HIGH",
                -15,
                "Evaluation Suite Status Not Passed",
                "Statut de la suite d'évaluation non réussi",
                "Candidate release declares eval_suite_passed=false.",
                "La version candidate déclare eval_suite_passed=false.",
                "Resolve failing evaluation thresholds and record a passing eval_report_sha256.",
                "Corriger les écarts de la suite d'évaluation et consigner un rapport eval_report_sha256 réussi.",
                "OSFI E-23 §3.3",
            )

        if not curr_manifest["red_team_attested"] and (
            profile["osfi_risk_rating"] == "HIGH"
            or raw_drift.state in (ReleaseDriftState.REVIEW_REQUIRED, ReleaseDriftState.REQUIREMENT_AFFECTED)
        ):
            add_cond(
                "EC-05",
                "MEDIUM",
                -10,
                "Adversarial / Red-Team Evaluation Not Attested",
                "Évaluation adversariale (red-team) non attestée",
                "red_team_attested=false on a HIGH-risk or materially changed release.",
                "red_team_attested=false pour une version à risque ÉLEVÉ ou comportant une dérive matérielle.",
                "Complete adversarial prompt-injection and guardrail stress testing and set red_team_attested=true bound to eval_report_sha256.",
                "Réaliser les tests adversariaux (injection d'invite et garde-fous) et attester red_team_attested=true lié à eval_report_sha256.",
                "OSFI E-23 AI/ML Security / AMF IA (2027-05-01)",
            )

    # EC-06: Subprocessor or tool surface changed without independent validation
    if ({"subprocessor_manifest_sha256", "tool_manifest_sha256"} & changed_set) and not human_approved:
        add_cond(
            "EC-06",
            "HIGH",
            -10,
            "Third-Party Sub-Processor or Tool Surface Drift Unreviewed",
            "Dérive des sous-traitants tiers ou de la surface d'outils non révisée",
            "Sub-processor or tool manifest digest changed without independent third-party risk signoff.",
            "L'empreinte du manifeste des sous-traitants ou des outils a changé sans approbation indépendante du risque tiers.",
            "Complete OSFI B-10 / AMF TPRM (2027-04-01) third-party due diligence for the updated sub-processor or tool manifest.",
            "Effectuer la diligence raisonnable tiers (BSIF B-10 / AMF TPRM 2027-04-01) pour le manifeste de sous-traitants ou d'outils mis à jour.",
            "OSFI B-10 / AMF TPRM (2027-04-01)",
        )

    if not is_raw_wire and (not curr_manifest["rollback_tested"] or curr_manifest["rollback_rto_minutes"] > 60):
        add_cond(
            "EC-07",
            "MEDIUM",
            -10,
            "Rollback / Kill-Switch Drill Incomplete or Exceeds 60-Min RTO",
            "Exercice de retour arrière incomplet ou RTO supérieur à 60 minutes",
            f"rollback_tested={curr_manifest['rollback_tested']}, rollback_rto_minutes={curr_manifest['rollback_rto_minutes']}.",
            f"rollback_tested={curr_manifest['rollback_tested']}, rollback_rto_minutes={curr_manifest['rollback_rto_minutes']}.",
            "Execute a verified rollback / kill-switch drill with measured RTO <= 60 minutes and update rollback_posture_sha256.",
            "Exécuter un test vérifié de retour arrière / arrêt d'urgence avec un RTO mesuré <= 60 minutes et mettre à jour rollback_posture_sha256.",
            "OSFI E-23 & E-21 / AMF TPRM (2027-04-01)",
        )

    # EC-08: Insufficient human oversight OR autonomous write-tool permission escalation detected in companion tool manifest
    mode = curr_manifest["human_oversight_mode"]
    write_escs = companion.autonomous_write_escalations if companion else ()
    if write_escs or mode == "NONE" or (profile["osfi_risk_rating"] == "HIGH" and mode == "ESCALATION_ONLY"):
        if write_escs:
            names = ", ".join(t["name"] for t in write_escs)
            det_en = f"Companion tool manifest introduces autonomous write tool(s) [{names}] with requires_human_approval=false."
            det_fr = f"Le manifeste d'outils compagnon introduit des outils d'écriture autonomes [{names}] avec requires_human_approval=false."
        else:
            det_en = f"human_oversight_mode={mode!r} under osfi_risk_rating={profile['osfi_risk_rating']!r}."
            det_fr = f"human_oversight_mode={mode!r} pour osfi_risk_rating={profile['osfi_risk_rating']!r}."
        add_cond(
            "EC-08",
            "HIGH",
            -10,
            "Human-Oversight Control Below Risk-Tier Expectation",
            "Contrôle de supervision humaine inférieur au niveau de risque",
            det_en,
            det_fr,
            "Require explicit human approval (ENFORCED_HITL / DUAL_CONTROL) on high-impact or write-capable agent tools before promotion.",
            "Exiger une approbation humaine explicite (ENFORCED_HITL / DUAL_CONTROL) pour les outils d'écriture ou à impact élevé avant la mise en production.",
            "OSFI E-23 §2.2 / FINRA F1-F2 / AMF IA (2027-05-01)",
        )

    # EC-09: Prior baseline passport invalidated without replacement approval
    if baseline_passport_id and baseline_passport_id in curr_manifest["invalidates_passports"] and not human_approved:
        add_cond(
            "EC-09",
            "HIGH",
            -10,
            "Prior Baseline Passport Invalidated Without Re-Attestation",
            "Passeport de référence antérieur invalidé sans réattestation",
            f"Candidate release invalidates baseline passport {baseline_passport_id!r} with no replacement approval_jws_sha256.",
            f"La version candidate invalide le passeport de référence {baseline_passport_id!r} sans empreinte d'approbation de remplacement.",
            "Issue a re-validated baseline passport after MRM review and bind the replacement approval_jws_sha256.",
            "Émettre un passeport de référence revalidé après revue MRM et lier l'empreinte approval_jws_sha256 correspondante.",
            "Keyledge Passport Continuity / OSFI E-23",
        )

    # EC-10: Ephemeral signing key warning
    if ephemeral_signing_key:
        add_cond(
            "EC-10",
            "LOW",
            -5,
            "Bundle Signed With Ephemeral Key Instead of Pinned Supplier Key",
            "Dossier signé avec une clé éphémère au lieu d'une clé fournisseur épinglée",
            "No --signing-key was supplied; an ephemeral Ed25519 key was generated for this offline run.",
            "Aucune option --signing-key fournie; une clé Ed25519 éphémère a été générée pour cette exécution hors ligne.",
            "Provide a pinned supplier Ed25519 signing key (--signing-key) managed in supplier HSM/KMS for production release dossiers.",
            "Fournir une clé de signature Ed25519 épinglée (--signing-key) gérée dans le HSM/KMS du fournisseur pour les dossiers de production.",
            "Cryptographic Key Custody",
        )

    total_deduction = sum(c.deduction for c in conditions)
    score = max(0, min(100, 100 + total_deduction))
    materiality = _overall_materiality(effective_drift.state, effective_drift.changed_fields)
    return PassportAssessment(
        drift=effective_drift,
        materiality=materiality,
        field_rows=tuple(rows),
        readiness_score=score,
        unresolved_conditions=tuple(conditions),
        disallowed_regions=disallowed_regions,
    )
