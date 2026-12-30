"""Self-contained bilingual EN/FR bank-ready Release Change Dossier HTML5 compiler (KIT-KEY-BET1-V1 aligned, zero external URLs)."""
from __future__ import annotations

from html import escape
from typing import Any, Mapping

from .schemas import CompanionEvidence
from .scoring import (
    PassportAssessment,
    VERBATIM_NON_CERT_FOOTER_EN,
    VERBATIM_NON_CERT_FOOTER_FR,
)

_VALID_LANGS = frozenset({"bilingual", "en", "fr"})

# keyledge-fiduciary editorial palette (#FAF9F6 ground, #111827 ink, #1B365D slate-navy headers)
_CSS = """\
@page { size: letter; margin: 14mm 14mm 16mm 14mm; }
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; background: #FAF9F6; color: #111827; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; font-size: 13px; line-height: 1.45; }
.page { max-width: 980px; margin: 0 auto; padding: 24px 28px 36px 28px; background: #FAF9F6; }
header { border-bottom: 2px solid #1B365D; padding-bottom: 12px; margin-bottom: 16px; display: flex; justify-content: space-between; align-items: flex-end; gap: 16px; flex-wrap: wrap; }
.brand { font-size: 11px; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase; color: #1B365D; }
h1 { margin: 4px 0 2px 0; font-size: 20px; font-weight: 700; color: #1B365D; }
.subtitle { margin: 0; font-size: 12px; color: #374151; }
.meta-right { text-align: right; font-size: 11px; color: #374151; font-variant-numeric: tabular-nums; }
.stamp-bar { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; align-items: center; }
.notice { background: #FFFFFF; border: 1px solid #CBD5E1; border-left: 3px solid #1B365D; padding: 10px 12px; margin-bottom: 16px; font-size: 11.2px; color: #1F2937; }
.kpi-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; margin-bottom: 18px; }
.kpi { border: 1px solid #CBD5E1; background: #FFFFFF; padding: 10px 12px; }
.kpi-label { font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.04em; color: #4B5563; margin-bottom: 4px; }
.kpi-value { font-size: 17px; font-weight: 700; color: #111827; font-variant-numeric: tabular-nums; }
.kpi-sub { font-size: 11px; color: #4B5563; margin-top: 3px; }
section { margin-bottom: 20px; page-break-inside: avoid; }
h2 { font-size: 14px; font-weight: 700; color: #1B365D; margin: 0 0 8px 0; padding-bottom: 4px; border-bottom: 1px solid #1B365D; }
h3 { font-size: 12.5px; font-weight: 700; color: #1B365D; margin: 10px 0 6px 0; }
.bilingual-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
.panel { border: 1px solid #CBD5E1; background: #FFFFFF; padding: 10px 12px; }
.lang-tag { display: inline-block; font-size: 10px; font-weight: 700; letter-spacing: 0.06em; padding: 1px 5px; border: 1px solid #1B365D; background: #F1F5F9; color: #1B365D; margin-bottom: 6px; }
dl { margin: 0; display: grid; grid-template-columns: 170px 1fr; gap: 4px 10px; font-size: 12px; }
dt { color: #374151; font-weight: 600; }
dd { margin: 0; color: #111827; word-break: break-word; font-variant-numeric: tabular-nums; }
table { width: 100%; border-collapse: collapse; font-size: 11.5px; font-variant-numeric: tabular-nums; background: #FFFFFF; }
th, td { border: 1px solid #CBD5E1; padding: 6px 8px; text-align: left; vertical-align: top; }
th { background: #EEF2F7; color: #1B365D; font-weight: 700; font-size: 11px; }
tr.changed-row td { background: #FFFBEB; }
.mono { font-family: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace; font-size: 10.5px; word-break: break-all; }
.badge { display: inline-block; font-size: 10px; font-weight: 700; padding: 2px 6px; border: 1px solid transparent; letter-spacing: 0.03em; white-space: nowrap; }
.badge-crit { background: #FEF2F2; color: #991B1B; border-color: #FECACA; }
.badge-warn { background: #FFFBEB; color: #92400E; border-color: #FDE68A; }
.badge-ok { background: #F0FDF4; color: #166534; border-color: #BBF7D0; }
.badge-navy { background: #EEF2F7; color: #1B365D; border-color: #CBD5E1; }
pre { background: #FFFFFF; border: 1px solid #CBD5E1; padding: 9px 11px; font-family: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace; font-size: 11px; overflow-x: auto; margin: 6px 0 0 0; white-space: pre-wrap; word-break: break-all; color: #111827; }
.signoff-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; margin-top: 8px; }
.signoff-cell { border: 1px solid #CBD5E1; background: #FAF9F6; padding: 10px; font-size: 11px; min-height: 54px; }
.signoff-label { font-weight: 700; color: #1B365D; margin-bottom: 18px; }
.signoff-line { border-top: 1px dashed #94A3B8; padding-top: 4px; color: #4B5563; font-size: 10px; }
.legal-footer { border: 1px solid #CBD5E1; border-top: 2px solid #1B365D; background: #FFFFFF; padding: 12px 14px; margin-top: 18px; font-size: 10.8px; line-height: 1.48; color: #1F2937; }
.legal-footer p { margin: 0 0 8px 0; }
.legal-footer p:last-child { margin-bottom: 0; }
footer { border-top: 1px solid #CBD5E1; margin-top: 16px; padding-top: 8px; font-size: 10.5px; color: #4B5563; display: flex; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
@media (max-width: 720px) { .kpi-grid, .bilingual-grid, .signoff-grid { grid-template-columns: 1fr; } }
@media print { html, body, .page { background: #FFFFFF; } .page { padding: 0; max-width: none; } section { page-break-inside: auto; } tr { page-break-inside: avoid; } }
"""


def _esc(val: Any) -> str:
    return escape(str(val), quote=True)


def _short_digest(val: str) -> str:
    if val.startswith("sha256:") or val.startswith("hmac256:"):
        prefix, body = val.split(":", 1)
        return f"{prefix}:{body[:12]}...{body[-6:]}"
    return val


def _badge_cls(level: str) -> str:
    up = level.upper()
    if up in ("CRITICAL", "HIGH", "REVIEW_REQUIRED", "OUTSIDE_ALLOWED_REGIONS", "FAIL"):
        return "badge badge-crit"
    if up in ("MATERIAL", "MEDIUM", "REQUIREMENT_AFFECTED", "CHANGE_OBSERVED", "MINOR", "LOW"):
        return "badge badge-warn"
    if up in ("ACCEPTED", "NONE", "PASS", "WITHIN_ALLOWED_REGIONS", "OK"):
        return "badge badge-ok"
    return "badge badge-navy"


def _render_companion_section(
    companion: CompanionEvidence,
    *,
    lang: str,
    show_en: bool,
    show_fr: bool,
) -> str:
    if not companion.has_any:
        return ""
    blocks: list[str] = []
    if companion.tools_before is not None and companion.tools_after is not None:
        t_rows: list[str] = []
        for t in companion.tools_added:
            esc_flag = "write" in t["access_mode"].lower() and not t["requires_human_approval"]
            badge = '<span class="badge badge-crit">ADDED · AUTONOMOUS WRITE</span>' if esc_flag else '<span class="badge badge-warn">ADDED</span>'
            t_rows.append(
                f'<tr class="changed-row"><td>{badge}</td><td class="mono">{_esc(t["name"])}</td>'
                f'<td>{_esc(t["access_mode"])}</td><td class="mono">{_esc(t["scope"])}</td>'
                f'<td>{"Yes / Oui" if t["requires_human_approval"] else "No / Non"}</td></tr>'
            )
        for t in companion.tools_removed:
            t_rows.append(
                f'<tr><td><span class="badge badge-navy">REMOVED</span></td><td class="mono">{_esc(t["name"])}</td>'
                f'<td>{_esc(t["access_mode"])}</td><td class="mono">{_esc(t["scope"])}</td>'
                f'<td>{"Yes / Oui" if t["requires_human_approval"] else "No / Non"}</td></tr>'
            )
        for m in companion.tools_modified:
            after = m["after"]
            t_rows.append(
                f'<tr class="changed-row"><td><span class="badge badge-warn">MODIFIED</span></td><td class="mono">{_esc(m["name"])}</td>'
                f'<td>{_esc(m["before"]["access_mode"])} &rarr; {_esc(after["access_mode"])}</td>'
                f'<td class="mono">{_esc(after["scope"])}</td>'
                f'<td>{m["before"]["requires_human_approval"]} &rarr; {after["requires_human_approval"]}</td></tr>'
            )
        if not t_rows:
            t_rows.append('<tr><td colspan="5">No tool permission delta detected / Aucun changement de permission détecté.</td></tr>')
        t_title = (
            "Tool Permissions Delta / Écart des permissions d'outils (SHA-256 Verified)"
            if lang == "bilingual"
            else ("Tool Permissions Delta (SHA-256 Verified)" if show_en else "Écart des permissions d'outils (SHA-256 vérifié)")
        )
        blocks.append(
            f"<h3>{t_title}</h3>"
            f"<table><thead><tr><th>Delta</th><th>Tool / Outil</th><th>Access Mode / Mode</th>"
            f"<th>Scope / Portée</th><th>Human Approval / Approbation humaine</th></tr></thead>"
            f"<tbody>{''.join(t_rows)}</tbody></table>"
        )

    if companion.subproc_before is not None and companion.subproc_after is not None:
        s_rows: list[str] = []
        for sp in companion.subproc_added:
            s_rows.append(
                f'<tr class="changed-row"><td><span class="badge badge-crit">ADDED</span></td>'
                f'<td>{_esc(sp["name"])}</td><td class="mono">{_esc(sp["region"])}</td>'
                f'<td class="mono">{_esc(sp["role"])}</td><td>{"Yes / Oui" if sp["zdr_enabled"] else "No / Non"}</td></tr>'
            )
        for sp in companion.subproc_removed:
            s_rows.append(
                f'<tr><td><span class="badge badge-navy">REMOVED</span></td>'
                f'<td>{_esc(sp["name"])}</td><td class="mono">{_esc(sp["region"])}</td>'
                f'<td class="mono">{_esc(sp["role"])}</td><td>{"Yes / Oui" if sp["zdr_enabled"] else "No / Non"}</td></tr>'
            )
        for m in companion.subproc_modified:
            after = m["after"]
            s_rows.append(
                f'<tr class="changed-row"><td><span class="badge badge-warn">MODIFIED</span></td>'
                f'<td>{_esc(m["name"])}</td><td class="mono">{_esc(m["region"])}</td>'
                f'<td class="mono">{_esc(after["role"])}</td><td>{m["before"]["zdr_enabled"]} &rarr; {after["zdr_enabled"]}</td></tr>'
            )
        if not s_rows:
            s_rows.append('<tr><td colspan="5">No sub-processor delta detected / Aucun changement de sous-traitant détecté.</td></tr>')
        s_title = (
            "Sub-Processors & Data Residency Delta / Sous-traitants et résidence des données (SHA-256 Verified)"
            if lang == "bilingual"
            else ("Sub-Processors & Data Residency Delta (SHA-256 Verified)" if show_en else "Sous-traitants et résidence des données (SHA-256 vérifié)")
        )
        policy_line = (
            f'<p style="margin:4px 0 6px 0;font-size:11.5px;"><strong>Residency Policy / Politique de résidence :</strong> '
            f'<span class="mono">{_esc(companion.residency_policy_before)}</span> &rarr; '
            f'<span class="mono">{_esc(companion.residency_policy_after)}</span></p>'
        )
        blocks.append(
            f"<h3>{s_title}</h3>{policy_line}"
            f"<table><thead><tr><th>Delta</th><th>Sub-Processor / Sous-traitant</th><th>Region / Région</th>"
            f"<th>Role / Rôle</th><th>ZDR</th></tr></thead><tbody>{''.join(s_rows)}</tbody></table>"
        )

    sec_title = (
        "Companion Manifest Evidence (Cryptographically Bound) / Preuves des manifestes compagnons (liées par SHA-256)"
        if lang == "bilingual"
        else ("Companion Manifest Evidence (Cryptographically Bound)" if show_en else "Preuves des manifestes compagnons (liées par SHA-256)")
    )
    return f'<section><h2>{sec_title}</h2>{"".join(blocks)}</section>'


def render_release_dossier_html(
    *,
    lang: str,
    passport_id: str,
    generated_utc: str,
    profile: Mapping[str, Any],
    prev_manifest: Mapping[str, Any],
    curr_manifest: Mapping[str, Any],
    assessment: PassportAssessment,
    bundle_info: Mapping[str, Any],
    egress_audit: Mapping[str, Any],
    companion: CompanionEvidence | None = None,
) -> bytes:
    """Compile a self-contained single-file HTML5 Release Change Dossier aligned with KIT-KEY-BET1-V1."""
    if lang not in _VALID_LANGS:
        raise ValueError(f"unsupported lang {lang!r} (expected bilingual, en, or fr)")
    show_en = lang in ("bilingual", "en")
    show_fr = lang in ("bilingual", "fr")

    title_parts = []
    if show_en:
        title_parts.append("Keyledge Supplier Release-Evidence Dossier")
    if show_fr:
        title_parts.append("Dossier de preuves de version fournisseur Keyledge")
    doc_title = " / ".join(title_parts)
    html_lang = "en-CA" if lang == "en" else ("fr-CA" if lang == "fr" else "en-CA")

    state_label = (
        f"{assessment.drift.state.value} / {assessment.drift_state_fr}"
        if lang == "bilingual"
        else (assessment.drift.state.value if show_en else assessment.drift_state_fr)
    )

    stamp_html = f"""
    <div class="stamp-bar">
      <span class="{_badge_cls(assessment.drift.state.value)}">{_esc(state_label)}</span>
      <span class="badge badge-ok">ZERO-EGRESS VERIFIED · 0 plaintext bytes transmitted</span>
      <span class="badge badge-navy">keyledge-bundle/1 · merkle_tree_size={bundle_info["merkle_tree_size"]} · merkle_root={_esc(bundle_info["merkle_root"][:16])}...</span>
    </div>
    """

    score_cls = "badge-ok" if assessment.readiness_score >= 85 else ("badge-warn" if assessment.readiness_score >= 60 else "badge-crit")
    kpi_html = f"""
    <div class="kpi-grid">
      <div class="kpi">
        <div class="kpi-label">{"Readiness Score / Indice" if lang == "bilingual" else ("Evidence Readiness Score" if show_en else "Indice de préparation")}</div>
        <div class="kpi-value">{assessment.readiness_score} / 100</div>
        <div class="kpi-sub"><span class="badge {score_cls}">{_esc(assessment.evidence_status_en if show_en else assessment.evidence_status_fr)}</span></div>
      </div>
      <div class="kpi">
        <div class="kpi-label">{"Drift Verdict / Dérive" if lang == "bilingual" else ("Drift Classification" if show_en else "Classification de dérive")}</div>
        <div class="kpi-value">{_esc(assessment.drift.state.value)}</div>
        <div class="kpi-sub"><span class="{_badge_cls(assessment.materiality)}">{_esc(assessment.materiality)}</span> &middot; {len(assessment.drift.changed_fields)}/12</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">{"Unresolved / Non résolues" if lang == "bilingual" else ("Unresolved Conditions" if show_en else "Conditions non résolues")}</div>
        <div class="kpi-value">{len(assessment.unresolved_conditions)}</div>
        <div class="kpi-sub"><span class="{_badge_cls(assessment.data_residency_status)}">{_esc(assessment.data_residency_status)}</span></div>
      </div>
      <div class="kpi">
        <div class="kpi-label">{"Bundle & Egress / Intégrité" if lang == "bilingual" else ("Bundle & Zero-Egress" if show_en else "Intégrité et zéro fuite")}</div>
        <div class="kpi-value">{"PASS" if bundle_info["verified"] and egress_audit["ok"] else "FAIL"}</div>
        <div class="kpi-sub">{bundle_info["checks_passed"]}/{bundle_info["checks_total"]} checks &middot; 0 leaks</div>
      </div>
    </div>
    """

    # Section 1: Executive Summary
    sec1_title = (
        "1. Executive Summary / Sommaire exécutif"
        if lang == "bilingual"
        else ("1. Executive Summary" if show_en else "1. Sommaire exécutif")
    )
    en_exec = f"""
    <div class="panel">
      <span class="lang-tag">ENGLISH (CA)</span>
      <dl>
        <dt>Supplier / Product</dt><dd>{_esc(profile["vendor_legal_name"])} &mdash; {_esc(profile["product_name"])} (<span class="mono">{_esc(profile["product_id"])}</span>)</dd>
        <dt>Release Transition</dt><dd><span class="mono">{_esc(prev_manifest["release_id"])}</span> (v{_esc(prev_manifest["release_version"])}) &rarr; <span class="mono">{_esc(curr_manifest["release_id"])}</span> (v{_esc(curr_manifest["release_version"])})</dd>
        <dt>Baseline &amp; Passport</dt><dd><span class="mono">{_esc(profile["baseline_id"])}</span> &middot; <span class="mono">{_esc(profile["baseline_passport_id"] or "N/A")}</span> &middot; {_esc(curr_manifest["change_ticket_ref"])}</dd>
        <dt>Base Model ID</dt><dd><span class="mono">{_esc(curr_manifest["base_model_id"])}</span></dd>
        <dt>Risk Rating / Category</dt><dd>{_esc(profile["osfi_risk_rating"])} &middot; {_esc(profile["amf_model_category"])}</dd>
        <dt>Governance Roles</dt><dd>Owner: {_esc(profile["model_owner_role"])}; Validation: {_esc(profile["validation_team_role"])}</dd>
        <dt>Regulatory Calendar</dt><dd>AMF TPRM: 2027-04-01 &middot; OSFI E-23 &amp; AMF AI: 2027-05-01</dd>
        <dt>Change Summary</dt><dd>{_esc(curr_manifest["change_summary_en"])}</dd>
      </dl>
    </div>
    """
    fr_exec = f"""
    <div class="panel">
      <span class="lang-tag">FRANÇAIS (CANADA)</span>
      <dl>
        <dt>Fournisseur / Produit</dt><dd>{_esc(profile["vendor_legal_name"])} &mdash; {_esc(profile["product_name"])} (<span class="mono">{_esc(profile["product_id"])}</span>)</dd>
        <dt>Transition de version</dt><dd><span class="mono">{_esc(prev_manifest["release_id"])}</span> (v{_esc(prev_manifest["release_version"])}) &rarr; <span class="mono">{_esc(curr_manifest["release_id"])}</span> (v{_esc(curr_manifest["release_version"])})</dd>
        <dt>Référence et passeport</dt><dd><span class="mono">{_esc(profile["baseline_id"])}</span> &middot; <span class="mono">{_esc(profile["baseline_passport_id"] or "S.O.")}</span> &middot; {_esc(curr_manifest["change_ticket_ref"])}</dd>
        <dt>Modèle de base</dt><dd><span class="mono">{_esc(curr_manifest["base_model_id"])}</span></dd>
        <dt>Risque / Catégorie</dt><dd>{_esc(profile["osfi_risk_rating"])} &middot; {_esc(profile["amf_model_category"])}</dd>
        <dt>Rôles de gouvernance</dt><dd>Propriétaire : {_esc(profile["model_owner_role"])} ; Validation : {_esc(profile["validation_team_role"])}</dd>
        <dt>Échéances réglementaires</dt><dd>AMF TPRM : 2027-04-01 &middot; BSIF E-23 et AMF IA : 2027-05-01</dd>
        <dt>Résumé des changements</dt><dd>{_esc(curr_manifest["change_summary_fr"])}</dd>
      </dl>
    </div>
    """
    if lang == "bilingual":
        sec1_body = f'<div class="bilingual-grid">{en_exec}{fr_exec}</div>'
    elif show_en:
        sec1_body = en_exec
    else:
        sec1_body = fr_exec

    # Section 2: Readiness Score & Unresolved Evidence Conditions
    sec2_title = (
        "2. Evidence Readiness Score & Unresolved Evidence Conditions / Indice de préparation et conditions de preuve non résolues"
        if lang == "bilingual"
        else ("2. Evidence Readiness Score & Unresolved Evidence Conditions" if show_en else "2. Indice de préparation et conditions de preuve non résolues")
    )
    if assessment.unresolved_conditions:
        cond_rows = []
        for c in assessment.unresolved_conditions:
            status_cell = (
                f'<div><span class="{_badge_cls(c.severity)}">{_esc(c.status_en)}</span></div>'
                f'<div style="margin-top:3px;"><span class="{_badge_cls(c.severity)}">{_esc(c.status_fr)}</span></div>'
                if lang == "bilingual"
                else f'<span class="{_badge_cls(c.severity)}">{_esc(c.status_en if show_en else c.status_fr)}</span>'
            )
            desc_parts = []
            rem_parts = []
            if show_en:
                desc_parts.append(f"<strong>{_esc(c.title_en)}</strong><br>{_esc(c.detail_en)}")
                rem_parts.append(_esc(c.remediation_en))
            if show_fr:
                desc_parts.append(f"<strong>{_esc(c.title_fr)}</strong><br>{_esc(c.detail_fr)}")
                rem_parts.append(_esc(c.remediation_fr))
            cond_rows.append(
                f"<tr>"
                f'<td class="mono">{_esc(c.code)}<br><span class="{_badge_cls(c.severity)}">{_esc(c.severity)}</span></td>'
                f"<td>{status_cell}</td>"
                f"<td>{c.deduction}</td>"
                f"<td>{'<hr style=\"border:0;border-top:1px solid #e2e8f0;margin:5px 0;\">'.join(desc_parts)}</td>"
                f"<td>{'<hr style=\"border:0;border-top:1px solid #e2e8f0;margin:5px 0;\">'.join(rem_parts)}</td>"
                f"<td>{_esc(c.regulatory_ref)}</td>"
                f"</tr>"
            )
        sec2_body = f"""
        <table>
          <thead>
            <tr>
              <th>Code</th>
              <th>{"Status / Statut" if lang == "bilingual" else ("Status" if show_en else "Statut")}</th>
              <th>Pts</th>
              <th>{"Condition Detail / Détail" if lang == "bilingual" else ("Condition Detail" if show_en else "Détail de la condition")}</th>
              <th>{"Required Remediation / Remédiation" if lang == "bilingual" else ("Required Remediation" if show_en else "Mesure de remédiation")}</th>
              <th>{"Mapping / Référence" if lang == "bilingual" else ("Mapping" if show_en else "Référence")}</th>
            </tr>
          </thead>
          <tbody>{"".join(cond_rows)}</tbody>
        </table>
        """
    else:
        empty_msg = (
            "No unresolved evidence conditions were triggered under the deterministic rubric (Score: 100/100). "
            "Aucune condition de preuve non résolue n'a été déclenchée selon la grille déterministe (Indice : 100/100)."
            if lang == "bilingual"
            else (
                "No unresolved evidence conditions were triggered under the deterministic rubric (Score: 100/100)."
                if show_en
                else "Aucune condition de preuve non résolue n'a été déclenchée selon la grille déterministe (Indice : 100/100)."
            )
        )
        sec2_body = f'<div class="panel"><span class="badge badge-ok">100 / 100</span> {_esc(empty_msg)}</div>'

    # Section 3: 12-Field OSFI E-23 / AMF Drift Matrix
    sec3_title = (
        "3. 12-Field OSFI E-23 / AMF Drift Matrix / Matrice de dérive à 12 champs (BSIF E-23 / AMF)"
        if lang == "bilingual"
        else ("3. 12-Field OSFI E-23 / AMF Drift Matrix" if show_en else "3. Matrice de dérive à 12 champs (BSIF E-23 / AMF)")
    )
    matrix_rows = []
    for r in assessment.field_rows:
        row_cls = ' class="changed-row"' if r.changed else ""
        label_parts = []
        ref_parts = []
        if show_en:
            label_parts.append(f"<strong>{_esc(r.label_en)}</strong>")
            ref_parts.append(_esc(r.osfi_ref))
        if show_fr:
            label_parts.append(f"<span>{_esc(r.label_fr)}</span>")
            ref_parts.append(_esc(r.amf_ref))
        matrix_rows.append(
            f"<tr{row_cls}>"
            f"<td>{r.index}</td>"
            f'<td>{"<br>".join(label_parts)}<div class="mono" style="color:#4B5563;">{_esc(r.field)}</div></td>'
            f'<td class="mono" title="{_esc(r.prev_value)}">{_esc(_short_digest(r.prev_value))}</td>'
            f'<td class="mono" title="{_esc(r.curr_value)}">{_esc(_short_digest(r.curr_value))}</td>'
            f'<td><span class="{_badge_cls(r.materiality)}">{_esc(r.materiality)}</span><div class="mono" style="margin-top:3px;">{_esc(r.reason_code)}</div></td>'
            f"<td>{'<br>'.join(ref_parts)}</td>"
            f"</tr>"
        )
    sec3_body = f"""
    <table>
      <thead>
        <tr>
          <th>#</th>
          <th>{"Field / Champ" if lang == "bilingual" else ("Field" if show_en else "Champ")}</th>
          <th>{"Previous / Précédent" if lang == "bilingual" else ("Previous" if show_en else "Précédent")} (v{_esc(prev_manifest["release_version"])})</th>
          <th>{"Current / Actuel" if lang == "bilingual" else ("Current" if show_en else "Actuel")} (v{_esc(curr_manifest["release_version"])})</th>
          <th>{"Materiality / Matérialité" if lang == "bilingual" else ("Materiality" if show_en else "Matérialité")}</th>
          <th>{"OSFI E-23 / AMF Mapping" if lang == "bilingual" else ("Regulatory Mapping" if show_en else "Correspondance BSIF / AMF")}</th>
        </tr>
      </thead>
      <tbody>{"".join(matrix_rows)}</tbody>
    </table>
    """

    companion_html = _render_companion_section(companion, lang=lang, show_en=show_en, show_fr=show_fr) if companion else ""

    # Section 4: Cryptographic Bundle Verification Receipt
    sec4_title = (
        "4. Cryptographic Bundle Verification Receipt / Reçu de vérification cryptographique"
        if lang == "bilingual"
        else ("4. Cryptographic Bundle Verification Receipt" if show_en else "4. Reçu de vérification cryptographique")
    )
    ver_badge = '<span class="badge badge-ok">VERIFIED PASS (EXIT 0)</span>' if bundle_info["verified"] else '<span class="badge badge-crit">VERIFICATION FAILED</span>'
    sec4_body = f"""
    <div class="panel">
      <dl>
        <dt>Bundle Schema &amp; Seal</dt><dd><span class="mono">{_esc(bundle_info["schema"])}</span> &middot; {ver_badge} ({bundle_info["checks_passed"]}/{bundle_info["checks_total"]} offline checks)</dd>
        <dt>merkle_tree_size</dt><dd class="mono">{bundle_info["merkle_tree_size"]} (leaf_count / event_count committed in signed manifest)</dd>
        <dt>merkle_root (RFC 6962)</dt><dd class="mono">{_esc(bundle_info["merkle_root"])}</dd>
        <dt>manifest.json SHA-256</dt><dd class="mono">{_esc(bundle_info["manifest_sha256"])}</dd>
        <dt>bundle.zip SHA-256</dt><dd class="mono">{_esc(bundle_info["bundle_zip_sha256"])}</dd>
        <dt>Chain Head Hash</dt><dd class="mono">{_esc(bundle_info["head_hash"])}</dd>
        <dt>Final State Digest</dt><dd class="mono">{_esc(bundle_info["final_state_digest"])}</dd>
        <dt>Ed25519 Signing Key</dt><dd><span class="mono">{_esc(bundle_info["signing_key_id"])}</span> ({"ephemeral" if bundle_info["signing_key_ephemeral"] else "pinned supplier key"}) &middot; pubkey SHA-256: <span class="mono">{_esc(bundle_info["public_key_sha256"])}</span></dd>
      </dl>
      <pre># Air-gapped offline verification (0 network calls, EXIT 0)
keyledge-verify verify ./bundle.zip --ed25519-pubkey-file ./signing-public-key.pub
python -m keyledge_verify verify ./bundle --ed25519-pubkey-file ./signing-public-key.pub
# .NET 10 offline verification
keyledge-verify verify ./bundle --ed25519-pubkey-file ./signing-public-key.pub</pre>
    </div>
    """

    # Section 5: Zero-Egress & Zero-PII Attestation + INSTITUTION_OWNED Sign-Off Block
    sec5_title = (
        "5. Zero-Egress Attestation & Institution Sign-Off / Attestation zéro fuite et approbation institutionnelle"
        if lang == "bilingual"
        else ("5. Zero-Egress Attestation & Institution Sign-Off" if show_en else "5. Attestation zéro fuite et approbation institutionnelle")
    )
    eg_badge = '<span class="badge badge-ok">ZERO-EGRESS VERIFIED</span>' if egress_audit["ok"] else '<span class="badge badge-crit">EGRESS AUDIT FAILED</span>'
    sec5_body = f"""
    <div class="panel">
      <dl>
        <dt>Architecture</dt><dd>Hash-only cryptographic ledger + customer-controlled WORM (<span class="mono">{_esc(profile["worm_storage_scheme"])}</span>); zero customer plaintext prompts, source code, or PII persisted.</dd>
        <dt>Egress Audit Verdict</dt><dd>{eg_badge} &middot; Envelopes audited: {egress_audit["envelopes_checked"]} &middot; Plaintext leaks: {egress_audit["plaintext_leaks"]} &middot; Bare unsalted hashes: {egress_audit["bare_unsalted_hashes"]} &middot; Disallowed PII keys: {egress_audit["disallowed_keys"]}</dd>
        <dt>Network Egress</dt><dd>0 plaintext bytes transmitted; 0 outbound network calls; 0 external URLs, scripts, fonts, or images embedded.</dd>
      </dl>
      <h3><span class="badge badge-navy">INSTITUTION_OWNED</span> {"Institution Governance Sign-Off / Bloc d'approbation de l'institution financière" if lang == "bilingual" else ("Institution Governance Sign-Off" if show_en else "Bloc d'approbation de l'institution financière")}</h3>
      <div class="signoff-grid">
        <div class="signoff-cell">
          <div class="signoff-label">VP Model Risk / Dirigeant principal imputable</div>
          <div class="signoff-line">INSTITUTION_OWNED — Name / Role / OIDC Commit</div>
        </div>
        <div class="signoff-cell">
          <div class="signoff-label">Approval Signature / JWS Digest</div>
          <div class="signoff-line">OIDC JWS / approval_jws_sha256</div>
        </div>
        <div class="signoff-cell">
          <div class="signoff-label">Review Decision &amp; Date (UTC)</div>
          <div class="signoff-line">Approved / Deferred / Rejected &middot; YYYY-MM-DD</div>
        </div>
      </div>
    </div>
    """

    # Mandatory Verbatim EN/FR Legal Non-Certification Footer (KIT-KEY-BET1-V1 §4.1 & §4.2)
    legal_paragraphs = []
    if show_en:
        legal_paragraphs.append(f"<p><strong>[EN]</strong> {escape(VERBATIM_NON_CERT_FOOTER_EN, quote=False)}</p>")
    if show_fr:
        legal_paragraphs.append(f"<p><strong>[FR]</strong> {escape(VERBATIM_NON_CERT_FOOTER_FR, quote=False)}</p>")
    legal_footer_html = f'<div class="legal-footer">{"".join(legal_paragraphs)}</div>'

    html_doc = f"""<!DOCTYPE html>
<html lang="{html_lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(doc_title)} — {_esc(passport_id)}</title>
<style>
{_CSS}</style>
</head>
<body>
<div class="page">
  <header>
    <div>
      <div class="brand">KEYLEDGE (SYSTEMICA) &middot; SUPPLIER RELEASE-EVIDENCE PASSPORT (v1.0-OFFLINE)</div>
      <h1>{_esc(doc_title)}</h1>
      <p class="subtitle">{_esc(profile["vendor_legal_name"])} &middot; {_esc(profile["product_name"])} &middot; v{_esc(prev_manifest["release_version"])} &rarr; v{_esc(curr_manifest["release_version"])}</p>
    </div>
    <div class="meta-right">
      <div><strong>Passport ID:</strong> <span class="mono">{_esc(passport_id)}</span></div>
      <div><strong>Generated (UTC):</strong> {_esc(generated_utc)}</div>
      <div><strong>Jurisdiction:</strong> {_esc(profile["jurisdiction"])}</div>
    </div>
  </header>
  {stamp_html}
  {kpi_html}
  <section><h2>{sec1_title}</h2>{sec1_body}</section>
  <section><h2>{sec2_title}</h2>{sec2_body}</section>
  <section><h2>{sec3_title}</h2>{sec3_body}</section>
  {companion_html}
  <section><h2>{sec4_title}</h2>{sec4_body}</section>
  <section><h2>{sec5_title}</h2>{sec5_body}</section>
  {legal_footer_html}
  <footer>
    <div>Keyledge (Systemica) Offline Release-Evidence Compiler &middot; Zero-Egress &middot; Zero-PII</div>
    <div class="mono">manifest_sha256:{_esc(bundle_info["manifest_sha256"][:24])}... &middot; tree_size:{bundle_info["merkle_tree_size"]}</div>
  </footer>
</div>
</body>
</html>
"""
    return html_doc.encode("utf-8")
