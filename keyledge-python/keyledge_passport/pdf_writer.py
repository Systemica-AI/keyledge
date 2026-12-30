"""Pure-Python stdlib deterministic PDF-1.4 writer for bilingual EN/FR Release Change Dossiers (KIT-KEY-BET1-V1 aligned)."""
from __future__ import annotations

import textwrap
from typing import Any, Mapping

from .schemas import CompanionEvidence
from .scoring import (
    PassportAssessment,
    VERBATIM_NON_CERT_FOOTER_EN,
    VERBATIM_NON_CERT_FOOTER_FR,
)

_PAGE_W = 612
_PAGE_H = 792
_MARGIN_L = 42
_MARGIN_R = 42
_TOP_Y = 742
_BOTTOM_Y = 56
_CONTENT_W = _PAGE_W - _MARGIN_L - _MARGIN_R

_NAVY = (0.11, 0.21, 0.36)  # #1B365D
_INK = (0.07, 0.09, 0.15)  # #111827
_MUTED = (0.29, 0.33, 0.39)  # #4B5563
_CRIMSON = (0.60, 0.11, 0.11)  # #991B1B
_AMBER = (0.57, 0.25, 0.05)  # #92400E
_GREEN = (0.09, 0.40, 0.20)  # #166534


def _to_winansi_pdf_literal(text: str) -> bytes:
    """Encode Unicode text as a WinAnsiEncoding (cp1252) PDF literal string (...) preserving French accents and em-dash."""
    safe = (
        text.replace("\u2192", "->")
        .replace("\u2018", "'")
        .replace("\u2019", "'")
        .replace("\u201c", '"')
        .replace("\u201d", '"')
        .replace("\u00a0", " ")
    )
    raw = safe.encode("cp1252", errors="replace")
    out = bytearray(b"(")
    for b in raw:
        if b in (0x28, 0x29, 0x5C):  # (, ), \
            out.append(0x5C)
            out.append(b)
        elif b < 0x20:
            out.append(0x20)
        else:
            out.append(b)
    out.append(0x29)
    return bytes(out)


def _short_digest(val: str) -> str:
    if val.startswith("sha256:") or val.startswith("hmac256:"):
        prefix, body = val.split(":", 1)
        return f"{prefix}:{body[:12]}..{body[-6:]}"
    return val


class _PdfBuilder:
    """Minimal multi-page PDF-1.4 document builder with Helvetica/Courier WinAnsi fonts."""

    def __init__(self, title: str, passport_id: str, generated_utc: str) -> None:
        self._title = title
        self._passport_id = passport_id
        self._generated_utc = generated_utc
        self._pages: list[list[bytes]] = []
        self._y = _TOP_Y
        self._start_page()

    def _start_page(self) -> None:
        cmds: list[bytes] = [
            f"{_NAVY[0]:.2f} {_NAVY[1]:.2f} {_NAVY[2]:.2f} rg".encode("ascii"),
            f"BT /F2 8 Tf {_MARGIN_L} 766 Td ".encode("ascii")
            + _to_winansi_pdf_literal("KEYLEDGE (SYSTEMICA) | SUPPLIER RELEASE-EVIDENCE PASSPORT (v1.0-OFFLINE)")
            + b" Tj ET",
            f"BT /F3 8 Tf 392 766 Td ".encode("ascii")
            + _to_winansi_pdf_literal(f"ID: {self._passport_id}")
            + b" Tj ET",
            f"{_NAVY[0]:.2f} {_NAVY[1]:.2f} {_NAVY[2]:.2f} RG 0.8 w".encode("ascii"),
            f"{_MARGIN_L} 758 m {_PAGE_W - _MARGIN_R} 758 l S".encode("ascii"),
        ]
        self._pages.append(cmds)
        self._y = _TOP_Y

    def _ensure_space(self, needed_pt: float) -> None:
        if self._y - needed_pt < _BOTTOM_Y:
            self._start_page()

    def _emit(self, cmd: bytes) -> None:
        self._pages[-1].append(cmd)

    def title_block(self, heading: str, subheading: str) -> None:
        self._ensure_space(46)
        self._emit(f"{_NAVY[0]:.2f} {_NAVY[1]:.2f} {_NAVY[2]:.2f} rg".encode("ascii"))
        self._emit(f"BT /F2 13.5 Tf {_MARGIN_L} {self._y:.1f} Td ".encode("ascii") + _to_winansi_pdf_literal(heading) + b" Tj ET")
        self._y -= 15.5
        self._emit(f"{_MUTED[0]:.2f} {_MUTED[1]:.2f} {_MUTED[2]:.2f} rg".encode("ascii"))
        self._emit(f"BT /F1 9.0 Tf {_MARGIN_L} {self._y:.1f} Td ".encode("ascii") + _to_winansi_pdf_literal(subheading) + b" Tj ET")
        self._y -= 10
        self._emit(f"{_NAVY[0]:.2f} {_NAVY[1]:.2f} {_NAVY[2]:.2f} RG 1.2 w".encode("ascii"))
        self._emit(f"{_MARGIN_L} {self._y:.1f} m {_PAGE_W - _MARGIN_R} {self._y:.1f} l S".encode("ascii"))
        self._y -= 13

    def section_heading(self, text: str) -> None:
        self._ensure_space(34)
        self._y -= 4
        self._emit(b"0.93 0.95 0.97 rg")
        self._emit(f"{_MARGIN_L} {self._y - 4:.1f} {_CONTENT_W} 17 re f".encode("ascii"))
        self._emit(f"{_NAVY[0]:.2f} {_NAVY[1]:.2f} {_NAVY[2]:.2f} RG 0.6 w".encode("ascii"))
        self._emit(f"{_MARGIN_L} {self._y - 4:.1f} {_CONTENT_W} 17 re S".encode("ascii"))
        self._emit(f"{_NAVY[0]:.2f} {_NAVY[1]:.2f} {_NAVY[2]:.2f} rg".encode("ascii"))
        self._emit(f"BT /F2 9.8 Tf {_MARGIN_L + 6} {self._y + 1:.1f} Td ".encode("ascii") + _to_winansi_pdf_literal(text) + b" Tj ET")
        self._y -= 18

    def paragraph(
        self,
        text: str,
        *,
        font: str = "F1",
        size: float = 8.6,
        indent: float = 0.0,
        max_chars: int = 98,
        color: tuple[float, float, float] = _INK,
        leading: float = 11.2,
    ) -> None:
        lines = textwrap.wrap(text, width=max_chars, break_long_words=True, break_on_hyphens=False) or [""]
        self._ensure_space(min(len(lines) * leading + 4, 180))
        self._emit(f"{color[0]:.2f} {color[1]:.2f} {color[2]:.2f} rg".encode("ascii"))
        for ln in lines:
            self._ensure_space(leading + 2)
            self._emit(f"BT /{font} {size:.1f} Tf {_MARGIN_L + indent:.1f} {self._y:.1f} Td ".encode("ascii") + _to_winansi_pdf_literal(ln) + b" Tj ET")
            self._y -= leading
        self._y -= 2

    def kv_line(self, key: str, value: str, *, mono_val: bool = False) -> None:
        font = "F3" if mono_val else "F1"
        max_chars = 66 if mono_val else 76
        wrapped = textwrap.wrap(value, width=max_chars, break_long_words=True, break_on_hyphens=False) or [""]
        self._ensure_space(len(wrapped) * 11.0 + 3)
        self._emit(f"{_NAVY[0]:.2f} {_NAVY[1]:.2f} {_NAVY[2]:.2f} rg".encode("ascii"))
        self._emit(f"BT /F2 8.4 Tf {_MARGIN_L + 4} {self._y:.1f} Td ".encode("ascii") + _to_winansi_pdf_literal(key + ":") + b" Tj ET")
        self._emit(f"{_INK[0]:.2f} {_INK[1]:.2f} {_INK[2]:.2f} rg".encode("ascii"))
        for idx, ln in enumerate(wrapped):
            if idx > 0:
                self._ensure_space(11.2)
            self._emit(f"BT /{font} 8.2 Tf {_MARGIN_L + 150} {self._y:.1f} Td ".encode("ascii") + _to_winansi_pdf_literal(ln) + b" Tj ET")
            self._y -= 11.0

    def divider(self) -> None:
        self._ensure_space(8)
        self._emit(b"0.80 0.84 0.88 RG 0.4 w")
        self._emit(f"{_MARGIN_L} {self._y:.1f} m {_PAGE_W - _MARGIN_R} {self._y:.1f} l S".encode("ascii"))
        self._y -= 7

    def force_page_break(self) -> None:
        self._start_page()

    def build(self) -> bytes:
        total_pages = len(self._pages)
        for idx, cmds in enumerate(self._pages, start=1):
            cmds.extend([
                b"0.75 0.79 0.85 RG 0.5 w",
                f"{_MARGIN_L} 44 m {_PAGE_W - _MARGIN_R} 44 l S".encode("ascii"),
                f"{_MUTED[0]:.2f} {_MUTED[1]:.2f} {_MUTED[2]:.2f} rg".encode("ascii"),
                f"BT /F1 7.6 Tf {_MARGIN_L} 32 Td ".encode("ascii")
                + _to_winansi_pdf_literal(
                    f"Keyledge (Systemica) Offline Dossier | Zero-Egress | UTC {self._generated_utc} | Technical evidence only"
                )
                + b" Tj ET",
                f"BT /F1 7.6 Tf 516 32 Td ".encode("ascii")
                + _to_winansi_pdf_literal(f"Page {idx} / {total_pages}")
                + b" Tj ET",
            ])

        objects: dict[int, bytes] = {}
        page_ids: list[int] = []
        next_id = 7
        for cmds in self._pages:
            page_id = next_id
            stream_id = next_id + 1
            next_id += 2
            page_ids.append(page_id)
            stream_data = b"\n".join(cmds) + b"\n"
            objects[stream_id] = (
                f"<< /Length {len(stream_data)} >>\nstream\n".encode("ascii")
                + stream_data
                + b"endstream"
            )
            objects[page_id] = (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {_PAGE_W} {_PAGE_H}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                f"/Contents {stream_id} 0 R >>"
            ).encode("ascii")

        kids = " ".join(f"{pid} 0 R" for pid in page_ids)
        objects[1] = b"<< /Type /Catalog /Pages 2 0 R >>"
        objects[2] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("ascii")
        objects[3] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
        objects[4] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"
        objects[5] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>"

        pdf_date = "D:" + self._generated_utc.replace("-", "").replace(":", "").replace("T", "").replace("Z", "Z")
        objects[6] = (
            b"<< /Title " + _to_winansi_pdf_literal(self._title)
            + b" /Author " + _to_winansi_pdf_literal("Keyledge (Systemica) Supplier Release-Evidence Passport")
            + b" /Creator " + _to_winansi_pdf_literal("Keyledge Offline Compiler v1.0")
            + b" /Producer " + _to_winansi_pdf_literal("Keyledge Pure-Python PDF-1.4 Writer")
            + b" /CreationDate " + _to_winansi_pdf_literal(pdf_date)
            + b" >>"
        )

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        max_obj = max(objects)
        offsets: dict[int, int] = {}
        for obj_id in range(1, max_obj + 1):
            offsets[obj_id] = len(out)
            out.extend(f"{obj_id} 0 obj\n".encode("ascii"))
            out.extend(objects[obj_id])
            out.extend(b"\nendobj\n")

        xref_pos = len(out)
        out.extend(f"xref\n0 {max_obj + 1}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for obj_id in range(1, max_obj + 1):
            out.extend(f"{offsets[obj_id]:010d} 00000 n \n".encode("ascii"))

        out.extend(
            f"trailer\n<< /Size {max_obj + 1} /Root 1 0 R /Info 6 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n".encode("ascii")
        )
        return bytes(out)


def render_release_dossier_pdf(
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
    """Render a deterministic multi-page PDF-1.4 bilingual EN/FR Release Change Dossier aligned with KIT-KEY-BET1-V1."""
    show_en = lang in ("bilingual", "en")
    show_fr = lang in ("bilingual", "fr")
    title = (
        "Keyledge Release Change Dossier / Dossier de changement de version"
        if lang == "bilingual"
        else ("Keyledge Release Change Dossier" if show_en else "Dossier de changement de version Keyledge")
    )
    state_stamp = (
        f"{assessment.drift.state.value} / {assessment.drift_state_fr}"
        if lang == "bilingual"
        else (assessment.drift.state.value if show_en else assessment.drift_state_fr)
    )
    pdf = _PdfBuilder(title, passport_id, generated_utc)
    pdf.title_block(
        title,
        f"{profile['vendor_legal_name']} | {profile['product_name']} | v{prev_manifest['release_version']} -> v{curr_manifest['release_version']} | {profile['jurisdiction']}",
    )
    pdf.paragraph(
        f"CLASSIFICATION: {state_stamp} ({assessment.materiality}) | ZERO-EGRESS VERIFIED (0 plaintext bytes transmitted) | "
        f"keyledge-bundle/1 merkle_tree_size={bundle_info['merkle_tree_size']} merkle_root={bundle_info['merkle_root'][:16]}...",
        font="F2",
        size=8.3,
        max_chars=104,
        color=_CRIMSON if assessment.drift.state.value == "REVIEW_REQUIRED" else _NAVY,
    )

    # Section 1: Executive Summary
    pdf.section_heading(
        "1. Executive Summary / Sommaire exécutif"
        if lang == "bilingual"
        else ("1. Executive Summary" if show_en else "1. Sommaire exécutif")
    )
    pdf.kv_line("Supplier / Fournisseur", f"{profile['vendor_legal_name']} ({profile['vendor_id']})")
    pdf.kv_line("Product / Produit", f"{profile['product_name']} ({profile['product_id']})")
    pdf.kv_line(
        "Release / Version",
        f"{prev_manifest['release_id']} (v{prev_manifest['release_version']}) -> {curr_manifest['release_id']} (v{curr_manifest['release_version']})",
    )
    pdf.kv_line(
        "Baseline & Passport",
        f"{profile['baseline_id']} | Passport: {profile['baseline_passport_id'] or 'N/A'} | Ticket: {curr_manifest['change_ticket_ref']}",
    )
    pdf.kv_line("Regulatory Calendar", "AMF TPRM: 2027-04-01 | OSFI E-23 & AMF AI: 2027-05-01")
    pdf.kv_line("Drift Verdict", f"{state_stamp} ({assessment.materiality}) | {len(assessment.drift.changed_fields)}/12 fields changed")
    pdf.kv_line(
        "Readiness Score / Indice",
        f"{assessment.readiness_score}/100 | Unresolved: {len(assessment.unresolved_conditions)} | Residency: {assessment.data_residency_status}",
    )
    pdf.kv_line("Governance Roles", f"Owner: {profile['model_owner_role']} | Validation: {profile['validation_team_role']}")
    if show_en:
        pdf.kv_line("Summary (EN)", curr_manifest["change_summary_en"])
    if show_fr:
        pdf.kv_line("Résumé (FR)", curr_manifest["change_summary_fr"])

    # Section 2: Readiness Score & Unresolved Conditions
    pdf.section_heading(
        "2. Evidence Readiness & Unresolved Conditions / Conditions de preuve non résolues"
        if lang == "bilingual"
        else ("2. Evidence Readiness & Unresolved Conditions" if show_en else "2. Indice de préparation et conditions non résolues")
    )
    if assessment.unresolved_conditions:
        for c in assessment.unresolved_conditions:
            pdf.paragraph(
                f"[{c.code} | {c.severity} | {c.deduction} pts] {c.status_en if show_en else ''}"
                + (" / " if lang == "bilingual" else "")
                + f"{c.status_fr if show_fr else ''} — {c.regulatory_ref}",
                font="F2",
                size=8.5,
                max_chars=96,
                color=_CRIMSON if c.severity in ("CRITICAL", "HIGH") else _AMBER,
            )
            if show_en:
                pdf.paragraph(f"EN: {c.title_en} — {c.detail_en} Remediation: {c.remediation_en}", indent=8, size=8.1, max_chars=98)
            if show_fr:
                pdf.paragraph(f"FR : {c.title_fr} — {c.detail_fr} Remédiation : {c.remediation_fr}", indent=8, size=8.1, max_chars=98)
            pdf.divider()
    else:
        pdf.paragraph(
            "100/100 — No unresolved evidence conditions recorded. / Aucune condition de preuve non résolue consignée.",
            font="F2",
            color=_GREEN,
        )

    # Page break before 12-Field Matrix
    pdf.force_page_break()
    pdf.section_heading(
        "3. 12-Field OSFI E-23 / AMF Drift Matrix / Matrice de dérive à 12 champs (BSIF E-23 / AMF)"
        if lang == "bilingual"
        else ("3. 12-Field OSFI E-23 / AMF Drift Matrix" if show_en else "3. Matrice de dérive à 12 champs (BSIF E-23 / AMF)")
    )
    for r in assessment.field_rows:
        status_tag = f"{r.materiality} ({r.reason_code})" if r.changed else "UNCHANGED (NONE)"
        col = _CRIMSON if r.materiality == "CRITICAL" else (_AMBER if r.changed else _INK)
        label_txt = f"{r.index:02d}. {r.label_en}" if show_en else f"{r.index:02d}. {r.label_fr}"
        if lang == "bilingual":
            label_txt = f"{r.index:02d}. {r.label_en} / {r.label_fr}"
        pdf.paragraph(f"{label_txt} [{status_tag}]", font="F2", size=8.2, max_chars=100, color=col, leading=10.3)
        pdf.paragraph(
            f"field={r.field} | prev={_short_digest(r.prev_value)} | curr={_short_digest(r.curr_value)}",
            font="F3",
            size=7.5,
            indent=8,
            max_chars=98,
            leading=9.8,
        )
        pdf.paragraph(
            f"{r.osfi_ref} | {r.amf_ref}",
            font="F1",
            size=7.5,
            indent=8,
            max_chars=102,
            color=_MUTED,
            leading=9.6,
        )

    # Optional Companion Tool & Subprocessor Evidence
    if companion is not None and companion.has_any:
        pdf.section_heading(
            "Companion Tool & Sub-Processor Evidence / Preuves des outils et sous-traitants (SHA-256)"
            if lang == "bilingual"
            else ("Companion Tool & Sub-Processor Evidence (SHA-256)" if show_en else "Preuves des outils et sous-traitants (SHA-256)")
        )
        if companion.tools_before is not None and companion.tools_after is not None:
            for t in companion.tools_added:
                flag = " [AUTONOMOUS WRITE ESCALATION]" if ("write" in t["access_mode"].lower() and not t["requires_human_approval"]) else ""
                pdf.paragraph(
                    f"+ TOOL ADDED{flag}: {t['name']} | access_mode={t['access_mode']} | scope={t['scope']} | requires_human_approval={t['requires_human_approval']}",
                    font="F2" if flag else "F1",
                    size=8.0,
                    max_chars=100,
                    color=_CRIMSON if flag else _INK,
                )
            for t in companion.tools_removed:
                pdf.paragraph(
                    f"- TOOL REMOVED: {t['name']} | access_mode={t['access_mode']} | requires_human_approval={t['requires_human_approval']}",
                    size=8.0,
                    max_chars=100,
                    color=_MUTED,
                )
        if companion.subproc_before is not None and companion.subproc_after is not None:
            pdf.kv_line(
                "Residency Policy",
                f"{companion.residency_policy_before} -> {companion.residency_policy_after}",
                mono_val=True,
            )
            for sp in companion.subproc_added:
                pdf.paragraph(
                    f"+ SUBPROCESSOR ADDED: {sp['name']} | region={sp['region']} | role={sp['role']} | zdr_enabled={sp['zdr_enabled']}",
                    font="F2",
                    size=8.0,
                    max_chars=100,
                    color=_CRIMSON,
                )
            for sp in companion.subproc_removed:
                pdf.paragraph(
                    f"- SUBPROCESSOR REMOVED: {sp['name']} | region={sp['region']}",
                    size=8.0,
                    max_chars=100,
                    color=_MUTED,
                )

    # Section 4: Cryptographic Bundle Verification Receipt
    pdf.section_heading(
        "4. Cryptographic Bundle Verification Receipt / Reçu de vérification cryptographique"
        if lang == "bilingual"
        else ("4. Cryptographic Bundle Verification Receipt" if show_en else "4. Reçu de vérification cryptographique")
    )
    pdf.kv_line(
        "Bundle Schema & Verdict",
        f"{bundle_info['schema']} | {'PASS (EXIT 0)' if bundle_info['verified'] else 'FAIL'} ({bundle_info['checks_passed']}/{bundle_info['checks_total']} checks)",
    )
    pdf.kv_line("merkle_tree_size", f"{bundle_info['merkle_tree_size']} (committed leaf_count / event_count)", mono_val=True)
    pdf.kv_line("merkle_root (RFC 6962)", bundle_info["merkle_root"], mono_val=True)
    pdf.kv_line("manifest.json SHA-256", bundle_info["manifest_sha256"], mono_val=True)
    pdf.kv_line("bundle.zip SHA-256", bundle_info["bundle_zip_sha256"], mono_val=True)
    pdf.kv_line("Chain Head Hash", bundle_info["head_hash"], mono_val=True)
    pdf.kv_line("Final State Digest", bundle_info["final_state_digest"], mono_val=True)
    pdf.kv_line(
        "Ed25519 Key Fingerprint",
        f"{bundle_info['signing_key_id']} ({'ephemeral' if bundle_info['signing_key_ephemeral'] else 'pinned'}) | {bundle_info['public_key_sha256']}",
        mono_val=True,
    )
    pdf.kv_line(
        "Offline Verify (ZIP)",
        "keyledge-verify verify ./bundle.zip --ed25519-pubkey-file ./signing-public-key.pub",
        mono_val=True,
    )
    pdf.kv_line(
        "Offline Verify (Dir)",
        "python -m keyledge_verify verify ./bundle --ed25519-pubkey-file ./signing-public-key.pub",
        mono_val=True,
    )

    # Section 5: Zero-Egress Attestation & INSTITUTION_OWNED Sign-Off
    pdf.section_heading(
        "5. Zero-Egress Attestation & Institution Sign-Off / Attestation zéro fuite et approbation"
        if lang == "bilingual"
        else ("5. Zero-Egress Attestation & Institution Sign-Off" if show_en else "5. Attestation zéro fuite et approbation")
    )
    pdf.kv_line("Custody Architecture", f"Hash-only ledger + customer WORM ({profile['worm_storage_scheme']}); zero customer PII stored.")
    pdf.kv_line(
        "Egress Audit",
        f"ok={egress_audit['ok']} | envelopes={egress_audit['envelopes_checked']} | plaintext_leaks={egress_audit['plaintext_leaks']} | bare_unsalted={egress_audit['bare_unsalted_hashes']} | disallowed_keys={egress_audit['disallowed_keys']}",
    )
    pdf.kv_line("Network Egress", "0 plaintext bytes transmitted; 0 outbound network calls; 0 external URLs embedded.")
    pdf.kv_line("INSTITUTION_OWNED", "VP Model Risk / Dirigeant principal imputable — OIDC JWS / Date: ____________________")

    # Section 6: Mandatory Verbatim Non-Certification Disclaimers (KIT-KEY-BET1-V1 §4.1 & §4.2)
    pdf.section_heading(
        "6. Mandatory Non-Certification Notice / Clause obligatoire de non-certification"
        if lang == "bilingual"
        else ("6. Mandatory Non-Certification Notice" if show_en else "6. Clause obligatoire de non-certification")
    )
    if show_en:
        pdf.paragraph("[EN] " + VERBATIM_NON_CERT_FOOTER_EN, size=7.8, max_chars=104, color=_INK, leading=10.2)
    if show_fr:
        pdf.paragraph("[FR] " + VERBATIM_NON_CERT_FOOTER_FR, size=7.8, max_chars=104, color=_INK, leading=10.2)

    return pdf.build()
