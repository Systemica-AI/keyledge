# Keyledge Supplier Release-Evidence GitHub Action (Zero-Egress)

Composite GitHub Action that compiles and self-verifies supplier AI release-change evidence locally inside the runner with zero outbound network calls and zero customer PII.

## Artifacts Emitted

- `bundle/` and `bundle.zip`: Ed25519-signed `keyledge-bundle/1` verified immediately offline by `keyledge-verify`.
- `signing-public-key.pub`: Pinned Ed25519 public key for offline Python and `.NET 10` verification.
- `osfi-e23-amf-register.csv`: Exact 36-column OSFI E-23 Appendix 1 / Quebec AMF change register (UTF-8 LF, RFC 4180).
- `release-change-dossier.html`: Self-contained bilingual EN/FR dossier (zero external URLs, scripts, fonts, or images).
- `release-change-dossier.pdf`: Deterministic multi-page PDF-1.4 bilingual EN/FR dossier.
- `passport-summary.json`: Structured summary receipt (`bundle_sha256`, `readiness_score`, `drift_summary`, `unresolved_conditions`, `verification_status`, `zero_egress_verified`).

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `prev-manifest` | Yes | — | Baseline `keyledge-release-manifest/1` JSON file. |
| `curr-manifest` | Yes | — | Candidate `keyledge-release-manifest/1` JSON file. |
| `vendor-profile` | Yes | — | Zero-PII `keyledge-vendor-profile/1` JSON file. |
| `output-dir` | No | `keyledge-passport-out` | Output directory for all emitted artifacts. |
| `signing-key-path` | No | `""` | Path to supplier Ed25519 signing key (PKCS#8 PEM, raw 32-byte, hex, or base64). |
| `min-readiness-score` | No | `0` | Fail step if deterministic readiness score (`0–100`) is below threshold. |
| `fail-on-unresolved` | No | `false` | Fail step if any `Evidence Condition Unresolved` flag is present. |
| `lang` | No | `bilingual` | Dossier language: `bilingual`, `en`, or `fr`. |
| `package-source` | No | `keyledge-python` | Local source directory or offline `.whl` archive (zero network calls). |

## Outputs

`bundle-path`, `bundle-sha256`, `readiness-score`, `drift-level`, `unresolved-count`, `csv-path`, `html-path`, `pdf-path`, `summary-path`, `verified`.

## Scope Notice

This Action compiles deterministic cryptographic release-change evidence mapped to OSFI Guideline E-23 and Quebec AMF model governance fields. Unresolved gaps are flagged strictly as `Evidence Condition Unresolved` / `Condition de preuve non résolue`. It does not constitute legal certification or regulatory endorsement.
