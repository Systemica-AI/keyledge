# Keyledge by Systemica

Zero-egress cryptographic release-evidence compiler, offline verifier, composite GitHub Action, and local stdio MCP server (`Apache-2.0`).

Keyledge turns hash-only AI supplier release manifests (`keyledge-release-manifest/1`) into Ed25519-signed `keyledge-bundle/1` archives, deterministic 12-field drift classifications, 36-column OSFI Guideline E-23 (`2027-05-01`) / Quebec AMF TPRM (`2027-04-01`) & AI (`2027-05-01`) CSV registers, and self-contained bilingual (`EN/FR`) HTML + PDF Release Change Dossiers without transmitting customer prompts, source code, or personal information.

## Repository Layout

| Directory | Stack | Runtime Dependencies | Purpose |
|---|---|---|---|
| `keyledge-python/` | Python `>=3.11` | `0` (Python stdlib only; optional `[worm]` extra for AES-256-GCM) | `keyledge-passport`, `keyledge-verify`, `keyledge-mcp`, `keyledge_wire`, `keyledge_sealer` |
| `keyledge-dotnet/` | `.NET 10` (`net10.0`, AOT-compatible) | `0` for `Wire`, `Sealer`, `Verifier`, `Verify.Cli` (`Microsoft.Agents.AI.Abstractions 1.29.0` for `AgentFramework`) | Byte-identical `.NET 10` wire, sealer, agent middleware, offline verifier, and `keyledge-verify` CLI |
| `keyledge-action/` | Composite GitHub Action | `0` (offline runner) | CI step compiling and self-verifying release-change dossiers with zero network egress |

## Quickstart: Python CLI (`keyledge-passport` & `keyledge-verify`)

Install from the built wheel or local source:

```sh
pip install ./artifacts/keyledge_edge-1.0.0-py3-none-any.whl
```

### 1. Initialize Starter Manifests (`init`)

```sh
keyledge-passport init --out ./passport-starter
```

### 2. Attest a Single Baseline Release (`attest`)

```sh
keyledge-passport attest ./passport-starter/r_prev.json \
  --profile ./passport-starter/vendor-profile.json \
  --out ./out-attest
```

### 3. Diff Two Releases & Emit Signed Bundle + Bilingual EN/FR Dossier (`diff`)

```sh
keyledge-passport diff ./passport-starter/r_prev.json ./passport-starter/r_curr.json \
  --profile ./passport-starter/vendor-profile.json \
  --out ./out-diff \
  --lang bilingual \
  --verify-egress-dry-run
```

Emitted files under `./out-diff/`:
- `bundle/` and `bundle.zip`: Ed25519-signed `keyledge-bundle/1` archive.
- `signing-public-key.pub`: Pinned Ed25519 public key for offline verification.
- `osfi-e23-amf-register.csv`: 36-column OSFI E-23 Appendix 1 / Quebec AMF change register (UTF-8 LF, RFC 4180).
- `release-change-dossier.html`: Self-contained bilingual `EN/FR` dossier (`0` external URLs, fonts, or scripts).
- `release-change-dossier.pdf`: Deterministic multi-page PDF-1.4 bilingual `EN/FR` dossier.
- `passport-summary.json`: Structured summary receipt (`bundle_sha256`, `readiness_score`, `drift_summary`, `unresolved_count`, `verification_status`, `zero_egress_verified`).

### 4. Verify Offline (`keyledge-verify`)

Python CLI (`exit 0` pass, `1` verification fail, `2` usage error):

```sh
keyledge-verify verify ./out-diff/bundle --ed25519-pubkey-file ./out-diff/signing-public-key.pub
keyledge-verify replay ./out-diff/bundle --valid-at 2027-02-14T15:15:00Z --ed25519-pubkey-file ./out-diff/signing-public-key.pub
keyledge-verify explain ./out-diff/bundle
```

`.NET 10` CLI (byte-identical cross-language verifier):

```sh
dotnet tool install --global --source ./artifacts --version 1.0.0 Keyledge.Verify.Cli
keyledge-verify verify ./out-diff/bundle --ed25519-pubkey-file ./out-diff/signing-public-key.pub
```

## Composite GitHub Action (`keyledge-action`)

```yaml
name: Keyledge Release-Evidence Passport (Offline CI)

on:
  pull_request:
    paths:
      - "releases/**"
  workflow_dispatch:

permissions:
  contents: read

jobs:
  release-evidence:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Compile and self-verify release evidence dossier (zero egress)
        id: keyledge
        uses: ./keyledge-action
        with:
          prev-manifest: releases/r_prev.json
          curr-manifest: releases/r_curr.json
          vendor-profile: releases/vendor-profile.json
          output-dir: build/keyledge-passport
          min-readiness-score: "70"
          fail-on-unresolved: "false"
          lang: bilingual
          package-source: keyledge-python

      - name: Upload signed bundle and bilingual EN/FR dossier
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: keyledge-release-evidence-${{ steps.keyledge.outputs.bundle-sha256 }}
          path: build/keyledge-passport
          retention-days: 90
```

## Local Stdio MCP Server (`keyledge-mcp`)

`keyledge-mcp` speaks JSON-RPC 2.0 over stdio (`2025-03-26` / `2024-11-05`) with zero network calls and exposes three tools: `diff_releases`, `verify_bundle`, and `check_zero_egress`.

```json
{
  "mcpServers": {
    "keyledge": {
      "command": "keyledge-mcp",
      "args": []
    }
  }
}
```

Or without installing scripts on `PATH`:

```json
{
  "mcpServers": {
    "keyledge": {
      "command": "python3",
      "args": ["-m", "keyledge_mcp"]
    }
  }
}
```

## Build & Test From Source

```sh
# Python test suite (offline, zero network egress)
pytest -q keyledge-python/tests

# .NET 10 build & xUnit test suite
dotnet test -c Release keyledge-dotnet/Keyledge.slnx
```

## License

Copyright 2026 Systemica. Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).

## Mandatory Non-Certification Notice / Clause obligatoire de non-certification

### English

TECHNICAL EVIDENCE ONLY — NOT LEGAL ADVICE, AUDIT OPINION, OR REGULATORY CERTIFICATION. Keyledge (a product of Systemica) generates deterministic technical release-change records, schema-aligned metadata inventories, and cryptographically verifiable offline evidence bundles (keyledge-bundle/1) strictly from hash commitments and manifests supplied by Customer. Systemica does not provide legal, regulatory, compliance, or accounting advice; does not perform an independent financial, SOC 2, or model-risk audit; and does not certify or guarantee compliance with OSFI Guideline E-23, OSFI Guidelines B-10/B-13, Quebec AMF Third-Party Risk Management or AI Guidelines, Quebec Law 25, FINRA rules, or any other statute or supervisory expectation. Model identification, inherent risk ratings, validation adequacy, regulatory notifications, and governance accountability remain exclusively the responsibility of Customer and its regulated institution clients. Keyledge processes zero Customer plaintext prompts, source code, or personal information during local CLI execution. Limitation of liability is strictly capped at fees paid by Customer to Systemica in the preceding twelve (12) months.

### Français

PREUVE TECHNIQUE UNIQUEMENT — NE CONSTITUE PAS UN AVIS JURIDIQUE, UN AUDIT NI UNE CERTIFICATION RÉGLEMENTAIRE. Keyledge (un produit de Systemica) produit de façon déterministe des relevés techniques de changements de version, des inventaires de métadonnées structurés et des trousses de preuve vérifiables hors ligne (keyledge-bundle/1) exclusivement à partir des empreintes cryptographiques et manifestes fournis par le Client. Systemica ne fournit aucun avis juridique, réglementaire ou comptable, n'effectue aucun audit indépendant (ni rapport SOC 2) et ne certifie ni ne garantit la conformité à la ligne directrice E-23 du BSIF (OSFI), aux lignes directrices B-10/B-13 du BSIF, aux lignes directrices de l'Autorité des marchés financiers (AMF) sur la gestion des risques liés aux tiers ou sur l'IA, à la Loi 25 du Québec, aux règles de la FINRA ni à toute autre exigence réglementaire. L'identification des modèles, l'évaluation du risque inhérent, la validation indépendante et la gouvernance demeurent entièrement sous la responsabilité du Client et de ses institutions financières clientes. L'exécution locale de l'outil CLI ne transmet aucun texte en clair, code source ni renseignement personnel hors de l'infrastructure du Client. La responsabilité totale de Systemica est strictement limitée aux frais effectivement payés par le Client à Systemica au cours des douze (12) mois précédents.
