# Keyledge Python Edge Sealer & Offline Verifier (`Apache-2.0`)

Byte-identical Python counterparts to the Keyledge `.NET 10` open-outer packages.

## Packages

- `keyledge_wire` (`<= 450` SLOC, 100% Python stdlib-only, zero network imports): RFC 8785 integer-only JCS canonicalization, domain-separated keyed HMAC-SHA256 commitments, RFC 6962 Merkle roots and selective-disclosure field proofs, pure RFC 8032 Ed25519 signature verification/signing, and strict `v1.0` schema/custody validators.
- `keyledge_sealer` (`<= 800` SLOC excl. `keyledge_wire`): bounded non-blocking `KeyledgeSealer`, customer WORM + KMS ephemeral DEK AES-256-GCM sealing with immediate DEK zeroization, strict `v1.0` rejection of `keyledge-cmk-vault`, lock-free `EpochFenceEvaluator`, and `KeyledgeBundleWriter`.
- `keyledge_verify` (100% Python stdlib-only, strictly offline CLI `python -m keyledge_verify`): verifies and replays `keyledge-bundle/1` (Ed25519, `keyledge-receipt/1` `retract` & `crypto_shred` with `ledger_tree_mutated=false`, selective `field-proofs/`) and backward-compatible `notary-bundle/1..2` directories or `.zip` archives.
- `keyledge_passport` (100% Python stdlib-only, strictly offline CLI `keyledge-passport` / `python -m keyledge_passport`): compiles deterministic 12-field OSFI E-23 / Quebec AMF drift assessments, `0-100` Evidence Readiness scores, 36-column CSV registers, bilingual EN/FR HTML+PDF Release Change Dossiers, and self-verified signed `keyledge-bundle/1` artifacts.
- `keyledge_mcp` (100% Python stdlib-only local stdio MCP server `keyledge-mcp` / `python -m keyledge_mcp`): exposes `diff_releases`, `verify_bundle`, and `check_zero_egress` over JSON-RPC 2.0 stdio with zero outbound network calls.

## Usage

```sh
python -m keyledge_verify verify BUNDLE [--ed25519-pubkey-file P] [--hmac-key-file K]
python -m keyledge_verify replay BUNDLE --valid-at 2027-02-14T15:15:00Z
python -m keyledge_verify explain BUNDLE

python -m keyledge_passport init --out ./starter
python -m keyledge_passport attest ./starter/r_prev.json --profile ./starter/vendor-profile.json --out ./out-attest
python -m keyledge_passport diff ./starter/r_prev.json ./starter/r_curr.json --profile ./starter/vendor-profile.json --out ./out-diff --lang bilingual --verify-egress-dry-run

python -m keyledge_mcp
```
