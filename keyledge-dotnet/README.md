# Keyledge .NET 10 Edge Sealer, Agent Adapter & Offline Verifier (`Apache-2.0`)

Thin, auditable, AOT-compatible `.NET 10` packages implementing the open-outer Keyledge cryptographic envelope, in-process `EpochFence` revocation evaluation, customer WORM dual-writing, and zero-dependency offline bundle verification.

## Packages

| Project | NuGet Dependencies | Purpose |
|---|---|---|
| `Keyledge.Wire` | `0` | Byte-identical RFC 8785 JCS canonicalization, domain-separated keyed HMAC-SHA256 commitments, RFC 6962 Merkle roots & selective-disclosure proofs, pure RFC 8032 Ed25519 verification, and `keyledge-envelope/1`, `keyledge-epoch-fence/1`, `keyledge-receipt/1`, `keyledge-bundle/1` validators. |
| `Keyledge.Sealer` | `0` | Bounded async ring-buffer sealer (`<= 8 MiB` default), customer WORM AES-256-GCM dual-writer with immediate DEK zeroization, strict `v1.0` custody lock (rejects `keyledge-cmk-vault`), lock-free `EpochFenceEvaluator`, `--dry-run` zero-PII inspection, and `KeyledgeBundleWriter`. |
| `Keyledge.AgentFramework` | `Microsoft.Agents.AI.Abstractions 1.29.0` | `KeyledgeContextProvider : AIContextProvider` using `ProviderSessionState<KeyledgeSessionState>` (zero shared mutable session state) and `KeyledgeFunctionMiddleware` (history-safe refusal without unguarded `Terminate = true`). |
| `Keyledge.Verifier` | `0` (offline-only) | Offline verifier and bitemporal replayer for `keyledge-bundle/1` (Ed25519 + selective field proofs + OR-of-AND retraction receipts + `crypto_shred` `ledger_tree_mutated=false`) and backward-compatible `notary-bundle/1..2`. |
| `Keyledge.Verify.Cli` | `0` (offline-only) | `keyledge-verify verify|replay|explain` CLI (`exit 0` pass, `1` fail, `2` usage error). |

## Build & Test (Offline)

```sh
dotnet build -c Release Keyledge.slnx
dotnet test --no-build -c Release Keyledge.slnx
```
