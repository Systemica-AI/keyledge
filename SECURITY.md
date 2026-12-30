# Security Policy — Keyledge by Systemica

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` | Yes |

## Security Architecture & Zero-Egress Boundary

- **Offline-first execution:** `keyledge-passport`, `keyledge-verify`, `keyledge-mcp`, `keyledge-action`, `Keyledge.Wire`, `Keyledge.Sealer`, `Keyledge.Verifier`, and `Keyledge.Verify.Cli` execute locally with zero outbound network sockets and zero runtime telemetry.
- **Hash-only, zero-PII boundary:** Release manifests and `keyledge-bundle/1` evidence archives store SHA-256 / keyed HMAC-SHA256 commitments and structural metadata only. Plaintext prompts, source code, and customer personal information never leave the caller's environment.
- **Cryptographic primitives:** Pure-stdlib RFC 8785 integer-only JCS canonicalization, RFC 6962 Merkle inclusion proofs, and RFC 8032 Ed25519 signatures (with cross-language byte parity between Python and `.NET 10`).

## Reporting a Vulnerability

Do not open a public issue for security-sensitive reports.

- **Contact:** the **Report a vulnerability** button on this repository's *Security* tab (private), or `info@keyledge.com` with the subject `SECURITY`
- **Include:** Affected package (`keyledge-edge`, `Keyledge.*`, or `keyledge-action`), version, minimal reproduction steps or failing bundle fixture, and impact assessment.
- **Response target:** Acknowledgement within 2 business days; coordinated disclosure after a verified patch is available.
