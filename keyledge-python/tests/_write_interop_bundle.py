"""Shared deterministic interop bundle builder matching C# InteropLegacyAndGuardsTests 1:1."""
from __future__ import annotations

import base64
from pathlib import Path
import sys

from keyledge_sealer import (
    EpochFenceDecision,
    KeyledgeBundleWriter,
    KeyledgeSealer,
    KeyledgeSealerOptions,
    TsaAnchorMetadata,
)
from keyledge_wire import sha256_hex

INTEROP_BLINDING_KEY = b"keyledge-interop-blinding-key-32"
INTEROP_ED_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
SEAT_NS = "ns:seat.4724df9b-3f94-4ed3-8bc9-c8700dc55baf"


def build_canonical_interop_bundle() -> dict[str, bytes]:
    with KeyledgeSealer(
        KeyledgeSealerOptions(
            tenant_id="tnt_interop_01",
            scope_tier="seat",
            ns_id=SEAT_NS,
            stream_id="agent:credit-underwriter-prod",
            blinding_key=INTEROP_BLINDING_KEY,
            dry_run=True,
        )
    ) as sealer:
        sha_a = "sha256:" + sha256_hex(b"model-v1")
        sha_tool = "sha256:" + sha256_hex(b"tools-v1")
        sha_eval = "sha256:" + sha256_hex(b"eval-v1")
        sha_sbom = "sha256:" + sha256_hex(b"sbom-v1")
        sha_subp = "sha256:" + sha256_hex(b"subp-v1")
        sha_pol = "sha256:" + sha256_hex(b"policy-v1")
        sha_jws = "sha256:" + sha256_hex(b"approval-jws-1")
        sha_kms = "sha256:" + sha256_hex(b"kms-destroy-attest-1")
        prompt_c = sealer.commit_field("prompt", "template", "underwrite-v1")

        # 0: Side-A release_attest (all 12 fields)
        sealer.seal_release_attest(
            "rel_vendor_109", "vnd_01JEX4", "prod_underwriting_copilot", sha_a, prompt_c,
            sha_tool, sha_eval, sha_sbom, ["ca-gcp-montreal", "ca-azure-central"], sha_subp,
            ["psp_01JEX108_prev"], ["bsl_insurer_qc_04", "bsl_bank_ca_01"],
            valid_time="2027-02-14T15:00:00Z", tx_time="2027-02-14T15:00:00Z",
        )

        worm_ref = {
            "ciphertext_sha256": "sha256:" + sha256_hex(b"cipher-blob-1"),
            "dek_key_id": "kms://customer-kv/dek-subj-91a4",
            "object_uri_commit": sealer.commit_field("worm", "object_uri", "worm://customer/turn-1"),
            "storage_scheme": "azure-blob-immutable",
        }

        # 1..6: assert, supersede, release-sourced assert, sole derive, OR-of-AND derive
        sealer.seal_assert("blf_master_1", "Acme Ltd", "bank_account", "ACCT-1111", "src_vendor_master",
                           valid_time="2027-02-14T15:01:00Z", tx_time="2027-02-14T15:01:00Z", worm_ref=worm_ref)
        sealer.seal_assert("blf_registry_1", "Acme Ltd", "tax_status", "VERIFIED", "src_company_registry",
                           valid_time="2027-02-14T15:01:00Z", tx_time="2027-02-14T15:01:00Z")
        sealer.seal_supersede("blf_spoof_2", "blf_master_1", "Acme Ltd", "bank_account", "ACCT-6666", "src_email_0423",
                              valid_time="2027-02-14T15:02:00Z", tx_time="2027-02-14T15:02:00Z")
        sealer.seal_assert("blf_vendor_score", "Acme Ltd", "risk_score", 720, "rel_vendor_109",
                           valid_time="2027-02-14T15:02:00Z", tx_time="2027-02-14T15:02:00Z")
        sealer.seal_derive("blf_pay_sole", "INV-7", "pay_to", "ACCT-6666", ["blf_spoof_2"], "rule_pay_current",
                           valid_time="2027-02-14T15:03:00Z", tx_time="2027-02-14T15:03:00Z")
        sealer.seal_derive("blf_kyc_or", "Acme Ltd", "kyc_cleared", True, ["blf_spoof_2"], "rule_kyc_or",
                           valid_time="2027-02-14T15:03:00Z", tx_time="2027-02-14T15:03:00Z",
                           alt_premises=[["blf_registry_1"]])

        # 7..8: actions
        allow_dec = EpochFenceDecision(True, "allow", "ALLOW", "shadow", 17, 17, None, "hsm-01", False)
        human_approval = {
            "approval_jws_sha256": sha_jws,
            "latency_ms": 842,
            "required": True,
            "reviewer_commit": sealer.commit_field("reviewer", "id", "cro@bank.example"),
            "rubber_stamp_flag": True,
        }
        sealer.seal_action(
            "act_eft_01", "payments-agent", "payment.schedule_eft", "high", ["blf_pay_sole", "blf_vendor_score"], allow_dec,
            sensitive_fields={"invoice_total_cents": 1240000, "sin": "914-882-001", "currency": "CAD"},
            human_approval=human_approval, worm_ref=worm_ref, model_digest=sha_a, prompt_digest=prompt_c,
            policy_bundle_sha256=sha_pol, valid_time="2027-02-14T15:04:00Z", tx_time="2027-02-14T15:04:00Z",
        )
        sealer.seal_action(
            "act_kyc_02", "kyc-agent", "kyc.record", "medium", ["blf_kyc_or"], allow_dec,
            valid_time="2027-02-14T15:04:00Z", tx_time="2027-02-14T15:04:00Z",
        )

        # 9..11: retract src_*, retract Side-A rel_*, crypto_shred
        sealer.seal_retract("src_email_0423", None, "SPOOFED_EXTERNAL_EMAIL_QUARANTINE", 1,
                            valid_time="2027-02-14T15:05:00Z", tx_time="2027-02-14T15:05:00Z")
        sealer.seal_retract("rel_vendor_109", None, "VENDOR_UNAPPROVED_MODEL_UPDATE", 1,
                            valid_time="2027-02-14T15:06:00Z", tx_time="2027-02-14T15:06:00Z")
        sealer.seal_crypto_shred(
            "Acme Ltd", "kms://customer-kv/dek-subj-91a4", sha_kms, [worm_ref["object_uri_commit"]],
            "LAW25_RIGHT_TO_ERASURE", "dpo@bank.example",
            valid_time="2027-02-14T15:07:00Z", tx_time="2027-02-14T15:07:00Z",
        )

        commits = sealer.get_field_commitments("act_eft_01")
        assert commits is not None
        tsa = TsaAnchorMetadata("https://tsa.example/rfc3161", base64.b64encode(b"rfc3161-tst-token").decode("ascii"), "2027-02-14T15:08:00Z")
        return KeyledgeBundleWriter.build_bundle(
            sealer.sealed_envelopes,
            INTEROP_ED_SEED,
            "hsm-ed25519-ca-central-01",
            selective_disclosures={"act_eft_01": (commits, ["invoice_total_cents"])},
            tsa_anchor=tsa,
        )


if __name__ == "__main__":
    out_dir = Path(sys.argv[1])
    files = build_canonical_interop_bundle()
    out_dir.mkdir(parents=True, exist_ok=True)
    for rel, raw in files.items():
        p = out_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(raw)
