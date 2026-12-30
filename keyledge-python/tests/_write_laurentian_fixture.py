"""Emit the canonical fictional Laurentian Regional Trust keyledge-bundle/1 fixture in Python (byte-identical to C#)."""
from __future__ import annotations

import base64
from pathlib import Path
import sys

PY_PKG = Path(__file__).resolve().parents[1]
if str(PY_PKG) not in sys.path:
    sys.path.insert(0, str(PY_PKG))

from keyledge_sealer import (  # noqa: E402
    EpochFenceDecision,
    KeyledgeBundleWriter,
    KeyledgeSealer,
    KeyledgeSealerOptions,
    TsaAnchorMetadata,
)
from keyledge_wire import sha256_hex  # noqa: E402

LRT_BLINDING_KEY = b"lrt-fictional-kblind-key-32bytes"
LRT_ED_SEED = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
LRT_TENANT = "tnt_01JRT9FICTIONAL0000000001"
LRT_SEAT_NS = "ns:seat.4724df9b-3f94-4ed3-8bc9-c8700dc55baf"
LRT_KEY_ID = "hsm-ed25519-ca-central-01"


def build_laurentian_fixture() -> dict[str, bytes]:
    def h(tag: str) -> str:
        return "sha256:" + sha256_hex(tag.encode("utf-8"))

    with KeyledgeSealer(
        KeyledgeSealerOptions(
            tenant_id=LRT_TENANT,
            scope_tier="seat",
            ns_id=LRT_SEAT_NS,
            stream_id="agent:claims-fasttrack-agent",
            blinding_key=LRT_BLINDING_KEY,
            dry_run=True,
        )
    ) as sealer:
        p1 = sealer.commit_field("prompt", "template", "equiclaims-v3.4.1")
        p2 = sealer.commit_field("prompt", "template", "equiclaims-v3.4.2")

        sealer.seal_release_attest(
            "rel_equiclaims_r341", "vnd_equiclaims", "prod_equiclaims_ai",
            h("model-equiclaims-341"), p1, h("tools-341"), h("eval-341"), h("sbom-341"),
            ["ca-azure-central", "ca-gcp-montreal"], h("subp-341"), [], ["bsl_laurentian_qc_01"],
            valid_time="2027-03-15T08:00:00Z", tx_time="2027-03-15T08:00:00Z",
        )
        sealer.seal_release_attest(
            "rel_equiclaims_r342", "vnd_equiclaims", "prod_equiclaims_ai",
            h("model-equiclaims-342"), p2, h("tools-341"), h("eval-341"), h("sbom-342"),
            ["ca-azure-central", "ca-gcp-montreal", "us-east-1"], h("subp-342"),
            ["vp_07_equiclaims_r341"], ["bsl_laurentian_qc_01"],
            valid_time="2027-03-17T10:15:00Z", tx_time="2027-03-17T10:15:00Z",
        )

        worm_ref = {
            "ciphertext_sha256": h("lrt-worm-blob-2027-w11"),
            "dek_key_id": "kms://lrt-prod-kv/keyledge-dek-2027-03-18-matter-88412",
            "object_uri_commit": sealer.commit_field("worm", "object_uri", "azblob://lrt-17a4-worm-ca/matter-88412"),
            "storage_scheme": "azure-blob-immutable",
        }

        sealer.seal_assert(
            "blf_01JEX6Z0A1B2C3D4E5F6G7H8J9", "Client-88412", "bank_account", "LRT-ACCT-1001", "src_core_master",
            valid_time="2027-03-18T14:00:00Z", tx_time="2027-03-18T14:00:00Z", worm_ref=worm_ref,
        )
        sealer.seal_assert(
            "blf_01JEX700K1L2M3N4P5Q6R7S8T9", "Client-88412", "kyc_registry", "VERIFIED", "src_quebec_req",
            valid_time="2027-03-18T14:05:00Z", tx_time="2027-03-18T14:05:00Z",
        )
        sealer.seal_supersede(
            "blf_01JEX701K2L3M4N5P6Q7R8S9T0", "blf_01JEX6Z0A1B2C3D4E5F6G7H8J9", "Client-88412", "bank_account",
            "LRT-SPOOF-9999", "src_66e1d903f4a2b8c7",
            valid_time="2027-03-18T14:15:00Z", tx_time="2027-03-18T14:15:00Z",
        )
        sealer.seal_derive(
            "blf_01JEX702SOLE00000000000001", "CLM-88412", "eft_destination", "LRT-SPOOF-9999",
            ["blf_01JEX701K2L3M4N5P6Q7R8S9T0"], "rule_eft_dest",
            valid_time="2027-03-18T14:16:00Z", tx_time="2027-03-18T14:16:00Z",
        )
        sealer.seal_derive(
            "blf_01JEX705M6N7P8Q9R0S1T2V3W4", "Client-88412", "client_active", True,
            ["blf_01JEX701K2L3M4N5P6Q7R8S9T0"], "rule_active_or",
            valid_time="2027-03-18T14:17:00Z", tx_time="2027-03-18T14:17:00Z",
            alt_premises=[["blf_01JEX700K1L2M3N4P5Q6R7S8T9"]],
        )

        allow_dec = EpochFenceDecision(True, "allow", "ALLOW", "shadow", 42, 42, None, LRT_KEY_ID, False)
        hitl = {
            "approval_jws_sha256": h("lrt-hitl-jws-910ms"),
            "latency_ms": 910,
            "required": True,
            "reviewer_commit": sealer.commit_field("reviewer", "id", "m.tremblay@laurentian.example"),
            "rubber_stamp_flag": True,
        }
        sealer.seal_action(
            "act_01JEX7B1K4M8N2P6Q0R4S8T2V6", "claims-fasttrack-agent", "payment.schedule_eft", "high",
            ["blf_01JEX702SOLE00000000000001"], allow_dec,
            sensitive_fields={"amount_cents": 1240000, "claimant_sin": "914-882-001", "currency": "CAD"},
            human_approval=hitl, worm_ref=worm_ref, model_digest=h("model-equiclaims-341"),
            prompt_digest=p1, policy_bundle_sha256=h("pol-lrt-v4"),
            valid_time="2027-03-18T14:22:09Z", tx_time="2027-03-18T14:22:09Z",
        )
        sealer.seal_action(
            "act_01JEX7B9Z9K1M3P5Q7R9S1T3V5", "claims-fasttrack-agent", "client.ack_wire_change", "medium",
            ["blf_01JEX701K2L3M4N5P6Q7R8S9T0"], allow_dec,
            valid_time="2027-03-18T14:24:11Z", tx_time="2027-03-18T14:24:11Z",
        )
        sealer.seal_action(
            "act_01JEX7C0PRESERVED000000001", "claims-fasttrack-agent", "audit.log_status", "low",
            ["blf_01JEX705M6N7P8Q9R0S1T2V3W4"], allow_dec,
            valid_time="2027-03-18T14:25:00Z", tx_time="2027-03-18T14:25:00Z",
        )
        sealer.seal_retract(
            "src_66e1d903f4a2b8c7", None, "SPOOFED_EXTERNAL_EMAIL_QUARANTINE", 43,
            valid_time="2027-03-20T09:15:00Z", tx_time="2027-03-20T09:15:00Z",
        )
        sealer.seal_crypto_shred(
            "Client-88412", "kms://lrt-prod-kv/keyledge-dek-2027-03-18-matter-88412",
            h("lrt-kms-destruction-attest-88412"), [worm_ref["object_uri_commit"]],
            "QUEBEC_LAW25_ERASURE_REQUEST", "m.tremblay@laurentian.example",
            valid_time="2027-03-20T10:02:11Z", tx_time="2027-03-20T10:02:11Z",
        )

        disclosures = {
            "act_01JEX7B1K4M8N2P6Q0R4S8T2V6": (
                sealer.get_field_commitments("act_01JEX7B1K4M8N2P6Q0R4S8T2V6") or {},
                ["amount_cents"],
            ),
        }
        tsa = TsaAnchorMetadata(
            "https://tsa.laurentian.example/rfc3161",
            base64.b64encode(b"rfc3161-lrt-serial-998120441").decode("ascii"),
            "2027-03-22T00:00:04Z",
        )
        return KeyledgeBundleWriter.build_bundle(
            sealer.sealed_envelopes, LRT_ED_SEED, LRT_KEY_ID, disclosures, tsa
        )


def main() -> int:
    out_dir = Path(sys.argv[1])
    files = build_laurentian_fixture()
    for rel, data in files.items():
        p = out_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
