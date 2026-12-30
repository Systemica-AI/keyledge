"""KEYSTONE AT-01/02/09/10 + FORGE M-UPG-4 (memantics-migration-attest/1) acceptance tests in Python."""
from __future__ import annotations

import base64
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

PY_PKG = Path(__file__).resolve().parents[1]
REPO_ROOT = PY_PKG.parent
if str(PY_PKG) not in sys.path:
    sys.path.insert(0, str(PY_PKG))
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from _write_laurentian_fixture import LRT_ED_SEED, LRT_KEY_ID, build_laurentian_fixture  # noqa: E402
from keyledge_sealer import ReleaseDriftState, classify_release_drift  # noqa: E402
from keyledge_verify import (  # noqa: E402
    MIGRATION_ATTEST_SCHEMA_V1,
    sign_migration_attest,
    verify_bundle,
    verify_migration_attest,
)
from keyledge_verify.cli import run as cli_run  # noqa: E402
from keyledge_wire import (  # noqa: E402
    canonical_json,
    canonical_json_str,
    parse_json,
    public_key_from_seed,
    receipt_filename,
    sha256_hex,
    sign as ed25519_sign,
)

CS_CLI_DLL = REPO_ROOT / "keyledge-dotnet/src/Keyledge.Verify.Cli/bin/Release/net10.0/keyledge-verify.dll"


def test_laurentian_fixture_verifies_and_catches_9_of_9_tamper_mutations() -> None:
    files = build_laurentian_fixture()
    pub = public_key_from_seed(LRT_ED_SEED)

    rep = verify_bundle(files, ed25519_public_key=pub)
    assert rep.ok, rep.first_divergence
    assert rep.events is not None and len(rep.events) == 12

    retract_file = receipt_filename("src_66e1d903f4a2b8c7")
    retract_rec = parse_json(files[retract_file])
    assert retract_rec["derived_beliefs_withdrawn_sole_support_count"] == 1
    assert retract_rec["derived_beliefs_preserved_independent_support"] == ["blf_01JEX705M6N7P8Q9R0S1T2V3W4"]
    assert len(retract_rec["affected_actions"]) == 3
    assert sum(1 for a in retract_rec["affected_actions"] if not a["still_justified"]) == 2
    assert sum(1 for a in retract_rec["affected_actions"] if a["still_justified"]) == 1

    shred_file = receipt_filename("shred-kms://lrt-prod-kv/keyledge-dek-2027-03-18-matter-88412")
    shred_rec = parse_json(files[shred_file])
    assert shred_rec["ledger_tree_mutated"] is False

    # Cross-verify Python-built Laurentian fixture via C# keyledge-verify CLI
    if CS_CLI_DLL.is_file():
        with tempfile.TemporaryDirectory(prefix="kl-lrt-py-") as td:
            bdir = Path(td) / "bundle"
            for rel, data in files.items():
                p = bdir / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)
            pub_path = Path(td) / "pub.bin"
            pub_path.write_bytes(pub)
            cp = subprocess.run(
                ["dotnet", str(CS_CLI_DLL), "verify", str(bdir), "--ed25519-pubkey-file", str(pub_path)],
                capture_output=True, text=True, timeout=30, check=False,
            )
            assert cp.returncode == 0, cp.stdout + cp.stderr

    # 9/9 Tamper Mutation Catches!
    lines = [ln for ln in files["events.jsonl"].decode("utf-8").split("\n") if ln]
    caught = 0

    # 1: modified event
    m1 = dict(files)
    m1["events.jsonl"] = files["events.jsonl"].replace(b"rule_eft_dest", b"rule_eft_hack")
    assert not verify_bundle(m1, ed25519_public_key=pub).ok
    caught += 1

    # 2: deleted event
    m2 = dict(files)
    m2["events.jsonl"] = ("\n".join(ln for i, ln in enumerate(lines) if i != 5) + "\n").encode("utf-8")
    assert not verify_bundle(m2, ed25519_public_key=pub).ok
    caught += 1

    # 3: reordered events
    swapped = list(lines)
    swapped[2], swapped[3] = swapped[3], swapped[2]
    m3 = dict(files)
    m3["events.jsonl"] = ("\n".join(swapped) + "\n").encode("utf-8")
    assert not verify_bundle(m3, ed25519_public_key=pub).ok
    caught += 1

    # 4: forged receipt (omit tainted actions)
    forged_body = {k: v for k, v in retract_rec.items() if k not in ("receipt_hash", "affected_actions")}
    forged_body["affected_actions"] = []
    forged_rec = dict(forged_body, receipt_hash=sha256_hex(canonical_json(forged_body)))
    forged_bytes = (canonical_json_str(forged_rec) + "\n").encode("utf-8")
    m4 = dict(files)
    m4[retract_file] = forged_bytes
    assert not verify_bundle(m4, ed25519_public_key=pub).ok
    caught += 1

    # 5: forged receipt WITH rehashed manifest.files + receipts[] + re-signed Ed25519!
    m5 = dict(files)
    m5[retract_file] = forged_bytes
    man = parse_json(files["manifest.json"])
    man_body = {k: v for k, v in man.items() if k != "signatures"}
    man_body["files"] = dict(man_body["files"])
    man_body["files"][retract_file] = sha256_hex(forged_bytes)
    man_body["receipts"] = [
        dict(r, receipt_hash=forged_rec["receipt_hash"]) if r["file"] == retract_file else r
        for r in man_body["receipts"]
    ]
    sig = ed25519_sign(LRT_ED_SEED, b"keyledge:bundle:v1:" + canonical_json(man_body))
    man_signed = dict(
        man_body,
        signatures=[{
            "cert_chain_pem": [],
            "key_id": LRT_KEY_ID,
            "public_key_b64": base64.b64encode(pub).decode("ascii"),
            "scheme": "Ed25519",
            "signature_b64": base64.b64encode(sig).decode("ascii"),
        }],
    )
    m5["manifest.json"] = (canonical_json_str(man_signed) + "\n").encode("utf-8")
    r5 = verify_bundle(m5, ed25519_public_key=pub)
    assert not r5.ok and r5.first_divergence is not None and r5.first_divergence.kind == "ForgedReceipt"
    caught += 1

    # 6: crypto_shred receipt ledger_tree_mutated -> True
    bad_shred = {k: v for k, v in shred_rec.items() if k != "receipt_hash"}
    bad_shred["ledger_tree_mutated"] = True
    bad_shred["receipt_hash"] = sha256_hex(canonical_json(bad_shred))
    m6 = dict(files)
    m6[shred_file] = (canonical_json_str(bad_shred) + "\n").encode("utf-8")
    assert not verify_bundle(m6, ed25519_public_key=pub).ok
    caught += 1

    # 7: tampered selective field proof
    fp_key = "field-proofs/act_01JEX7B1K4M8N2P6Q0R4S8T2V6.json"
    m7 = dict(files)
    m7[fp_key] = files[fp_key].replace(b"amount_cents", b"amount_tampr")
    assert not verify_bundle(m7, ed25519_public_key=pub).ok
    caught += 1

    # 8: wrong pinned Ed25519 public key
    wrong_pub = bytes([pub[0] ^ 1]) + pub[1:]
    r8 = verify_bundle(files, ed25519_public_key=wrong_pub)
    assert not r8.ok and r8.first_divergence is not None and r8.first_divergence.kind == "SignatureInvalid"
    caught += 1

    # 9: tampered RFC 3161 TSA anchor + path traversal
    m9 = dict(files)
    m9["manifest.json"] = files["manifest.json"].replace(b"https://tsa.laurentian.example/rfc3161", b"")
    assert not verify_bundle(m9, ed25519_public_key=pub).ok
    m9_path = dict(files)
    m9_path["manifest.json"] = files["manifest.json"].replace(fp_key.encode("ascii"), b"../escape.json")
    assert not verify_bundle(m9_path, ed25519_public_key=pub).ok
    caught += 1

    assert caught == 9


def test_at09_release_attest_4_state_drift_classification() -> None:
    def h(tag: str) -> str:
        return "sha256:" + sha256_hex(tag.encode("utf-8"))

    def rel(rid: str, m: str, p: str, t: str, e: str, s: str, regs: list[str], subp: str, inv: list[str], aff: list[str]) -> dict:
        return {
            "affected_baseline_ids": aff,
            "eval_report_sha256": h(e),
            "invalidates_passports": inv,
            "model_digest": h(m),
            "processing_regions": regs,
            "product_id": "prod_equiclaims_ai",
            "prompt_digest": h(p),
            "release_id": rid,
            "sbom_cyclonedx_sha256": h(s),
            "subprocessor_manifest_sha256": h(subp),
            "tool_manifest_sha256": h(t),
            "vendor_id": "vnd_equiclaims",
        }

    r108 = rel("r_108", "m1", "p1", "t1", "e1", "s1", ["ca-azure-central"], "sub1", [], ["bsl_bank_ca_01"])
    r109_meta = rel("r_109_meta", "m1", "p1", "t1", "e1", "s2", ["ca-azure-central"], "sub1", [], ["bsl_other_99"])
    r109_prompt = rel("r_109_prompt", "m1", "p2", "t1", "e2", "s1", ["ca-azure-central"], "sub1", [], ["bsl_bank_ca_01"])
    r109_major = rel("r_109_major", "m2", "p2", "t2", "e2", "s2", ["ca-azure-central", "us-east-1"], "sub2", ["vp_07"], ["bsl_bank_ca_01"])

    assert classify_release_drift(r108, r109_meta, "bsl_bank_ca_01").state == ReleaseDriftState.CHANGE_OBSERVED
    assert classify_release_drift(r108, r109_prompt, "bsl_bank_ca_01").state == ReleaseDriftState.REQUIREMENT_AFFECTED
    c3 = classify_release_drift(r108, r109_major, "bsl_bank_ca_01", baseline_passport_id="vp_07")
    assert c3.state == ReleaseDriftState.REVIEW_REQUIRED
    assert "MODEL_DIGEST_CHANGED" in c3.reasons and "PROCESSING_REGIONS_CHANGED" in c3.reasons
    assert classify_release_drift(r108, r108, "bsl_bank_ca_01").state == ReleaseDriftState.ACCEPTED
    assert classify_release_drift(r108, r109_major, "bsl_bank_ca_01", human_approval_accepted=True, approval_jws_sha256=h("cro-ok")).state == ReleaseDriftState.ACCEPTED


def test_at01_verify_egress_dry_run_cli_and_negative_leak_catch() -> None:
    so, se = io.StringIO(), io.StringIO()
    assert cli_run(["verify-egress", "--dry-run", "--turns", "250"], so, se) == 0
    doc = json.loads(so.getvalue())
    assert doc["ok"] is True
    assert doc["envelopes_checked"] == 500
    assert doc["sentinels_checked"] == 1000
    assert doc["plaintext_leaks"] == 0 and doc["bare_unsalted_hashes"] == 0 and doc["disallowed_keys"] == 0

    with tempfile.TemporaryDirectory(prefix="kl-egress-py-") as td:
        bad = Path(td) / "bad.jsonl"
        bad.write_text('{"payload":{"raw_prompt":"SIN 914-882-001","subject_commit":"sha256:' + "a" * 64 + '"}}\n', encoding="utf-8")
        so2, se2 = io.StringIO(), io.StringIO()
        assert cli_run(["verify-egress", "--dry-run", "--input", str(bad), "--sentinel", "914-882-001"], so2, se2) == 1
        bad_doc = json.loads(so2.getvalue())
        assert bad_doc["ok"] is False and bad_doc["plaintext_leaks"] > 0 and bad_doc["bare_unsalted_hashes"] > 0 and bad_doc["disallowed_keys"] > 0


def test_m_upg_4_migration_attest_v1_cross_language_csharp_and_python() -> None:
    pub = public_key_from_seed(LRT_ED_SEED)
    state_digest = sha256_hex(b"final-state-48211908")
    unsigned = {
        "canary_resurrections": 0,
        "head_tx_seq": 48211908,
        "key_id": LRT_KEY_ID,
        "org_comms_checkpoints_matched": True,
        "schema": MIGRATION_ATTEST_SCHEMA_V1,
        "source_final_state_digest": state_digest,
        "source_manifest_sha256": sha256_hex(b"src-manifest"),
        "target_final_state_digest": state_digest,
        "target_manifest_sha256": sha256_hex(b"tgt-manifest"),
        "w2_cuts_checked": 64,
        "w2_divergences": 0,
    }
    signed = sign_migration_attest(unsigned, LRT_ED_SEED)
    valid_bytes = (canonical_json_str(signed) + "\n").encode("utf-8")

    assert verify_migration_attest(valid_bytes, pub).ok is True
    assert verify_migration_attest(valid_bytes, None).ok is False

    bad_canary = (canonical_json_str(sign_migration_attest(dict(unsigned, canary_resurrections=1), LRT_ED_SEED)) + "\n").encode("utf-8")
    bad_w2 = (canonical_json_str(sign_migration_attest(dict(unsigned, w2_divergences=1), LRT_ED_SEED)) + "\n").encode("utf-8")
    bad_ckpt = (canonical_json_str(sign_migration_attest(dict(unsigned, org_comms_checkpoints_matched=False), LRT_ED_SEED)) + "\n").encode("utf-8")
    bad_dig = (canonical_json_str(sign_migration_attest(dict(unsigned, target_final_state_digest=sha256_hex(b"drifted")), LRT_ED_SEED)) + "\n").encode("utf-8")
    bad_sig = valid_bytes.replace(b'"w2_cuts_checked":64', b'"w2_cuts_checked":65')

    for b in (bad_canary, bad_w2, bad_ckpt, bad_dig, bad_sig):
        assert verify_migration_attest(b, pub).ok is False

    with tempfile.TemporaryDirectory(prefix="kl-ma-py-") as td:
        pub_path = Path(td) / "pub.bin"
        ok_path = Path(td) / "migration_attest.json"
        bad_path = Path(td) / "bad_canary.json"
        pub_path.write_bytes(pub)
        ok_path.write_bytes(valid_bytes)
        bad_path.write_bytes(bad_canary)

        so, se = io.StringIO(), io.StringIO()
        assert cli_run(["verify-migration-attest", str(ok_path), "--ed25519-pubkey-file", str(pub_path)], so, se) == 0
        assert cli_run(["verify-migration-attest", str(bad_path), "--ed25519-pubkey-file", str(pub_path)], so, se) == 1
        if CS_CLI_DLL.is_file():
            cp_ok = subprocess.run(["dotnet", str(CS_CLI_DLL), "verify-migration-attest", str(ok_path), "--ed25519-pubkey-file", str(pub_path)], capture_output=True, text=True, timeout=30, check=False)
            assert cp_ok.returncode == 0, cp_ok.stdout + cp_ok.stderr
            cp_bad = subprocess.run(["dotnet", str(CS_CLI_DLL), "verify-migration-attest", str(bad_path), "--ed25519-pubkey-file", str(pub_path)], capture_output=True, text=True, timeout=30, check=False)
            assert cp_bad.returncode == 1, cp_bad.stdout + cp_bad.stderr


def test_pub03_embedded_migration_attest_in_bundle_dir_zip_and_memory() -> None:
    """PUB-03 regression: embedded migration_attest.json must be verified via _read_file across memory, dir, and zip."""
    pub = public_key_from_seed(LRT_ED_SEED)
    base_files = build_laurentian_fixture()
    base_man = parse_json(base_files["manifest.json"])

    unsigned_ma = {
        "canary_resurrections": 0,
        "head_tx_seq": 11,
        "key_id": LRT_KEY_ID,
        "org_comms_checkpoints_matched": True,
        "schema": MIGRATION_ATTEST_SCHEMA_V1,
        "source_final_state_digest": base_man["final_state_digest"],
        "source_manifest_sha256": sha256_hex(base_files["manifest.json"]),
        "target_final_state_digest": base_man["final_state_digest"],
        "target_manifest_sha256": sha256_hex(b"target-manifest-placeholder"),
        "w2_cuts_checked": 16,
        "w2_divergences": 0,
    }
    ma_bytes = (canonical_json_str(sign_migration_attest(unsigned_ma, LRT_ED_SEED)) + "\n").encode("utf-8")

    def _embed_and_resign(attest_bytes: bytes) -> dict[str, bytes]:
        out = dict(base_files)
        out["migration_attest.json"] = attest_bytes
        man_body = {k: v for k, v in base_man.items() if k != "signatures"}
        man_body["files"] = dict(sorted({**man_body["files"], "migration_attest.json": sha256_hex(attest_bytes)}.items()))
        sig = ed25519_sign(LRT_ED_SEED, b"keyledge:bundle:v1:" + canonical_json(man_body))
        man_signed = dict(
            man_body,
            signatures=[{
                "cert_chain_pem": [],
                "key_id": LRT_KEY_ID,
                "public_key_b64": base64.b64encode(pub).decode("ascii"),
                "scheme": "Ed25519",
                "signature_b64": base64.b64encode(sig).decode("ascii"),
            }],
        )
        out["manifest.json"] = (canonical_json_str(man_signed) + "\n").encode("utf-8")
        return out

    embedded_ok = _embed_and_resign(ma_bytes)
    rep_mem = verify_bundle(embedded_ok, ed25519_public_key=pub)
    assert rep_mem.ok, rep_mem.first_divergence
    assert any(c.name == "migration_attest signature" and c.ok for c in rep_mem.checks)
    # Fail closed if pinned pubkey omitted when migration_attest.json is embedded
    assert verify_bundle(embedded_ok, ed25519_public_key=None).ok is False

    # Tampered embedded migration_attest (canary_resurrections=1, re-signed bundle!) must FAIL
    bad_ma_bytes = (canonical_json_str(sign_migration_attest(dict(unsigned_ma, canary_resurrections=1), LRT_ED_SEED)) + "\n").encode("utf-8")
    embedded_bad = _embed_and_resign(bad_ma_bytes)
    rep_bad = verify_bundle(embedded_bad, ed25519_public_key=pub)
    assert not rep_bad.ok and rep_bad.first_divergence is not None and rep_bad.first_divergence.name == "migration_attest canary_resurrections"

    # Verify on-disk directory, on-disk .zip archive, CLI, and C# CLI cross-verify
    with tempfile.TemporaryDirectory(prefix="kl-pub03-") as td:
        bdir = Path(td) / "bundle"
        for rel, data in embedded_ok.items():
            p = bdir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        zpath = Path(td) / "bundle.zip"
        with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for rel, data in sorted(embedded_ok.items()):
                zf.writestr(rel, data)
        pub_path = Path(td) / "pub.bin"
        pub_path.write_bytes(pub)

        assert verify_bundle(bdir, ed25519_public_key=pub).ok is True
        assert verify_bundle(zpath, ed25519_public_key=pub).ok is True

        so, se = io.StringIO(), io.StringIO()
        assert cli_run(["verify", str(bdir), "--ed25519-pubkey-file", str(pub_path)], so, se) == 0
        assert cli_run(["verify", str(zpath), "--ed25519-pubkey-file", str(pub_path)], so, se) == 0

        if CS_CLI_DLL.is_file():
            cp = subprocess.run(
                ["dotnet", str(CS_CLI_DLL), "verify", str(bdir), "--ed25519-pubkey-file", str(pub_path)],
                capture_output=True, text=True, timeout=30, check=False,
            )
            assert cp.returncode == 0, cp.stdout + cp.stderr


def test_extended_12_field_release_drift_classification() -> None:
    def h(tag: str) -> str:
        return "sha256:" + sha256_hex(tag.encode("utf-8"))

    base = {
        "affected_baseline_ids": ["bsl_bank_ca_01"],
        "eval_report_sha256": h("eval-1"),
        "guardrail_policy_sha256": h("guard-1"),
        "human_oversight_policy_sha256": h("hitl-1"),
        "inference_runtime_digest": h("rt-1"),
        "invalidates_passports": [],
        "model_digest": h("model-1"),
        "processing_regions": ["ca-azure-central"],
        "product_id": "prod_credit_ai",
        "prompt_digest": h("prompt-1"),
        "release_id": "r_1",
        "retrieval_corpus_sha256": h("rag-1"),
        "rollback_posture_sha256": h("rb-1"),
        "sbom_cyclonedx_sha256": h("sbom-1"),
        "subprocessor_manifest_sha256": h("subp-1"),
        "tool_manifest_sha256": h("tools-1"),
        "vendor_id": "vnd_boreal",
    }
    assert classify_release_drift(base, dict(base, release_id="r_1b"), "bsl_bank_ca_01").state == ReleaseDriftState.ACCEPTED

    cand_rt = dict(base, release_id="r_2", inference_runtime_digest=h("rt-2"))
    r_rt = classify_release_drift(base, cand_rt, "bsl_bank_ca_01")
    assert r_rt.state == ReleaseDriftState.REQUIREMENT_AFFECTED
    assert r_rt.reasons == ("BASELINE_INFERENCE_RUNTIME_CHANGED",)

    cand_rag_no_eval = dict(base, release_id="r_3", retrieval_corpus_sha256=h("rag-2"))
    r_rag = classify_release_drift(base, cand_rag_no_eval, "bsl_bank_ca_01")
    assert r_rag.state == ReleaseDriftState.REVIEW_REQUIRED
    assert "RETRIEVAL_CORPUS_DRIFT_WITHOUT_EVAL" in r_rag.reasons

    cand_guard = dict(base, release_id="r_4", guardrail_policy_sha256=h("guard-2"), rollback_posture_sha256=h("rb-2"), human_oversight_policy_sha256=h("hitl-2"))
    r_g = classify_release_drift(base, cand_guard, "bsl_bank_ca_01")
    assert r_g.state == ReleaseDriftState.REVIEW_REQUIRED
    assert set(r_g.reasons) == {"GUARDRAIL_POLICY_CHANGED", "HUMAN_OVERSIGHT_POLICY_CHANGED", "ROLLBACK_POSTURE_CHANGED"}
