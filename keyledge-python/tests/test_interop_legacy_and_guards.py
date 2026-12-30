"""Cross-language interop, legacy notary-bundle/1..2 fixtures, CLI, stdlib-only & SLOC guards."""
from __future__ import annotations

import ast
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tokenize

PY_PKG = Path(__file__).resolve().parents[1]
REPO_ROOT = PY_PKG.parent
if str(PY_PKG) not in sys.path:
    sys.path.insert(0, str(PY_PKG))
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from _write_interop_bundle import INTEROP_ED_SEED, build_canonical_interop_bundle
from keyledge_verify import as_of, read_key_file, verify_bundle
from keyledge_verify.cli import run as cli_run
from keyledge_wire import (
    GENESIS_HASH,
    LEGACY_BUNDLE_SCHEMA_V1,
    LEGACY_BUNDLE_SCHEMA_V2,
    LEGACY_RECEIPT_SCHEMA_V1,
    canonical_json,
    canonical_json_str,
    chain_hash,
    merkle_root,
    parse_json,
    public_key_from_seed,
    receipt_filename,
    sha256_hex,
)

CS_CLI_DLL = REPO_ROOT / "keyledge-dotnet/src/Keyledge.Verify.Cli/bin/Release/net10.0/keyledge-verify.dll"


def _resolve_legacy_fixtures_dir() -> Path | None:
    env_dir = os.environ.get("KEYLEDGE_LEGACY_FIXTURES_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    for rel in (
        PY_PKG / "tests" / "fixtures" / "legacy",
        REPO_ROOT / "tests" / "fixtures" / "legacy-notary",
    ):
        if rel.is_dir():
            return rel
    return None


def _build_portable_legacy_bundle(schema: str, hmac_key: bytes | None) -> dict[str, bytes]:
    prev = GENESIS_HASH
    events: list[dict] = []

    def add(tx: int, t: str, kind: str, payload: dict) -> None:
        nonlocal prev
        body = {"kind": kind, "payload": payload, "tx": tx, "tx_time": t, "valid_time": t}
        h = chain_hash(prev, body)
        events.append(dict(body, hash=h, prev_hash=prev))
        prev = h

    add(0, "2026-01-10T09:00:00Z", "assert", {"attribute": "acct", "belief_id": "b0", "source": "src_a", "subject": "S1", "value": "A1"})
    add(1, "2026-01-10T09:01:00Z", "derive", {"attribute": "pay", "belief_id": "b1", "premises": ["b0"], "rule": "r1", "subject": "S1", "value": "A1"})
    add(2, "2026-01-10T09:02:00Z", "action", {"action": "pay.send", "action_id": "a0", "actor": "bot", "relied_on": ["b1"]})
    add(3, "2026-01-10T09:03:00Z", "retract", {"effective_from": None, "reason": "spoofed", "source": "src_a"})

    events_bytes = ("\n".join(canonical_json_str(e) for e in events) + "\n").encode("utf-8")
    rec_body = {
        "affected_actions": [{"action": "pay.send", "action_id": "a0", "recorded_before_retraction": True, "tx": 2}],
        "chain_length_at_issue": 4,
        "direct_beliefs": ["b0"],
        "downstream_beliefs": ["b1"],
        "effective_from": None,
        "head_hash_at_issue": events[-1]["hash"],
        "reason": "spoofed",
        "retraction": {"hash": events[3]["hash"], "prev_hash": events[3]["prev_hash"], "tx": 3, "tx_time": events[3]["tx_time"]},
        "schema": LEGACY_RECEIPT_SCHEMA_V1,
        "source": "src_a",
    }
    rec = dict(rec_body, receipt_hash=sha256_hex(canonical_json(rec_body)))
    rec_bytes = (canonical_json_str(rec) + "\n").encode("utf-8")
    rec_file = receipt_filename("src_a") if schema == LEGACY_BUNDLE_SCHEMA_V2 else "receipts/src_a.json"
    st = as_of(events, "2026-01-10T09:03:00Z", "2026-01-10T09:03:00Z")
    files_map = {"events.jsonl": events_bytes, rec_file: rec_bytes}
    manifest: dict = {
        "event_count": len(events),
        "files": {k: sha256_hex(v) for k, v in sorted(files_map.items())},
        "final_state": {"digest": st.digest, "tx": "2026-01-10T09:03:00Z", "valid": "2026-01-10T09:03:00Z"},
        "first_tx_time": events[0]["tx_time"],
        "head_hash": events[-1]["hash"],
        "last_tx_time": events[-1]["tx_time"],
        "merkle_root": merkle_root(e["hash"] for e in events),
        "receipts": [{"file": rec_file, "receipt_hash": rec["receipt_hash"], "source": "src_a"}],
        "schema": schema,
    }
    if hmac_key is not None:
        tag = hmac.new(hmac_key, canonical_json(manifest), hashlib.sha256).hexdigest()
        manifest["signature"] = {"key_id": "demo-hmac-1", "scheme": "HMAC-SHA256", "tag": tag}
    files_map["manifest.json"] = (canonical_json_str(manifest) + "\n").encode("utf-8")
    return files_map


def test_keyledge_bundle_v1_tamper_custody_cli_and_csharp_verify() -> None:
    files = build_canonical_interop_bundle()
    pub = public_key_from_seed(INTEROP_ED_SEED)

    rep = verify_bundle(files, ed25519_public_key=pub)
    assert rep.ok, rep.first_divergence
    assert rep.events is not None and len(rep.events) == 12

    # Verify OR-of-AND closure preserved blf_kyc_or while withdrawing blf_pay_sole
    email_rec = parse_json(files[receipt_filename("src_email_0423")])
    assert email_rec["derived_beliefs_withdrawn_sole_support_count"] == 1
    assert email_rec["derived_beliefs_preserved_independent_support"] == ["blf_kyc_or"]

    # Verify crypto_shred receipt ledger_tree_mutated == False & mutation rejected
    shred_file = receipt_filename("shred-kms://customer-kv/dek-subj-91a4")
    shred_rec = parse_json(files[shred_file])
    assert shred_rec["ledger_tree_mutated"] is False
    bad_shred_body = {k: v for k, v in shred_rec.items() if k != "receipt_hash"}
    bad_shred_body["ledger_tree_mutated"] = True
    bad_shred = dict(bad_shred_body, receipt_hash=sha256_hex(canonical_json_str(bad_shred_body)))
    bad_files = dict(files)
    bad_files[shred_file] = (canonical_json_str(bad_shred) + "\n").encode("utf-8")
    assert verify_bundle(bad_files, ed25519_public_key=pub).ok is False

    # Wrong pinned Ed25519 public key rejected
    wrong_pub = bytes([pub[0] ^ 1]) + pub[1:]
    assert verify_bundle(files, ed25519_public_key=wrong_pub).ok is False

    # CLI verify, replay, explain + C# keyledge-verify CLI verification of Python-written bundle
    with tempfile.TemporaryDirectory(prefix="kl-py-") as td:
        bdir = Path(td) / "bundle"
        for rel, data in files.items():
            p = bdir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        pub_path = Path(td) / "pub.bin"
        pub_path.write_bytes(pub)

        so, se = io.StringIO(), io.StringIO()
        assert cli_run(["verify", str(bdir), "--ed25519-pubkey-file", str(pub_path)], so, se) == 0
        assert cli_run(["replay", str(bdir), "--valid-at", "2027-02-14T15:07:00Z", "--ed25519-pubkey-file", str(pub_path)], so, se) == 0
        assert cli_run(["explain", str(bdir), "--ed25519-pubkey-file", str(pub_path)], so, se) == 0
        assert cli_run(["unknown", str(bdir)], so, se) == 2

        if CS_CLI_DLL.is_file():
            cp = subprocess.run(
                ["dotnet", str(CS_CLI_DLL), "verify", str(bdir), "--ed25519-pubkey-file", str(pub_path)],
                capture_output=True, text=True, timeout=30, check=False,
            )
            assert cp.returncode == 0, cp.stdout + cp.stderr
            cp_rep = subprocess.run(
                ["dotnet", str(CS_CLI_DLL), "replay", str(bdir), "--valid-at", "2027-02-14T15:07:00Z", "--ed25519-pubkey-file", str(pub_path)],
                capture_output=True, text=True, timeout=30, check=False,
            )
            assert cp_rep.returncode == 0, cp_rep.stdout + cp_rep.stderr
            py_rep = as_of(rep.events, "2027-02-14T15:07:00Z", rep.events[-1]["tx_time"])
            assert json.loads(cp_rep.stdout)["digest"] == py_rep.digest

        # Tampered events.jsonl fails both CLI verify and replay
        (bdir / "events.jsonl").write_bytes(files["events.jsonl"].replace(b"rule_pay_current", b"rule_pay_tamperd"))
        assert cli_run(["verify", str(bdir), "--ed25519-pubkey-file", str(pub_path)], so, se) == 1
        assert cli_run(["replay", str(bdir), "--valid-at", "2027-02-14T15:07:00Z"], so, se) == 1


def test_legacy_notary_bundle_v1_and_v2_golden_fixtures() -> None:
    # Always verify portable self-contained notary-bundle/1 and notary-bundle/2 fixtures (clean checkout / CI safe)
    portable_key = b"keyledge-portable-legacy-hmac-32b"
    for schema, key in (
        (LEGACY_BUNDLE_SCHEMA_V1, portable_key),
        (LEGACY_BUNDLE_SCHEMA_V2, portable_key),
        (LEGACY_BUNDLE_SCHEMA_V2, None),
    ):
        bundle = _build_portable_legacy_bundle(schema, key)
        rep = verify_bundle(bundle, legacy_hmac_key=key)
        assert rep.ok, f"portable {schema} failed: {rep.first_divergence}"
        assert rep.events is not None and len(rep.events) == 4
        st_before = as_of(rep.events, "2026-01-10T09:02:00Z", "2026-01-10T09:02:00Z")
        st_after = as_of(rep.events, "2026-01-10T09:03:00Z", "2026-01-10T09:03:00Z")
        assert st_before.holding_belief_count == 2 and st_before.unjustified_action_count == 0
        assert st_after.holding_belief_count == 0 and st_after.unjustified_action_count == 1
        tampered = dict(bundle)
        tampered["events.jsonl"] = bundle["events.jsonl"].replace(b"pay.send", b"pay.hack")
        assert not verify_bundle(tampered, legacy_hmac_key=key).ok
        if key is not None:
            wrong_key = b"keyledge-wrong-legacy-hmac-key32!"
            assert not verify_bundle(bundle, legacy_hmac_key=wrong_key).ok

    # Optional external golden corpus via KEYLEDGE_LEGACY_FIXTURES_DIR or portable relative repo fixture dir
    legacy_dir = _resolve_legacy_fixtures_dir()
    if legacy_dir is None or not legacy_dir.is_dir():
        return
    hmac_key = read_key_file(legacy_dir / "demo-hmac-key.txt")
    pass_fixtures = (
        "supplier-signed", "supplier-unsigned", "legacy-v1-supplier-signed",
        "unicode-edge", "unicode-sources", "probe-u2028", "probe-receipt-name-collision",
        "random-seed-3", "random-seed-11", "random-seed-24",
    )
    fail_fixtures = (
        "legacy-v1-name-collision", "probe-extra-event-field", "probe-noncanonical-line",
        "probe-receipt-type-confusion", "tamper-deleted", "tamper-forged-position",
        "tamper-forged-receipt", "tamper-forged-receipt-rehashed", "tamper-full-rehash",
        "tamper-modified", "tamper-reordered",
    )
    replay_points = 0
    for name in pass_fixtures:
        rep = verify_bundle(legacy_dir / name / "bundle", legacy_hmac_key=hmac_key)
        assert rep.ok, f"{name} failed: {rep.first_divergence}"
        rp = legacy_dir / name / "replays.json"
        if rp.is_file():
            for pt in json.loads(rp.read_text(encoding="utf-8")):
                st = as_of(rep.events or [], pt["valid"], pt["tx"])
                assert st.digest == pt["digest"], f"{name} replay mismatch at {pt}"
                replay_points += 1
    assert replay_points >= 900
    for name in fail_fixtures:
        rep = verify_bundle(legacy_dir / name / "bundle", legacy_hmac_key=hmac_key)
        assert not rep.ok, f"Expected legacy fixture {name} to fail"


def _py_code_sloc(dir_path: Path) -> int:
    total = 0
    for f in sorted(dir_path.glob("*.py")):
        text = f.read_text(encoding="utf-8")
        tree = ast.parse(text)
        doc_lines: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
                first = node.body[0]
                if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                    doc_lines.update(range(first.lineno, (first.end_lineno or first.lineno) + 1))
        code = {
            tok.start[0]
            for tok in tokenize.generate_tokens(io.StringIO(text).readline)
            if tok.type not in (tokenize.COMMENT, tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT, tokenize.ENDMARKER, tokenize.ENCODING)
            and tok.start[0] not in doc_lines
        }
        total += len(code)
    return total


def test_python_sloc_stdlib_only_zero_network_and_zero_forbidden_ip() -> None:
    wire_sloc = _py_code_sloc(PY_PKG / "keyledge_wire")
    sealer_sloc = _py_code_sloc(PY_PKG / "keyledge_sealer")
    assert wire_sloc <= 450, f"keyledge_wire SLOC {wire_sloc} > 450"
    assert sealer_sloc <= 800, f"keyledge_sealer SLOC {sealer_sloc} > 800"

    stdlib_names = set(sys.stdlib_module_names) | {"keyledge_wire", "keyledge_verify"}
    forbidden_net = {"socket", "ssl", "http", "urllib", "ftplib", "smtplib", "asyncio", "httpx", "requests"}
    for pkg in ("keyledge_wire", "keyledge_verify"):
        for f in sorted((PY_PKG / pkg).glob("*.py")):
            tree = ast.parse(f.read_text(encoding="utf-8"), filename=str(f))
            for node in ast.walk(tree):
                mods: list[str] = []
                if isinstance(node, ast.Import):
                    mods = [a.name.split(".")[0] for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    mods = [node.module.split(".")[0]]
                for m in mods:
                    assert m in stdlib_names, f"Non-stdlib import {m!r} in {f.name}"
                    assert m not in forbidden_net, f"Forbidden network import {m!r} in {f.name}"

    forbidden_ip = (
        "mem" + "antics", "sl" + "ean", "affin" + "itics", "synap" + "tics", "syste" + "mica",
        "nx" + "ia", "sof" + "tronics", "gem" + "ina", "cod" + "exa",
        "held-pending-" + "stage-21", "table-" + "038", "cog" + "nee", "light" + "rag",
        "mq " + "v4", "mem" + "derive", "moat " + "v3", "dialogue" + "aware",
    )
    allowed_wire_literal = "mem" + "antics-migration-attest/1"
    scan_files = [
        f for pkg in ("keyledge_wire", "keyledge_sealer", "keyledge_verify")
        for f in sorted((PY_PKG / pkg).glob("*.py"))
    ] + [PY_PKG / "README.md", PY_PKG / "pyproject.toml"]
    for f in scan_files:
        raw = f.read_text(encoding="utf-8")
        assert ("import mem" + "antics") not in raw.lower(), f"Forbidden import in {f}"
        assert ("from mem" + "antics") not in raw.lower(), f"Forbidden import in {f}"
        low = raw.replace(allowed_wire_literal, "").lower()
        for term in forbidden_ip:
            assert term not in low, f"Forbidden internal/HELD term {term!r} found in {f}"
