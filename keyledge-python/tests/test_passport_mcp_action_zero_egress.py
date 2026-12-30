"""Socket-blocked zero-egress test suite for keyledge-passport CLI, EN/FR dossiers, keyledge-mcp, and keyledge-action."""
from __future__ import annotations

import ast
import csv
import http.client
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import urllib.request

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
import pytest
import yaml

PY_PKG = Path(__file__).resolve().parents[1]
REPO_ROOT = PY_PKG.parent
ACTION_DIR = REPO_ROOT / "keyledge-action"
CS_CLI_DLL = REPO_ROOT / "keyledge-dotnet/src/Keyledge.Verify.Cli/bin/Release/net10.0/keyledge-verify.dll"

if str(PY_PKG) not in sys.path:
    sys.path.insert(0, str(PY_PKG))

from keyledge_mcp import McpServer, PROTOCOL_VERSION, serve_stdio  # noqa: E402
from keyledge_passport import VERBATIM_NON_CERT_FOOTER_EN, VERBATIM_NON_CERT_FOOTER_FR  # noqa: E402
from keyledge_passport.cli import run as passport_cli_run  # noqa: E402
from keyledge_passport.csv_writer import OSFI_E23_AMF_CSV_COLUMNS  # noqa: E402
from keyledge_passport.schemas import encode_pkcs8_ed25519_pem, load_signing_key_seed  # noqa: E402
from keyledge_verify import verify_bundle  # noqa: E402
from keyledge_wire import public_key_from_seed, sha256_hex  # noqa: E402

TEST_ED_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
KEYSTONE_FIXTURES = PY_PKG / "tests" / "fixtures" / "keystone"

# Ring-0 / internal lab codenames strictly banned everywhere (commercial Keyledge / Systemica footers approved per KIT-KEY-BET1-V1).
FORBIDDEN_CODENAMES = (
    "nx" + "ia",
    "nex" + "ia",
    "mem" + "antics",
    "sl" + "ean",
    "affin" + "itics",
    "synap" + "tics",
    "sof" + "tronics",
    "gen" + "esa",
    "meta" + "genics",
    "sym" + "metry",
    "lum" + "ina",
    "vis" + "ora",
    "nx" + "ia-lab",
    "ae" + "on",
    "og1-" + "beta",
    "gem" + "ina",
    "cod" + "exa",
)

FORBIDDEN_OVERCLAIMS = (
    "certified compliant",
    "osfi endorsed",
    "amf approved",
    "legally certified",
    "regulatory approval granted",
)


@pytest.fixture()
def block_network(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    attempts: list[str] = []

    def _deny(name: str):
        def _raiser(*args, **kwargs):
            attempts.append(f"{name}({args!r}, {kwargs!r})")
            raise AssertionError(f"NETWORK EGRESS FORBIDDEN: {name}")

        return _raiser

    monkeypatch.setattr(socket, "socket", _deny("socket.socket"))
    monkeypatch.setattr(socket, "create_connection", _deny("socket.create_connection"))
    monkeypatch.setattr(socket, "getaddrinfo", _deny("socket.getaddrinfo"))
    monkeypatch.setattr(urllib.request, "urlopen", _deny("urllib.request.urlopen"))
    monkeypatch.setattr(http.client, "HTTPConnection", _deny("http.client.HTTPConnection"))
    monkeypatch.setattr(http.client, "HTTPSConnection", _deny("http.client.HTTPSConnection"))
    return attempts


def _validate_pdf_structure(pdf_bytes: bytes, *, expect_en: bool = True, expect_fr: bool = True) -> None:
    assert pdf_bytes.startswith(b"%PDF-1.4\n"), "Missing %PDF-1.4 header"
    assert pdf_bytes.endswith(b"%%EOF\n"), "Missing %%EOF trailer"
    assert b"\r\n" not in pdf_bytes, "PDF must use LF line endings"

    # Parse startxref and verify exact byte offsets of every indirect object
    m_start = re.search(rb"startxref\n(\d+)\n%%EOF\n$", pdf_bytes)
    assert m_start is not None, "Missing startxref"
    xref_pos = int(m_start.group(1))
    assert pdf_bytes[xref_pos : xref_pos + 5] == b"xref\n", "startxref offset does not point to xref"

    xref_block = pdf_bytes[xref_pos:].split(b"trailer\n", 1)[0].decode("ascii").splitlines()
    assert xref_block[0] == "xref"
    _, count_str = xref_block[1].split()
    total_objs = int(count_str)
    assert len(xref_block) == 2 + total_objs
    for obj_id in range(1, total_objs):
        entry = xref_block[2 + obj_id]
        offset = int(entry.split()[0])
        assert pdf_bytes[offset : offset + len(f"{obj_id} 0 obj\n")] == f"{obj_id} 0 obj\n".encode("ascii")

    # Verify multiple pages
    m_pages = re.search(rb"/Type /Pages /Kids \[[^\]]+\] /Count (\d+)", pdf_bytes)
    assert m_pages is not None and int(m_pages.group(1)) >= 2, "Expected multi-page PDF (>= 2 pages)"

    decoded = pdf_bytes.decode("cp1252", errors="replace")
    assert "keyledge-bundle/1" in decoded
    assert "OSFI E-23" in decoded
    assert "AMF" in decoded
    if expect_en:
        assert "Executive Summary" in decoded
        assert "12-Field" in decoded
        assert "Zero-Egress" in decoded
    if expect_fr:
        assert "Sommaire exécutif" in decoded
        assert "Matrice de dérive à 12 champs" in decoded


def _assert_zero_external_urls_and_codenames(text: str, label: str) -> None:
    low = text.lower()
    assert "http://" not in low, f"External http:// URL found in {label}"
    assert "https://" not in low, f"External https:// URL found in {label}"
    for term in FORBIDDEN_CODENAMES:
        assert term not in low, f"Forbidden internal codename {term!r} found in {label}"
    for claim in FORBIDDEN_OVERCLAIMS:
        assert claim not in low, f"Forbidden legal overclaim {claim!r} found in {label}"


def test_pkcs8_pem_signing_key_matches_cryptography(tmp_path: Path, block_network: list[str]) -> None:
    pem_str = encode_pkcs8_ed25519_pem(TEST_ED_SEED)
    pem_path = tmp_path / "supplier.pem"
    pem_path.write_text(pem_str, encoding="utf-8", newline="\n")
    assert load_signing_key_seed(pem_path) == TEST_ED_SEED

    # Cross-check against OpenSSL PKCS#8 generated by cryptography
    c_priv = Ed25519PrivateKey.from_private_bytes(TEST_ED_SEED)
    c_pem = c_priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    c_pem_path = tmp_path / "openssl.pem"
    c_pem_path.write_bytes(c_pem)
    assert load_signing_key_seed(c_pem_path) == TEST_ED_SEED
    assert public_key_from_seed(TEST_ED_SEED) == c_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    assert block_network == []


def test_passport_cli_init_attest_diff_bilingual_and_zero_egress(tmp_path: Path, block_network: list[str]) -> None:
    starter = tmp_path / "starter"
    so, se = io.StringIO(), io.StringIO()
    assert passport_cli_run(["init", "--out", str(starter)], so, se) == 0, se.getvalue()
    # Second init without --force must fail closed (exit 2)
    assert passport_cli_run(["init", "--out", str(starter)], io.StringIO(), io.StringIO()) == 2
    assert passport_cli_run(["init", "--out", str(starter), "--force"], io.StringIO(), io.StringIO()) == 0

    pem_path = tmp_path / "supplier-key.pem"
    pem_path.write_text(encode_pkcs8_ed25519_pem(TEST_ED_SEED), encoding="utf-8", newline="\n")

    # 1. Single-manifest attest
    out_att = tmp_path / "out-attest"
    so_a, se_a = io.StringIO(), io.StringIO()
    assert (
        passport_cli_run(
            [
                "attest",
                str(starter / "r_prev.json"),
                "--profile",
                str(starter / "vendor-profile.json"),
                "--out",
                str(out_att),
                "--signing-key",
                str(pem_path),
            ],
            so_a,
            se_a,
        )
        == 0
    ), se_a.getvalue()
    att_doc = json.loads(so_a.getvalue())
    assert att_doc["verification_status"]["ok"] is True
    assert att_doc["zero_egress_verified"] is True
    pub = public_key_from_seed(TEST_ED_SEED)
    assert verify_bundle(out_att / "bundle", ed25519_public_key=pub).ok is True
    assert verify_bundle(out_att / "bundle.zip", ed25519_public_key=pub).ok is True

    # 2. Full bilingual diff run twice -> assert deterministic byte-for-byte identity
    out_d1 = tmp_path / "out-diff-1"
    out_d2 = tmp_path / "out-diff-2"
    for out_d in (out_d1, out_d2):
        so_d, se_d = io.StringIO(), io.StringIO()
        rc = passport_cli_run(
            [
                "diff",
                str(starter / "r_prev.json"),
                str(starter / "r_curr.json"),
                "--profile",
                str(starter / "vendor-profile.json"),
                "--out",
                str(out_d),
                "--signing-key",
                str(pem_path),
                "--lang",
                "bilingual",
                "--verify-egress-dry-run",
            ],
            so_d,
            se_d,
        )
        assert rc == 0, se_d.getvalue()

    for rel in (
        "bundle/manifest.json",
        "bundle/events.jsonl",
        "bundle.zip",
        "signing-public-key.pub",
        "osfi-e23-amf-register.csv",
        "release-change-dossier.html",
        "release-change-dossier.pdf",
        "passport-summary.json",
    ):
        assert (out_d1 / rel).read_bytes() == (out_d2 / rel).read_bytes(), f"Non-deterministic output: {rel}"

    summary = json.loads((out_d1 / "passport-summary.json").read_text(encoding="utf-8"))
    assert summary["schema_version"] == "keyledge-passport-summary/1"
    assert summary["verification_status"]["ok"] is True
    assert summary["verification_status"]["zip_ok"] is True
    assert summary["zero_egress_verified"] is True
    assert summary["egress_dry_run"]["ok"] is True
    assert summary["egress_dry_run"]["plaintext_leaks"] == 0
    assert summary["drift_summary"]["state"] == "REVIEW_REQUIRED"
    assert summary["drift_summary"]["materiality"] == "CRITICAL"
    assert len(summary["drift_summary"]["fields"]) == 12
    assert summary["readiness_score"] == 35
    assert summary["unresolved_count"] == 4
    assert summary["evidence_status_en"] == "Evidence Condition Unresolved"
    assert summary["evidence_status_fr"] == "Condition de preuve non résolue"

    # 3. Verify 36-column CSV register
    csv_bytes = (out_d1 / "osfi-e23-amf-register.csv").read_bytes()
    assert not csv_bytes.startswith(b"\xef\xbb\xbf") and b"\r\n" not in csv_bytes
    csv_rows = list(csv.reader(io.StringIO(csv_bytes.decode("utf-8"))))
    assert len(csv_rows) == 2
    assert tuple(csv_rows[0]) == OSFI_E23_AMF_CSV_COLUMNS
    assert len(csv_rows[0]) == 36 and len(csv_rows[1]) == 36
    assert "Evidence Condition Unresolved" in csv_rows[1]
    assert "Condition de preuve non résolue" in csv_rows[1]
    _assert_zero_external_urls_and_codenames(csv_bytes.decode("utf-8"), "csv")

    # 4. Verify bilingual HTML dossier
    html_bytes = (out_d1 / "release-change-dossier.html").read_bytes()
    assert not html_bytes.startswith(b"\xef\xbb\xbf") and b"\r\n" not in html_bytes
    html_text = html_bytes.decode("utf-8")
    assert "<!DOCTYPE html>" in html_text
    assert "@page" in html_text
    assert "Evidence Condition Unresolved" in html_text
    assert "Condition de preuve non résolue" in html_text
    assert "<script" not in html_text.lower()
    assert "<link" not in html_text.lower()
    assert "<img" not in html_text.lower()
    _assert_zero_external_urls_and_codenames(html_text, "html")

    # 5. Verify bilingual PDF dossier
    pdf_bytes = (out_d1 / "release-change-dossier.pdf").read_bytes()
    _validate_pdf_structure(pdf_bytes, expect_en=True, expect_fr=True)
    pdf_text = pdf_bytes.decode("cp1252", errors="replace")
    assert "Evidence Condition Unresolved" in pdf_text
    assert "Condition de preuve non résolue" in pdf_text
    _assert_zero_external_urls_and_codenames(pdf_text, "pdf")

    # 6. Test policy gates (--min-readiness-score & --fail-on-unresolved)
    out_gate = tmp_path / "out-gate"
    assert (
        passport_cli_run(
            [
                "diff",
                str(starter / "r_prev.json"),
                str(starter / "r_curr.json"),
                "--profile",
                str(starter / "vendor-profile.json"),
                "--out",
                str(out_gate),
                "--signing-key",
                str(pem_path),
                "--min-readiness-score",
                "80",
            ],
            io.StringIO(),
            io.StringIO(),
        )
        == 1
    )
    assert (
        passport_cli_run(
            [
                "diff",
                str(starter / "r_prev.json"),
                str(starter / "r_curr.json"),
                "--profile",
                str(starter / "vendor-profile.json"),
                "--out",
                str(out_gate),
                "--signing-key",
                str(pem_path),
                "--fail-on-unresolved",
            ],
            io.StringIO(),
            io.StringIO(),
        )
        == 1
    )

    # 7. Clean self-diff (r_prev vs r_prev) -> score 100, 0 unresolved, ACCEPTED, passes strict gate
    out_clean = tmp_path / "out-clean"
    so_c, se_c = io.StringIO(), io.StringIO()
    assert (
        passport_cli_run(
            [
                "diff",
                str(starter / "r_prev.json"),
                str(starter / "r_prev.json"),
                "--profile",
                str(starter / "vendor-profile.json"),
                "--out",
                str(out_clean),
                "--signing-key",
                str(pem_path),
                "--lang",
                "fr",
                "--min-readiness-score",
                "100",
                "--fail-on-unresolved",
            ],
            so_c,
            se_c,
        )
        == 0
    ), se_c.getvalue()
    clean_sum = json.loads(so_c.getvalue())
    assert clean_sum["readiness_score"] == 100
    assert clean_sum["unresolved_count"] == 0
    assert clean_sum["drift_summary"]["state"] == "ACCEPTED"
    assert clean_sum["drift_summary"]["materiality"] == "NONE"
    _validate_pdf_structure((out_clean / "release-change-dossier.pdf").read_bytes(), expect_en=False, expect_fr=True)

    # 8. Ephemeral signing key (no --signing-key) works offline and deducts EC-10 (-5 pts)
    out_eph = tmp_path / "out-eph"
    so_e, se_e = io.StringIO(), io.StringIO()
    assert (
        passport_cli_run(
            [
                "diff",
                str(starter / "r_prev.json"),
                str(starter / "r_prev.json"),
                "--profile",
                str(starter / "vendor-profile.json"),
                "--out",
                str(out_eph),
                "--lang",
                "en",
            ],
            so_e,
            se_e,
        )
        == 0
    ), se_e.getvalue()
    eph_sum = json.loads(so_e.getvalue())
    assert eph_sum["signing_key_ephemeral"] is True
    assert eph_sum["readiness_score"] == 95
    assert [c["code"] for c in eph_sum["unresolved_conditions"]] == ["EC-10"]
    _validate_pdf_structure((out_eph / "release-change-dossier.pdf").read_bytes(), expect_en=True, expect_fr=False)

    assert block_network == [], f"Unexpected network attempts: {block_network}"

    # 9. Cross-verify emitted bundles with .NET 10 keyledge-verify CLI
    if CS_CLI_DLL.is_file():
        for bdir, pub_file in (
            (out_att / "bundle", out_att / "signing-public-key.pub"),
            (out_d1 / "bundle", out_d1 / "signing-public-key.pub"),
            (out_clean / "bundle", out_clean / "signing-public-key.pub"),
        ):
            cp = subprocess.run(
                ["dotnet", str(CS_CLI_DLL), "verify", str(bdir), "--ed25519-pubkey-file", str(pub_file)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            assert cp.returncode == 0, cp.stdout + cp.stderr
            parsed = json.loads(cp.stdout)
            assert parsed["ok"] is True


def test_passport_fail_closed_on_unknown_fields_pii_and_custody_violations(
    tmp_path: Path, block_network: list[str]
) -> None:
    starter = tmp_path / "starter"
    assert passport_cli_run(["init", "--out", str(starter)], io.StringIO(), io.StringIO()) == 0
    prof = json.loads((starter / "vendor-profile.json").read_text(encoding="utf-8"))
    prev_m = json.loads((starter / "r_prev.json").read_text(encoding="utf-8"))
    curr_m = json.loads((starter / "r_curr.json").read_text(encoding="utf-8"))

    def _write(name: str, obj: dict) -> Path:
        p = tmp_path / name
        p.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8", newline="\n")
        return p

    # Unknown field in profile
    bad_prof_extra = _write("bad_prof_extra.json", {**prof, "unexpected_key": "x"})
    assert passport_cli_run(["attest", str(starter / "r_prev.json"), "--profile", str(bad_prof_extra), "--out", str(tmp_path / "o1")], io.StringIO(), io.StringIO()) == 2

    # Deferred keyledge-cmk-vault custody violation
    bad_prof_cmk = _write("bad_prof_cmk.json", {**prof, "worm_storage_scheme": "keyledge-cmk-vault"})
    assert passport_cli_run(["attest", str(starter / "r_prev.json"), "--profile", str(bad_prof_cmk), "--out", str(tmp_path / "o2")], io.StringIO(), io.StringIO()) == 2

    # Forbidden PII key
    bad_m_pii_key = _write("bad_m_pii_key.json", {**curr_m, "raw_prompt": "secret"})
    assert passport_cli_run(["attest", str(bad_m_pii_key), "--profile", str(starter / "vendor-profile.json"), "--out", str(tmp_path / "o3")], io.StringIO(), io.StringIO()) == 2

    # SIN pattern inside change_summary_en
    bad_m_sin = _write("bad_m_sin.json", {**curr_m, "change_summary_en": "Client 914-882-001 test"})
    assert passport_cli_run(["attest", str(bad_m_sin), "--profile", str(starter / "vendor-profile.json"), "--out", str(tmp_path / "o4")], io.StringIO(), io.StringIO()) == 2

    # Email address inside model_owner_role
    bad_prof_email = _write("bad_prof_email.json", {**prof, "model_owner_role": "alice@bank.example"})
    assert passport_cli_run(["attest", str(starter / "r_prev.json"), "--profile", str(bad_prof_email), "--out", str(tmp_path / "o5")], io.StringIO(), io.StringIO()) == 2

    # Unsorted processing_regions
    bad_m_unsorted = _write("bad_m_unsorted.json", {**curr_m, "processing_regions": ["us-east-1", "ca-azure-central"]})
    assert passport_cli_run(["attest", str(bad_m_unsorted), "--profile", str(starter / "vendor-profile.json"), "--out", str(tmp_path / "o6")], io.StringIO(), io.StringIO()) == 2

    # Time regression prev > curr
    bad_m_time = _write("bad_m_time.json", {**curr_m, "released_at": "2026-01-01T00:00:00Z"})
    assert passport_cli_run(["diff", str(starter / "r_prev.json"), str(bad_m_time), "--profile", str(starter / "vendor-profile.json"), "--out", str(tmp_path / "o7")], io.StringIO(), io.StringIO()) == 2

    # Vendor mismatch
    bad_m_vnd = _write("bad_m_vnd.json", {**curr_m, "vendor_id": "vnd_other"})
    assert passport_cli_run(["attest", str(bad_m_vnd), "--profile", str(starter / "vendor-profile.json"), "--out", str(tmp_path / "o8")], io.StringIO(), io.StringIO()) == 2

    assert block_network == []


def test_keyledge_mcp_in_process_and_stdio_zero_egress(tmp_path: Path, block_network: list[str]) -> None:
    starter = tmp_path / "starter"
    assert passport_cli_run(["init", "--out", str(starter)], io.StringIO(), io.StringIO()) == 0
    pem_path = tmp_path / "supplier.pem"
    pem_path.write_text(encode_pkcs8_ed25519_pem(TEST_ED_SEED), encoding="utf-8", newline="\n")
    out_dir = tmp_path / "mcp-out"

    srv = McpServer()
    # 1. initialize, notification, ping, tools/list
    init_resp = srv.handle_message({"id": 1, "jsonrpc": "2.0", "method": "initialize", "params": {"protocolVersion": "2024-11-05"}})
    assert init_resp is not None and init_resp["result"]["protocolVersion"] == "2024-11-05"
    assert srv.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert srv.handle_message({"id": 2, "jsonrpc": "2.0", "method": "ping"}) == {"id": 2, "jsonrpc": "2.0", "result": {}}

    list_resp = srv.handle_message({"id": 3, "jsonrpc": "2.0", "method": "tools/list"})
    assert list_resp is not None
    tools = list_resp["result"]["tools"]
    assert [t["name"] for t in tools] == ["diff_releases", "verify_bundle", "check_zero_egress"]
    assert all(t["inputSchema"]["additionalProperties"] is False for t in tools)

    # 2. tools/call diff_releases
    diff_resp = srv.handle_message({
        "id": 4,
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {
            "arguments": {
                "curr_manifest_path": str(starter / "r_curr.json"),
                "lang": "bilingual",
                "output_dir": str(out_dir),
                "prev_manifest_path": str(starter / "r_prev.json"),
                "signing_key_path": str(pem_path),
                "vendor_profile_path": str(starter / "vendor-profile.json"),
                "verify_egress_dry_run": True,
            },
            "name": "diff_releases",
        },
    })
    assert diff_resp is not None and diff_resp["result"]["isError"] is False
    sc = diff_resp["result"]["structuredContent"]
    assert sc["readiness_score"] == 35 and sc["verification_status"]["ok"] is True and sc["zero_egress_verified"] is True

    # 3. tools/call verify_bundle (dir, zip, and tampered)
    for target in (out_dir / "bundle", out_dir / "bundle.zip"):
        ver_resp = srv.handle_message({
            "id": 5,
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {
                "arguments": {
                    "bundle_path": str(target),
                    "ed25519_pubkey_path": str(out_dir / "signing-public-key.pub"),
                },
                "name": "verify_bundle",
            },
        })
        assert ver_resp is not None and ver_resp["result"]["isError"] is False
        assert ver_resp["result"]["structuredContent"]["ok"] is True

    # Tampered copy -> verify_bundle returns ok=False
    tampered_dir = tmp_path / "tampered-bundle"
    for f in (out_dir / "bundle").rglob("*"):
        if f.is_file():
            dest = tampered_dir / f.relative_to(out_dir / "bundle")
            dest.parent.mkdir(parents=True, exist_ok=True)
            raw = f.read_bytes()
            if f.name == "events.jsonl":
                raw = raw.replace(b"passport.release_diff", b"passport.release_hack")
            dest.write_bytes(raw)
    tam_resp = srv.handle_message({
        "id": 6,
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {"arguments": {"bundle_path": str(tampered_dir)}, "name": "verify_bundle"},
    })
    assert tam_resp is not None and tam_resp["result"]["structuredContent"]["ok"] is False

    # 4. tools/call check_zero_egress (bundle dir, zip, dry-run, and leak detection)
    for args in (
        {"bundle_path": str(out_dir / "bundle")},
        {"bundle_path": str(out_dir / "bundle.zip")},
        {"turns": 25},
    ):
        eg_resp = srv.handle_message({
            "id": 7,
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"arguments": args, "name": "check_zero_egress"},
        })
        assert eg_resp is not None and eg_resp["result"]["structuredContent"]["ok"] is True
        assert eg_resp["result"]["structuredContent"]["plaintext_leaks"] == 0

    bad_ev = tmp_path / "leak.jsonl"
    bad_ev.write_text('{"payload":{"raw_prompt":"SIN 914-882-001"}}\n', encoding="utf-8", newline="\n")
    leak_resp = srv.handle_message({
        "id": 8,
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {"arguments": {"events_jsonl_path": str(bad_ev), "sentinels": ["914-882-001"]}, "name": "check_zero_egress"},
    })
    assert leak_resp is not None and leak_resp["result"]["structuredContent"]["ok"] is False
    assert leak_resp["result"]["structuredContent"]["plaintext_leaks"] > 0

    # 5. Fail-closed JSON-RPC errors (unknown tool, unknown arg, bool-as-int, conflicting args, unknown method)
    assert srv.handle_message({"id": 9, "jsonrpc": "2.0", "method": "tools/call", "params": {"name": "bogus", "arguments": {}}})["error"]["code"] == -32602
    assert srv.handle_message({"id": 10, "jsonrpc": "2.0", "method": "tools/call", "params": {"name": "verify_bundle", "arguments": {"bundle_path": str(out_dir / "bundle"), "extra": 1}}})["error"]["code"] == -32602
    assert srv.handle_message({"id": 11, "jsonrpc": "2.0", "method": "tools/call", "params": {"name": "check_zero_egress", "arguments": {"turns": True}}})["error"]["code"] == -32602
    assert srv.handle_message({"id": 12, "jsonrpc": "2.0", "method": "tools/call", "params": {"name": "check_zero_egress", "arguments": {"bundle_path": "a", "events_jsonl_path": "b"}}})["error"]["code"] == -32602
    assert srv.handle_message({"id": 13, "jsonrpc": "2.0", "method": "unknown/method"})["error"]["code"] == -32601

    # 6. Stdio framing test (newline-delimited AND Content-Length framed) in-process under block_network
    ndjson_in = io.BytesIO(
        b'{"id":1,"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":"2025-03-26"}}\n'
        b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
        b'{"id":2,"jsonrpc":"2.0","method":"tools/list"}\n'
        b"{not valid json\n"
    )
    ndjson_out = io.BytesIO()
    assert serve_stdio(ndjson_in, ndjson_out) == 0
    out_lines = [json.loads(ln) for ln in ndjson_out.getvalue().decode("utf-8").splitlines() if ln.strip()]
    assert len(out_lines) == 3
    assert out_lines[0]["result"]["protocolVersion"] == PROTOCOL_VERSION
    assert len(out_lines[1]["result"]["tools"]) == 3
    assert out_lines[2]["error"]["code"] == -32700

    cl_payload = b'{"id":99,"jsonrpc":"2.0","method":"ping"}'
    cl_in = io.BytesIO(f"Content-Length: {len(cl_payload)}\r\n\r\n".encode("ascii") + cl_payload)
    cl_out = io.BytesIO()
    assert serve_stdio(cl_in, cl_out) == 0
    assert cl_out.getvalue().startswith(b"Content-Length: ")
    assert json.loads(cl_out.getvalue().split(b"\r\n\r\n", 1)[1]) == {"id": 99, "jsonrpc": "2.0", "result": {}}

    assert block_network == [], f"Unexpected network attempts: {block_network}"

    # 7. Real subprocess stdio smoke test (`python -m keyledge_mcp`)
    req_lines = (
        json.dumps({"id": 1, "jsonrpc": "2.0", "method": "initialize", "params": {"protocolVersion": PROTOCOL_VERSION}}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        + json.dumps({"id": 2, "jsonrpc": "2.0", "method": "tools/call", "params": {"name": "check_zero_egress", "arguments": {"turns": 10}}}) + "\n"
    )
    cp = subprocess.run(
        [sys.executable, "-m", "keyledge_mcp"],
        input=req_lines,
        capture_output=True,
        text=True,
        env={"PYTHONPATH": str(PY_PKG), "PYTHONDONTWRITEBYTECODE": "1"},
        timeout=20,
        check=False,
    )
    assert cp.returncode == 0, cp.stderr
    sub_resps = [json.loads(ln) for ln in cp.stdout.splitlines() if ln.strip()]
    assert len(sub_resps) == 2
    assert sub_resps[1]["result"]["structuredContent"]["ok"] is True


def test_github_action_yaml_and_local_runner_zero_egress(tmp_path: Path, block_network: list[str]) -> None:
    action_yml = ACTION_DIR / "action.yml"
    example_yml = ACTION_DIR / "examples" / "keyledge-passport-ci.yml"
    assert action_yml.is_file() and example_yml.is_file()

    action_doc = yaml.safe_load(action_yml.read_text(encoding="utf-8"))
    example_doc = yaml.safe_load(example_yml.read_text(encoding="utf-8"))
    assert action_doc["runs"]["using"] == "composite"
    expected_inputs = {
        "prev-manifest",
        "curr-manifest",
        "vendor-profile",
        "output-dir",
        "signing-key-path",
        "min-readiness-score",
        "fail-on-unresolved",
        "lang",
        "package-source",
    }
    expected_outputs = {
        "bundle-path",
        "bundle-sha256",
        "readiness-score",
        "drift-level",
        "unresolved-count",
        "csv-path",
        "html-path",
        "pdf-path",
        "summary-path",
        "verified",
    }
    assert set(action_doc["inputs"]) == expected_inputs
    assert set(action_doc["outputs"]) == expected_outputs
    assert example_doc["permissions"]["contents"] == "read"

    # Execute the composite action's runner script directly under active socket block
    spec = importlib.util.spec_from_file_location("run_passport_action", ACTION_DIR / "scripts" / "run_passport_action.py")
    assert spec is not None and spec.loader is not None
    runner_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner_mod)

    starter = tmp_path / "starter"
    assert passport_cli_run(["init", "--out", str(starter)], io.StringIO(), io.StringIO()) == 0
    pem_path = tmp_path / "supplier.pem"
    pem_path.write_text(encode_pkcs8_ed25519_pem(TEST_ED_SEED), encoding="utf-8", newline="\n")

    gh_out = tmp_path / "github_output.txt"
    gh_sum = tmp_path / "github_summary.md"
    act_out = tmp_path / "action-out"
    env_map = {
        "GITHUB_OUTPUT": str(gh_out),
        "GITHUB_STEP_SUMMARY": str(gh_sum),
        "KEYLEDGE_CURR_MANIFEST": str(starter / "r_curr.json"),
        "KEYLEDGE_FAIL_ON_UNRESOLVED": "false",
        "KEYLEDGE_LANG": "bilingual",
        "KEYLEDGE_MIN_READINESS_SCORE": "30",
        "KEYLEDGE_OUTPUT_DIR": str(act_out),
        "KEYLEDGE_PACKAGE_SOURCE": str(PY_PKG),
        "KEYLEDGE_PREV_MANIFEST": str(starter / "r_prev.json"),
        "KEYLEDGE_SIGNING_KEY_PATH": str(pem_path),
        "KEYLEDGE_VENDOR_PROFILE": str(starter / "vendor-profile.json"),
    }
    assert runner_mod.run_from_env(env_map) == 0

    kv = dict(line.split("=", 1) for line in gh_out.read_text(encoding="utf-8").splitlines() if "=" in line)
    assert set(kv) == expected_outputs
    assert kv["verified"] == "true"
    assert kv["readiness-score"] == "35"
    assert kv["drift-level"] == "CRITICAL"
    assert kv["unresolved-count"] == "4"
    assert Path(kv["csv-path"]).is_file()
    assert Path(kv["html-path"]).is_file()
    assert Path(kv["pdf-path"]).is_file()
    assert Path(kv["summary-path"]).is_file()

    md_summary = gh_sum.read_text(encoding="utf-8")
    assert "| Evidence Readiness Score | `35 / 100` |" in md_summary
    assert "Evidence Condition Unresolved" in md_summary
    _assert_zero_external_urls_and_codenames(md_summary, "GITHUB_STEP_SUMMARY")

    # Enforce fail-on-unresolved=true returns exit 1
    env_fail = dict(env_map, KEYLEDGE_FAIL_ON_UNRESOLVED="true", GITHUB_OUTPUT=str(tmp_path / "gh2.txt"), GITHUB_STEP_SUMMARY=str(tmp_path / "sum2.md"))
    assert runner_mod.run_from_env(env_fail) == 1
    assert block_network == [], f"Unexpected network attempts: {block_network}"


def test_github_action_runs_from_external_customer_cwd(tmp_path: Path, block_network: list[tuple[str, tuple[object, ...]]]) -> None:
    ext_ws = tmp_path / "external-customer-workspace"
    ext_ws.mkdir(parents=True, exist_ok=True)
    starter = ext_ws / "releases"
    assert passport_cli_run(["init", "--out", str(starter)], io.StringIO(), io.StringIO()) == 0

    gh_out = ext_ws / "github_output.txt"
    gh_sum = ext_ws / "github_summary.md"
    act_out = ext_ws / "passport-out"

    # Run script in a fresh subprocess from external cwd with ZERO PYTHONPATH and default package-source
    sub_env = {k: v for k, v in os.environ.items() if k.upper() not in ("PYTHONPATH", "KEYLEDGE_PACKAGE_SOURCE")}
    sub_env.update(
        {
            "GITHUB_OUTPUT": str(gh_out),
            "GITHUB_STEP_SUMMARY": str(gh_sum),
            "KEYLEDGE_CURR_MANIFEST": str(starter / "r_curr.json"),
            "KEYLEDGE_FAIL_ON_UNRESOLVED": "false",
            "KEYLEDGE_LANG": "bilingual",
            "KEYLEDGE_MIN_READINESS_SCORE": "30",
            "KEYLEDGE_OUTPUT_DIR": str(act_out),
            "KEYLEDGE_PREV_MANIFEST": str(starter / "r_prev.json"),
            "KEYLEDGE_VENDOR_PROFILE": str(starter / "vendor-profile.json"),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
    )
    cp = subprocess.run(
        [sys.executable, str(ACTION_DIR / "scripts" / "run_passport_action.py")],
        cwd=str(ext_ws),
        env=sub_env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert cp.returncode == 0, f"External cwd action failed:\nstdout={cp.stdout}\nstderr={cp.stderr}"
    kv = dict(line.split("=", 1) for line in gh_out.read_text(encoding="utf-8").splitlines() if "=" in line)
    assert kv["verified"] == "true"
    assert Path(kv["bundle-path"]).is_dir()
    assert Path(kv["pdf-path"]).is_file()
    assert block_network == [], f"Unexpected network attempts: {block_network}"


def test_commercial_air_gap_stdlib_only_lf_only_and_zero_network_imports() -> None:
    stdlib_names = set(sys.stdlib_module_names) | {
        "keyledge_wire",
        "keyledge_sealer",
        "keyledge_verify",
        "keyledge_passport",
        "keyledge_mcp",
    }
    forbidden_net = {"socket", "ssl", "http", "urllib", "ftplib", "smtplib", "asyncio", "httpx", "requests"}

    py_files = [
        *(PY_PKG / "keyledge_passport").glob("*.py"),
        *(PY_PKG / "keyledge_mcp").glob("*.py"),
        ACTION_DIR / "scripts" / "run_passport_action.py",
    ]
    for f in py_files:
        raw = f.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), f"BOM found in {f}"
        assert b"\r\n" not in raw, f"CRLF found in {f}"
        text = raw.decode("utf-8")
        tree = ast.parse(text, filename=str(f))
        for node in ast.walk(tree):
            mods: list[str] = []
            if isinstance(node, ast.Import):
                mods = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                mods = [node.module.split(".")[0]]
            for m in mods:
                assert m in stdlib_names, f"Non-stdlib import {m!r} in {f}"
                assert m not in forbidden_net, f"Forbidden network import {m!r} in {f}"
        low = text.lower()
        for term in FORBIDDEN_CODENAMES:
            assert term not in low, f"Forbidden internal codename {term!r} found in {f}"

    action_text_files = [
        ACTION_DIR / "action.yml",
        ACTION_DIR / "README.md",
        ACTION_DIR / "examples" / "keyledge-passport-ci.yml",
        PY_PKG / "pyproject.toml",
        PY_PKG / "README.md",
    ]
    for f in action_text_files:
        raw = f.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), f"BOM found in {f}"
        assert b"\r\n" not in raw, f"CRLF found in {f}"
        low = raw.decode("utf-8").lower()
        for term in FORBIDDEN_CODENAMES:
            assert term not in low, f"Forbidden internal codename {term!r} found in {f}"


def _extract_pdf_joined_text(pdf_bytes: bytes) -> str:
    """Extract literal (...) text segments from uncompressed PDF streams and normalize whitespace."""
    parts: list[str] = []
    for m in re.finditer(rb"\((?:\\.|[^\\()])*\)\s*Tj", pdf_bytes):
        raw_lit = m.group(0)
        inner = raw_lit[1 : raw_lit.rfind(b")")]
        unesc = inner.replace(b"\\(", b"(").replace(b"\\)", b")").replace(b"\\\\", b"\\")
        parts.append(unesc.decode("cp1252", errors="replace"))
    return " ".join(" ".join(parts).split())


def test_keystone_fixtures_6_of_6_review_required_companion_binding_and_verbatim_footers(
    tmp_path: Path, block_network: list[str]
) -> None:
    assert KEYSTONE_FIXTURES.is_dir()
    r1 = KEYSTONE_FIXTURES / "r_1.json"
    r2 = KEYSTONE_FIXTURES / "r_2.json"
    t1 = KEYSTONE_FIXTURES / "r_1_tools.json"
    t2 = KEYSTONE_FIXTURES / "r_2_tools.json"
    s1 = KEYSTONE_FIXTURES / "r_1_subprocessors.json"
    s2 = KEYSTONE_FIXTURES / "r_2_subprocessors.json"

    pem_path = tmp_path / "supplier.pem"
    pem_path.write_text(encode_pkcs8_ed25519_pem(TEST_ED_SEED), encoding="utf-8", newline="\n")

    # 1. Exact KIT-KEY-BET1-V1 §5.4 command with directory output
    out_dir = tmp_path / "keystone-out"
    so, se = io.StringIO(), io.StringIO()
    rc = passport_cli_run(
        [
            "diff",
            str(r1),
            str(r2),
            "--baseline",
            "bsl_laurentian_claims_2027q1",
            "--passport",
            "vp_laurentian_claims_r1",
            "--tools-before",
            str(t1),
            "--tools-after",
            str(t2),
            "--subproc-before",
            str(s1),
            "--subproc-after",
            str(s2),
            "--signing-key",
            str(pem_path),
            "--lang",
            "bilingual",
            "--verify-egress-dry-run",
            "--out",
            str(out_dir),
        ],
        so,
        se,
    )
    assert rc == 0, se.getvalue()

    summary = json.loads((out_dir / "passport-summary.json").read_text(encoding="utf-8"))
    assert summary["manifest_format"] == "keyledge-release-attest/1"
    assert summary["verification_status"]["ok"] is True
    assert summary["verification_status"]["zip_ok"] is True
    assert summary["verification_status"]["merkle_tree_size"] == 4
    assert summary["zero_egress_verified"] is True

    ds = summary["drift_summary"]
    assert ds["state"] == "REVIEW_REQUIRED"
    assert ds["state_fr"] == "RÉVISION REQUISE"
    assert ds["changed_fields"] == [
        "model_digest",
        "processing_regions",
        "prompt_digest",
        "sbom_cyclonedx_sha256",
        "subprocessor_manifest_sha256",
        "tool_manifest_sha256",
    ]
    assert ds["reasons"] == [
        "MODEL_DIGEST_CHANGED",
        "PASSPORT_INVALIDATED",
        "PROCESSING_REGIONS_CHANGED",
        "PROMPT_DRIFT_WITHOUT_UPDATED_EVAL",
        "SUBPROCESSOR_MANIFEST_CHANGED",
        "TOOL_MANIFEST_CHANGED",
    ]

    ce = summary["companion_evidence"]
    assert ce is not None
    esc_names = [t["name"] for t in ce["autonomous_write_escalations"]]
    assert esc_names == ["claims.trigger_fasttrack_payout", "claims.update_reserve_estimate"]
    assert ce["residency_policy_before"] == "canada_only_strict"
    assert ce["residency_policy_after"] == "canada_primary_us_failover"
    assert any(sp["region"] == "eastus2" for sp in ce["subprocessors_added"])

    # Verify verbatim EN & FR KIT-KEY-BET1-V1 §4.1/§4.2 non-certification footers in HTML, PDF, and summary
    assert summary["non_certification_notice"]["en"] == VERBATIM_NON_CERT_FOOTER_EN
    assert summary["non_certification_notice"]["fr"] == VERBATIM_NON_CERT_FOOTER_FR

    html_text = (out_dir / "release-change-dossier.html").read_text(encoding="utf-8")
    assert "REVIEW_REQUIRED / RÉVISION REQUISE" in html_text
    assert "INSTITUTION_OWNED" in html_text
    assert "merkle_tree_size" in html_text
    assert "claims.trigger_fasttrack_payout" in html_text
    assert "eastus2" in html_text
    assert VERBATIM_NON_CERT_FOOTER_EN in html_text
    assert VERBATIM_NON_CERT_FOOTER_FR in html_text
    _assert_zero_external_urls_and_codenames(html_text, "keystone-html")

    pdf_bytes = (out_dir / "release-change-dossier.pdf").read_bytes()
    _validate_pdf_structure(pdf_bytes, expect_en=True, expect_fr=True)
    pdf_joined = _extract_pdf_joined_text(pdf_bytes)
    assert "REVIEW_REQUIRED / RÉVISION REQUISE" in pdf_joined
    assert "INSTITUTION_OWNED" in pdf_joined
    assert "claims.trigger_fasttrack_payout" in pdf_joined
    assert "eastus2" in pdf_joined
    assert VERBATIM_NON_CERT_FOOTER_EN in pdf_joined
    assert VERBATIM_NON_CERT_FOOTER_FR in pdf_joined
    _assert_zero_external_urls_and_codenames(pdf_joined, "keystone-pdf")

    # 2. Explicit .html file target shorthand (--out dossier-v2.5.0.html) works cleanly
    explicit_html = tmp_path / "dossier-v2.5.0.html"
    assert (
        passport_cli_run(
            [
                "diff",
                str(r1),
                str(r2),
                "--baseline",
                "bsl_laurentian_claims_2027q1",
                "--passport",
                "vp_laurentian_claims_r1",
                "--signing-key",
                str(pem_path),
                "--out",
                str(explicit_html),
            ],
            io.StringIO(),
            io.StringIO(),
        )
        == 0
    )
    assert explicit_html.is_file() and VERBATIM_NON_CERT_FOOTER_EN in explicit_html.read_text(encoding="utf-8")

    # 3. Fail-closed on tampered companion tool or subprocessor manifest (1-byte change breaks SHA-256 binding)
    bad_t2 = tmp_path / "bad_r2_tools.json"
    bad_t2.write_bytes(t2.read_bytes().replace(b"under_2500_cad", b"under_9999_cad"))
    assert (
        passport_cli_run(
            [
                "diff",
                str(r1),
                str(r2),
                "--baseline",
                "bsl_laurentian_claims_2027q1",
                "--tools-before",
                str(t1),
                "--tools-after",
                str(bad_t2),
                "--out",
                str(tmp_path / "bad-tools-out"),
            ],
            io.StringIO(),
            io.StringIO(),
        )
        == 2
    )

    bad_s2 = tmp_path / "bad_r2_subproc.json"
    bad_s2.write_bytes(s2.read_bytes().replace(b"eastus2", b"westus2"))
    assert (
        passport_cli_run(
            [
                "diff",
                str(r1),
                str(r2),
                "--baseline",
                "bsl_laurentian_claims_2027q1",
                "--subproc-before",
                str(s1),
                "--subproc-after",
                str(bad_s2),
                "--out",
                str(tmp_path / "bad-subp-out"),
            ],
            io.StringIO(),
            io.StringIO(),
        )
        == 2
    )

    # 4. MCP diff_releases on Keystone fixtures (without vendor_profile_path) reproduces 6/6 REVIEW_REQUIRED
    srv = McpServer()
    mcp_resp = srv.handle_message({
        "id": 42,
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {
            "arguments": {
                "baseline_id": "bsl_laurentian_claims_2027q1",
                "baseline_passport_id": "vp_laurentian_claims_r1",
                "curr_manifest_path": str(r2),
                "output_dir": str(tmp_path / "mcp-keystone"),
                "prev_manifest_path": str(r1),
                "signing_key_path": str(pem_path),
                "subproc_after_path": str(s2),
                "subproc_before_path": str(s1),
                "tools_after_path": str(t2),
                "tools_before_path": str(t1),
            },
            "name": "diff_releases",
        },
    })
    assert mcp_resp is not None and mcp_resp["result"]["isError"] is False
    mcp_sc = mcp_resp["result"]["structuredContent"]
    assert mcp_sc["drift_summary"]["state"] == "REVIEW_REQUIRED"
    assert len(mcp_sc["drift_summary"]["reasons"]) == 6

    assert block_network == [], f"Unexpected network attempts: {block_network}"

    # 5. Cross-verify Keystone bundle with Python and .NET 10 verifiers
    pub = public_key_from_seed(TEST_ED_SEED)
    assert verify_bundle(out_dir / "bundle", ed25519_public_key=pub).ok is True
    assert verify_bundle(out_dir / "bundle.zip", ed25519_public_key=pub).ok is True
    if CS_CLI_DLL.is_file():
        cp = subprocess.run(
            ["dotnet", str(CS_CLI_DLL), "verify", str(out_dir / "bundle"), "--ed25519-pubkey-file", str(out_dir / "signing-public-key.pub")],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert cp.returncode == 0, cp.stdout + cp.stderr
        assert json.loads(cp.stdout)["ok"] is True
