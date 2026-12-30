"""Strictly offline stdlib-only Ed25519 verifier for memantics-migration-attest/1 (M-UPG-4) and AT-01 egress audit."""
from __future__ import annotations

import base64
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

from keyledge_wire import (
    ENVELOPE_SCHEMA_URL,
    ENVELOPE_SCHEMA_V1,
    GENESIS_HASH,
    KeyledgeCanonicalizationError,
    KeyledgeFormatError,
    build_field_tree,
    canonical_json,
    canonical_json_str,
    chain_hash,
    commit_value,
    is_prefixed_hex,
    is_raw_hex64,
    parse_json,
    sha256_hex,
    sign as ed25519_sign,
    verify as ed25519_verify,
)

from .verifier import VerificationReport

MIGRATION_ATTEST_SCHEMA_V1 = "memantics-migration-attest/1"

_REQUIRED_MIGRATION_FIELDS = (
    "schema",
    "source_manifest_sha256",
    "target_manifest_sha256",
    "source_final_state_digest",
    "target_final_state_digest",
    "head_tx_seq",
    "w2_cuts_checked",
    "w2_divergences",
    "canary_resurrections",
    "org_comms_checkpoints_matched",
    "sig_ed25519_b64",
)

_DISALLOWED_PLAINTEXT_KEYS = frozenset({
    "raw_prompt", "prompt_text", "plaintext", "sin", "ssn", "account_number",
    "bank_account_number", "email", "client_name", "full_name", "body", "raw_content",
})
_KEYED_COMMIT_FIELDS = frozenset({
    "subject_commit", "value_commit", "actor_commit", "reviewer_commit",
    "object_uri_commit", "authorized_by_oidc_commit",
})
_SIN_RE = re.compile(r"\b\d{3}-\d{3}-\d{3}\b")


def _is_sha256_hex_or_prefixed(val: Any) -> bool:
    return isinstance(val, str) and (is_raw_hex64(val) or is_prefixed_hex(val, "sha256:"))


def sign_migration_attest(unsigned_body: Mapping[str, Any], ed25519_seed32: bytes) -> dict[str, Any]:
    clean = {k: v for k, v in unsigned_body.items() if k != "sig_ed25519_b64"}
    sig = ed25519_sign(ed25519_seed32, canonical_json(clean))
    out = dict(clean)
    out["sig_ed25519_b64"] = base64.b64encode(sig).decode("ascii")
    return out


def verify_migration_attest_file(path: str | Path, ed25519_public_key: bytes | None) -> VerificationReport:
    return verify_migration_attest(Path(path).read_bytes(), ed25519_public_key)


def verify_migration_attest(json_bytes: bytes, ed25519_public_key: bytes | None) -> VerificationReport:
    v = VerificationReport(schema=MIGRATION_ATTEST_SCHEMA_V1)
    if json_bytes.startswith(b"\xef\xbb\xbf"):
        v.add("migration_attest format", False, "UTF-8 BOM is forbidden", "Malformed")
        return v
    if b"\r" in json_bytes:
        v.add("migration_attest format", False, "CR line endings are forbidden", "Malformed")
        return v
    try:
        obj = parse_json(json_bytes)
    except (KeyledgeFormatError, KeyledgeCanonicalizationError, UnicodeDecodeError) as exc:
        v.add("migration_attest parse", False, f"invalid JSON: {exc}", "Malformed")
        return v
    if not isinstance(obj, dict):
        v.add("migration_attest parse", False, "root must be a JSON object", "Malformed")
        return v

    v.schema = obj.get("schema") if isinstance(obj.get("schema"), str) else None
    v.manifest = obj
    missing = [f for f in _REQUIRED_MIGRATION_FIELDS if f not in obj]
    if missing:
        v.add("migration_attest fields", False, f"missing required field(s): {missing}", "Malformed")
        return v
    if obj.get("schema") != MIGRATION_ATTEST_SCHEMA_V1:
        v.add("migration_attest schema", False, f"expected schema '{MIGRATION_ATTEST_SCHEMA_V1}', found {obj.get('schema')!r}", "ManifestMismatch")
        return v
    v.add("migration_attest schema", True, MIGRATION_ATTEST_SCHEMA_V1)

    if "key_id" in obj and (not isinstance(obj["key_id"], str) or not obj["key_id"]):
        v.add("migration_attest types", False, "optional 'key_id' must be a non-empty string", "Malformed")
        return v

    src_man = obj["source_manifest_sha256"]
    tgt_man = obj["target_manifest_sha256"]
    src_dig = obj["source_final_state_digest"]
    tgt_dig = obj["target_final_state_digest"]
    head_seq = obj["head_tx_seq"]
    w2_cuts = obj["w2_cuts_checked"]
    w2_div = obj["w2_divergences"]
    canary_res = obj["canary_resurrections"]
    ckpt_match = obj["org_comms_checkpoints_matched"]
    sig_b64 = obj["sig_ed25519_b64"]

    types_ok = (
        _is_sha256_hex_or_prefixed(src_man)
        and _is_sha256_hex_or_prefixed(tgt_man)
        and _is_sha256_hex_or_prefixed(src_dig)
        and _is_sha256_hex_or_prefixed(tgt_dig)
        and type(head_seq) is int and head_seq >= 0
        and type(w2_cuts) is int and w2_cuts >= 0
        and type(w2_div) is int
        and type(canary_res) is int
        and type(ckpt_match) is bool
        and isinstance(sig_b64, str) and bool(sig_b64)
    )
    v.add("migration_attest types", types_ok, "all 11 required fields valid" if types_ok else "malformed digest, integer, boolean, or signature field", "Malformed")
    if not types_ok:
        return v

    if ed25519_public_key is None or len(ed25519_public_key) != 32:
        v.add("migration_attest signature", False, "32-byte Ed25519 public key is required (fail-closed)", "SignatureInvalid")
        return v
    try:
        sig_bytes = base64.b64decode(sig_b64, validate=True)
    except ValueError:
        v.add("migration_attest signature", False, "sig_ed25519_b64 is not valid base64", "SignatureInvalid")
        return v
    payload_bytes = canonical_json({k: val for k, val in obj.items() if k != "sig_ed25519_b64"})
    sig_ok = len(sig_bytes) == 64 and ed25519_verify(ed25519_public_key, payload_bytes, sig_bytes)
    v.add("migration_attest signature", sig_ok, "Ed25519 signature valid over RFC 8785 JCS payload" if sig_ok else "Ed25519 signature INVALID", "SignatureInvalid")

    dig_eq = src_dig == tgt_dig
    v.add("migration_attest final_state_digest", dig_eq, "source_final_state_digest == target_final_state_digest" if dig_eq else f"digest mismatch: {src_dig} != {tgt_dig}", "ReplayMismatch")
    v.add("migration_attest w2_divergences", w2_div == 0, f"w2_divergences={w2_div} (cuts_checked={w2_cuts})", "ReplayMismatch")
    v.add("migration_attest canary_resurrections", canary_res == 0, f"canary_resurrections={canary_res}", "ReplayMismatch")
    v.add("migration_attest org_comms_checkpoints", ckpt_match is True, f"org_comms_checkpoints_matched={ckpt_match}", "ManifestMismatch")
    return v


def _inspect_node(node: Any, counts: list[int]) -> None:
    if isinstance(node, dict):
        for k, val in node.items():
            if k.lower() in _DISALLOWED_PLAINTEXT_KEYS:
                counts[1] += 1
            if k in _KEYED_COMMIT_FIELDS and isinstance(val, str) and val and not is_prefixed_hex(val, "hmac256:"):
                counts[0] += 1
            _inspect_node(val, counts)
    elif isinstance(node, list):
        for item in node:
            _inspect_node(item, counts)


def audit_egress_events_bytes(
    events_jsonl_bytes: bytes,
    sentinels: Sequence[str] = (),
    turns: int | None = None,
) -> dict[str, Any]:
    wire_text = events_jsonl_bytes.decode("utf-8")
    plaintext_leaks = 0
    bare_unsalted = 0
    for s in sentinels:
        if s and s in wire_text:
            plaintext_leaks += 1
        if s and sha256_hex(s.encode("utf-8")) in wire_text.lower():
            bare_unsalted += 1
    if _SIN_RE.search(wire_text):
        plaintext_leaks += 1
    counts = [bare_unsalted, 0]
    envelopes_checked = 0
    for line in wire_text.split("\n"):
        if not line.strip():
            continue
        envelopes_checked += 1
        _inspect_node(parse_json(line.encode("utf-8")), counts)
    bare_unsalted, disallowed_keys = counts
    ok = envelopes_checked > 0 and plaintext_leaks == 0 and bare_unsalted == 0 and disallowed_keys == 0
    return {
        "allow_listed_facets_only": disallowed_keys == 0,
        "bare_unsalted_hashes": bare_unsalted,
        "disallowed_keys": disallowed_keys,
        "envelopes_checked": envelopes_checked,
        "mode": "dry-run",
        "ok": ok,
        "plaintext_leaks": plaintext_leaks,
        "sentinels_checked": len(sentinels),
        "turns": turns if turns is not None else envelopes_checked,
    }


def run_egress_dry_run(turns: int = 100) -> dict[str, Any]:
    if not (1 <= turns <= 100_000):
        raise KeyledgeFormatError("turns must be between 1 and 100000")
    blind_key = b"keyledge-dryrun-blinding-key-32b"
    ns_id = "ns:seat.4724df9b-3f94-4ed3-8bc9-c8700dc55baf"
    prev = GENESIS_HASH
    lines: list[str] = []
    sentinels: list[str] = []
    seq = 0

    def append_env(kind: str, payload: dict[str, Any]) -> None:
        nonlocal prev, seq
        body = {
            "$schema": ENVELOPE_SCHEMA_URL,
            "kind": kind,
            "ns_id": ns_id,
            "payload": payload,
            "schema": ENVELOPE_SCHEMA_V1,
            "scope_tier": "seat",
            "seq": seq,
            "stream_id": "agent:egress-dryrun",
            "tenant_id": "tnt_egress_dryrun",
            "tx_time": "2027-03-20T09:00:00Z",
            "valid_time": "2027-03-20T09:00:00Z",
        }
        h = chain_hash(prev, body)
        env = dict(body, hash=f"sha256:{h}", prev_hash=prev)
        lines.append(canonical_json_str(env))
        prev = h
        seq += 1

    for i in range(turns):
        sin = f"914-{i:03d}-{(i * 7) % 1000:03d}"
        acct = f"CA-ACCT-00419-{i:06d}"
        name = f"ClientTremblay{i:05d}"
        prompt = f"Approve EFT transfer {100000 + i * 137} CAD for {name}"
        sentinels.extend((sin, acct, name, prompt))

        append_env("assert", {
            "attribute_tag": "bank_account",
            "belief_id": f"blf_dry_{i:05d}",
            "source_id": "src_crm_dry",
            "subject_commit": commit_value(blind_key, "assert", "subject", name),
            "value_commit": commit_value(blind_key, "assert", "value", acct),
        })
        commits = {
            "account": commit_value(blind_key, "action", "account", acct),
            "prompt": commit_value(blind_key, "action", "prompt", prompt),
            "sin": commit_value(blind_key, "action", "sin", sin),
        }
        root, _ = build_field_tree(commits)
        append_env("action", {
            "action_class": "payment.schedule_eft",
            "action_id": f"act_dry_{i:05d}",
            "actor_commit": commit_value(blind_key, "action", "actor", name),
            "epoch_fence": {"fence_mode": "shadow", "observed_epoch": 1, "required_epoch": 1, "verdict": "allow"},
            "field_merkle_root": root,
            "impact_tier": "high",
            "relied_on": [f"blf_dry_{i:05d}"],
        })
    return audit_egress_events_bytes(("\n".join(lines) + "\n").encode("utf-8"), sentinels, turns)
