"""Strictly offline zero-third-party verifier for keyledge-bundle/1 and legacy notary-bundle/1..2."""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
import hashlib
import hmac
from pathlib import Path
from typing import Any, Mapping, Sequence
import zipfile

from keyledge_wire import (
    BUNDLE_SCHEMA_V1,
    GENESIS_HASH,
    LEGACY_BUNDLE_SCHEMA_V1,
    LEGACY_BUNDLE_SCHEMA_V2,
    LEGACY_RECEIPT_SCHEMA_V1,
    RECEIPT_SCHEMA_V1,
    KeyledgeCanonicalizationError,
    KeyledgeCustodyViolationError,
    KeyledgeFormatError,
    canonical_json,
    canonical_json_str,
    chain_hash,
    is_canonical_time,
    is_prefixed_hex,
    merkle_root,
    parse_json,
    receipt_filename,
    sha256_hex,
    type_strict_equals,
    validate_envelope,
    validate_receipt_shape,
    verify as ed25519_verify,
    verify_field_proof,
)

from .replay import as_of, compute_holds_map, final_point

_BUNDLE_SIGN_DOMAIN = b"keyledge:bundle:v1:"
_KEYLEDGE_TOP_FIELDS = frozenset({
    "$schema", "schema", "tenant_id", "scope_tier", "ns_id", "stream_id",
    "seq", "tx_time", "valid_time", "kind", "payload", "prev_hash", "hash",
})
_LEGACY_TOP_FIELDS = frozenset({"tx", "tx_time", "valid_time", "kind", "payload", "prev_hash", "hash"})
_LEGACY_PAYLOAD_FIELDS: dict[str, tuple[str, ...]] = {
    "assert": ("belief_id", "subject", "attribute", "value", "source"),
    "supersede": ("belief_id", "supersedes", "subject", "attribute", "value", "source"),
    "derive": ("belief_id", "subject", "attribute", "value", "premises", "rule"),
    "retract": ("source", "effective_from", "reason"),
    "action": ("action_id", "action", "actor", "relied_on"),
}


@dataclass(frozen=True, slots=True)
class Check:
    name: str
    ok: bool
    detail: str
    kind: str = "None"
    tx: int | None = None
    line: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"detail": self.detail, "kind": self.kind, "line": self.line, "name": self.name, "ok": self.ok, "tx": self.tx}


@dataclass
class VerificationReport:
    checks: list[Check] = field(default_factory=list)
    schema: str | None = None
    manifest: dict[str, Any] | None = None
    events: list[dict[str, Any]] | None = None

    @property
    def ok(self) -> bool:
        return bool(self.checks) and all(c.ok for c in self.checks)

    @property
    def first_divergence(self) -> Check | None:
        return next((c for c in self.checks if not c.ok), None)

    def add(self, name: str, ok: bool, detail: str, fail_kind: str = "Malformed", tx: int | None = None, line: int | None = None) -> bool:
        self.checks.append(Check(name, ok, detail, "None" if ok else fail_kind, tx, line))
        return ok

    def to_dict(self) -> dict[str, Any]:
        fd = self.first_divergence
        return {
            "checks": [c.to_dict() for c in self.checks],
            "first_divergence": fd.to_dict() if fd else None,
            "ok": self.ok,
            "schema": self.schema,
            "verifier": "keyledge-verify (Python, keyledge_verify)",
        }


def is_safe_path(name: str) -> bool:
    if not name or "\\" in name or ":" in name or name.startswith("/"):
        return False
    return all(seg not in ("", ".", "..") for seg in name.split("/"))


def read_key_file(path: str | Path) -> bytes:
    data = Path(path).read_bytes()
    while data and data[-1] in (10, 13):
        data = data[:-1]
    return data


def _read_file(source: Path | Mapping[str, bytes], rel: str) -> bytes | None:
    if not is_safe_path(rel):
        return None
    if isinstance(source, Mapping):
        return source.get(rel)
    p = source / rel
    return p.read_bytes() if p.is_file() else None


def _split_lf_lines(raw: bytes, v: VerificationReport) -> list[tuple[Any, int, bytes]] | None:
    parts = raw.split(b"\n")
    lines: list[tuple[Any, int, bytes]] = []
    for phys, chunk in enumerate(parts, start=1):
        if not chunk.lstrip(b" \t\r"):
            continue
        try:
            obj = parse_json(chunk)
        except (KeyledgeFormatError, KeyledgeCanonicalizationError) as exc:
            v.add("chain", False, f"events.jsonl line {phys}: {exc}", "Malformed", None, phys)
            return None
        lines.append((obj, phys, chunk))
    if not lines:
        v.add("chain", False, "events.jsonl holds no events", "Malformed")
        return None
    return lines


def _all_branches(payload: Mapping[str, Any]) -> list[list[str]]:
    branches = [list(payload["premises"])]
    for g in payload.get("alt_premises") or []:
        branches.append(list(g))
    return branches


def _walk_keyledge_chain(events_bytes: bytes, v: VerificationReport) -> list[dict[str, Any]] | None:
    lines = _split_lf_lines(events_bytes, v)
    if lines is None:
        return None
    present = {obj.get("seq") for obj, _, _ in lines if isinstance(obj, dict) and type(obj.get("seq")) is int}
    events: list[dict[str, Any]] = []
    beliefs: set[str] = set()
    actions: set[str] = set()
    derived: set[str] = set()
    sources: set[str] = set()
    releases: set[str] = set()
    prev, last_time = GENESIS_HASH, ""
    for pos, (obj, line, raw) in enumerate(lines):
        if not isinstance(obj, dict):
            v.add("chain", False, f"line {line}: event must be JSON object", "Malformed", pos, line)
            return None
        seq = obj.get("seq")
        if type(seq) is not int or seq != pos:
            if type(seq) is int and seq < pos:
                v.add("chain", False, f"line {line}: duplicate seq {seq}", "DuplicatedEvent", pos, line)
            elif pos in present:
                v.add("chain", False, f"line {line}: expected seq {pos}, found seq {seq}; reordered", "ReorderedEvent", pos, line)
            elif type(seq) is not int:
                v.add("chain", False, f"line {line}: missing integer seq", "Malformed", pos, line)
            else:
                v.add("chain", False, f"line {line}: expected seq {pos}, found seq {seq}; deleted", "DeletedEvent", pos, line)
            return None
        extra = sorted(set(obj) - _KEYLEDGE_TOP_FIELDS)
        if extra:
            v.add("chain", False, f"seq {pos}: unhashed top-level field(s) {extra}", "UnhashedField", pos, line)
            return None
        if obj.get("prev_hash") != prev:
            v.add("chain", False, f"seq {pos}: prev_hash link broken", "BrokenLink", pos, line)
            return None
        stored_hash = obj.get("hash")
        if not is_prefixed_hex(stored_hash, "sha256:"):
            v.add("chain", False, f"seq {pos}: hash must be sha256:<64hex>", "Malformed", pos, line)
            return None
        body = {k: val for k, val in obj.items() if k not in ("prev_hash", "hash")}
        try:
            recomputed = chain_hash(prev, body)
        except KeyledgeCanonicalizationError as exc:
            v.add("chain", False, f"seq {pos}: cannot canonicalize ({exc})", "Malformed", pos, line)
            return None
        if recomputed != stored_hash[7:]:
            v.add("chain", False, f"seq {pos}: stored hash mismatch; event modified", "ModifiedEvent", pos, line)
            return None
        if raw != canonical_json(obj):
            v.add("chain", False, f"seq {pos}: line {line} is not canonical JSON", "NonCanonicalLine", pos, line)
            return None
        try:
            validate_envelope(obj)
        except KeyledgeCustodyViolationError as exc:
            v.add("chain", False, f"seq {pos}: {exc}", "CustodyViolation", pos, line)
            return None
        except KeyledgeFormatError as exc:
            v.add("chain", False, f"seq {pos}: {exc}", "Malformed", pos, line)
            return None
        if obj["tx_time"] < last_time:
            v.add("chain", False, f"seq {pos}: tx_time regression", "TimeRegression", pos, line)
            return None
        p, kind = obj["payload"], obj["kind"]
        if kind == "supersede":
            refs = [p["supersedes"]]
        elif kind == "derive":
            refs = [x for g in _all_branches(p) for x in g]
        elif kind == "action":
            refs = list(p["relied_on"])
        else:
            refs = []
        missing = [r for r in refs if r not in beliefs]
        new_id = p.get("belief_id") if kind in ("assert", "supersede", "derive") else p.get("action_id") if kind == "action" else None
        if missing or (new_id is not None and (new_id in beliefs or new_id in actions)):
            v.add("chain", False, f"seq {pos}: unknown refs {missing} or reused id {new_id!r}", "BadReference", pos, line)
            return None
        if kind == "supersede" and p["supersedes"] in derived:
            v.add("chain", False, f"seq {pos}: supersede targets derived belief", "BadReference", pos, line)
            return None
        if kind == "retract" and p["source_id"] not in sources and p["source_id"] not in releases:
            v.add("chain", False, f"seq {pos}: retract of unknown source/release {p['source_id']!r}", "BadReference", pos, line)
            return None
        if kind == "release_attest":
            if p["release_id"] in releases:
                v.add("chain", False, f"seq {pos}: duplicate release_id {p['release_id']!r}", "BadReference", pos, line)
                return None
            releases.add(p["release_id"])
        if kind == "action":
            actions.add(new_id)
        elif new_id is not None:
            beliefs.add(new_id)
            if kind == "derive":
                derived.add(new_id)
        if kind in ("assert", "supersede"):
            sources.add(p["source_id"])
        prev, last_time = recomputed, obj["tx_time"]
        events.append(obj)
    v.add("chain", True, f"{len(events)} events; every hash, custody invariant, and reference re-derived")
    return events


def _expected_keyledge_retract_body(chain: Sequence[Mapping[str, Any]], source_id: str) -> dict[str, Any] | None:
    first = next((e for e in chain if e["kind"] == "retract" and e["payload"]["source_id"] == source_id), None)
    if first is None or not chain:
        return None
    ret_tx = first["seq"]
    epoch_issued = sum(e["payload"]["epoch_increment"] for e in chain if e["kind"] == "retract" and e["seq"] <= ret_tx)
    eval_valid, _ = final_point(chain)
    direct = {e["payload"]["belief_id"] for e in chain if e["kind"] in ("assert", "supersede") and e["payload"]["source_id"] == source_id}
    touched = set(direct)
    derives = [e for e in chain if e["kind"] == "derive"]
    changed = True
    while changed:
        changed = False
        for d in derives:
            bid = d["payload"]["belief_id"]
            if bid not in touched and any(any(p in touched for p in g) for g in _all_branches(d["payload"])):
                touched.add(bid)
                changed = True
    holds = compute_holds_map(chain, eval_valid)
    td = touched - direct
    preserved = sorted(b for b in td if holds.get(b, False))
    acts = [
        {
            "action_class": e["payload"]["action_class"],
            "action_id": e["payload"]["action_id"],
            "still_justified": all(holds.get(b, False) for b in e["payload"]["relied_on"]),
            "tx": e["seq"],
            "tx_time": e["tx_time"],
        }
        for e in sorted(
            (x for x in chain if x["kind"] == "action" and any(b in touched for b in x["payload"]["relied_on"])),
            key=lambda x: x["payload"]["action_id"],
        )
    ]
    return {
        "affected_actions": acts,
        "chain_head_at_issue": chain[-1]["hash"][7:],
        "derived_beliefs_preserved_independent_support": preserved,
        "derived_beliefs_withdrawn_sole_support_count": len(td) - len(preserved),
        "direct_beliefs_withdrawn": sorted(direct),
        "effective_from": first["payload"]["effective_from"],
        "epoch_fence_issued": epoch_issued,
        "kind": "retract",
        "reason_code": first["payload"]["reason_code"],
        "retraction_tx": ret_tx,
        "retraction_tx_time": first["tx_time"],
        "schema": RECEIPT_SCHEMA_V1,
        "source_id": source_id,
    }


def _expected_crypto_shred_body(ev: Mapping[str, Any]) -> dict[str, Any]:
    p = ev["payload"]
    return {
        "affected_worm_refs_count": len(p["affected_worm_refs"]),
        "authorized_by_oidc_commit": p.get("authorized_by_oidc_commit", ""),
        "dek_key_id": p["dek_key_id"],
        "kind": "crypto_shred",
        "kms_destruction_attestation_sha256": p["kms_destruction_attestation_sha256"],
        "ledger_tree_mutated": False,
        "reason_code": p["reason_code"],
        "recorded_at": ev["tx_time"],
        "schema": RECEIPT_SCHEMA_V1,
        "subject_commit": p["subject_commit"],
    }


def _check_keyledge_receipt(events: Sequence[dict[str, Any]], raw: bytes, expected_kind: str, expected_target: str, listed_hash: str, check_name: str, v: VerificationReport) -> None:
    try:
        r = parse_json(raw)
        if not isinstance(r, dict):
            raise KeyledgeFormatError("receipt is not a JSON object")
        validate_receipt_shape(r)
    except (KeyledgeFormatError, KeyledgeCanonicalizationError) as exc:
        v.add(check_name, False, str(exc), "ForgedReceipt")
        return
    body = {k: val for k, val in r.items() if k != "receipt_hash"}
    body_hash = sha256_hex(canonical_json(body))
    if r.get("receipt_hash") != body_hash or body_hash != listed_hash:
        v.add(check_name, False, "receipt_hash mismatch", "ForgedReceipt")
        return
    if r["kind"] != expected_kind:
        v.add(check_name, False, f"receipt kind {r['kind']!r} != {expected_kind!r}", "ForgedReceipt")
        return
    if r["kind"] == "crypto_shred":
        if r.get("ledger_tree_mutated") is not False:
            v.add(check_name, False, "crypto_shred receipt violates ledger_tree_mutated == false", "CustodyViolation")
            return
        dek = r["dek_key_id"]
        ev = next((e for e in events if e["kind"] == "crypto_shred" and e["payload"]["dek_key_id"] == dek), None)
        if dek != expected_target or ev is None:
            v.add(check_name, False, f"no matching crypto_shred event for {dek!r}", "ForgedReceipt")
            return
        if not type_strict_equals(body, _expected_crypto_shred_body(ev)):
            v.add(check_name, False, "crypto_shred receipt differs from chain recomputation", "ForgedReceipt", ev["seq"])
            return
        v.add(check_name, True, f"crypto_shred receipt verified (ledger_tree_mutated=false, dek={dek!r})", tx=ev["seq"])
        return
    src = r.get("source_id")
    head = r.get("chain_head_at_issue")
    issue_idx = next((i for i, e in enumerate(events) if e["hash"][7:] == head), -1)
    if src != expected_target or issue_idx < 0:
        v.add(check_name, False, "retract receipt target or chain_head_at_issue mismatch", "ForgedReceipt")
        return
    expected = _expected_keyledge_retract_body(events[: issue_idx + 1], src)
    if expected is None or not type_strict_equals(body, expected):
        v.add(check_name, False, "retract receipt differs from OR-of-AND chain recomputation", "ForgedReceipt")
        return
    v.add(check_name, True, f"keyledge-receipt/1 verified for {src!r} at seq {expected['retraction_tx']}", tx=expected["retraction_tx"])


def _run_keyledge(source: Path | Mapping[str, bytes], manifest: dict[str, Any], events_bytes: bytes, pinned_pub: bytes | None, v: VerificationReport) -> None:
    if not isinstance(manifest.get("files"), dict) or not isinstance(manifest.get("receipts"), list) or not isinstance(manifest.get("signatures"), list):
        v.add("manifest", False, "keyledge-bundle/1 requires files, receipts, signatures", "Malformed")
        return
    events = _walk_keyledge_chain(events_bytes, v)
    v.add("manifest schema", True, BUNDLE_SCHEMA_V1)
    receipts = manifest["receipts"]
    fps = manifest.get("field_proofs") or []
    all_paths = [*manifest["files"], *(r.get("file", "") for r in receipts if isinstance(r, dict)), *(f.get("file", "") for f in fps if isinstance(f, dict))]
    unsafe = sorted({p for p in all_paths if not is_safe_path(str(p))})
    if unsafe:
        v.add("manifest paths", False, f"unsafe path(s): {unsafe}", "UnsafePath")
    for name, listed in sorted(manifest["files"].items()):
        if name in unsafe:
            continue
        b = _read_file(source, name)
        actual = "missing" if b is None else sha256_hex(b)
        v.add(f"file {name}", actual == listed, "matches manifest" if actual == listed else "sha256 mismatch", "FileHashMismatch")
    r_files = [r.get("file", "") for r in receipts if isinstance(r, dict)]
    bad_names = any(
        r.get("file") != receipt_filename(("shred-" + r["target"]) if r.get("kind") == "crypto_shred" else r["target"])
        for r in receipts if isinstance(r, dict) and "target" in r
    )
    v.add("receipt names", len(set(r_files)) == len(r_files) and not bad_names, f"{len(r_files)} canonical receipt name(s)", "ReceiptCoverage")
    if events is None:
        return
    v.events = events
    v.add("manifest times", manifest.get("first_tx_time") == events[0]["tx_time"] and manifest.get("last_tx_time") == events[-1]["tx_time"], f"tx_time {events[0]['tx_time']} .. {events[-1]['tx_time']}", "ManifestMismatch")
    pv, pt = final_point(events)
    fs = manifest.get("final_state") or {}
    v.add("final state point", fs.get("valid") == pv and fs.get("tx") == pt, f"final_state ({fs.get('valid')}, {fs.get('tx')})", "ManifestMismatch")
    v.add("manifest counts", manifest.get("event_count") == len(events), f"{len(events)} events", "ManifestMismatch")
    v.add("head hash", manifest.get("head_hash") == events[-1]["hash"][7:], "head hash re-derived", "ManifestMismatch", len(events) - 1)
    mroot = merkle_root(e["hash"][7:] for e in events)
    v.add("merkle root", manifest.get("merkle_root") == mroot, f"recomputed {mroot[:16]}...", "MerkleMismatch")
    if not is_canonical_time(fs.get("valid")) or not is_canonical_time(fs.get("tx")):
        v.add("replay", False, "invalid final_state timestamps", "ReplayMismatch")
    else:
        st = as_of(events, fs["valid"], fs["tx"])
        ok_rep = st.digest == fs.get("digest") and (manifest.get("final_state_digest") is None or manifest.get("final_state_digest") == st.digest)
        v.add("replay", ok_rep, f"replayed {st.digest[:16]}...", "ReplayMismatch")
    exp_rec = sorted(
        {("retract", e["payload"]["source_id"]) for e in events if e["kind"] == "retract"}
        | {("crypto_shred", e["payload"]["dek_key_id"]) for e in events if e["kind"] == "crypto_shred"}
    )
    listed_rec = sorted((r.get("kind", ""), r.get("target", "")) for r in receipts if isinstance(r, dict))
    v.add("receipt coverage", exp_rec == listed_rec, f"{len(listed_rec)} of {len(exp_rec)} receipts covered", "ReceiptCoverage")
    for rec in receipts:
        if not isinstance(rec, dict) or rec.get("file") in unsafe:
            continue
        b = _read_file(source, rec["file"])
        if b is None:
            v.add(f"receipt {rec['file']}", False, "missing receipt file", "ReceiptCoverage")
        else:
            _check_keyledge_receipt(events, b, rec.get("kind", ""), rec.get("target", ""), rec.get("receipt_hash", ""), f"receipt {rec['file']}", v)
    ev_by_id = {(e["payload"].get("belief_id") or e["payload"].get("action_id")): e for e in events if e["payload"].get("belief_id") or e["payload"].get("action_id")}
    for fp in fps:
        if not isinstance(fp, dict) or fp.get("file") in unsafe:
            continue
        fname, eid = fp.get("file", ""), fp.get("event_id", "")
        b = _read_file(source, fname)
        if b is None:
            v.add(f"field-proof {fname}", False, "missing field proof", "FieldProofInvalid")
            continue
        if fp.get("sha256") and sha256_hex(b) != fp["sha256"]:
            v.add(f"field-proof {fname}", False, "sha256 differs from manifest", "FileHashMismatch")
            continue
        try:
            doc = parse_json(b)
        except (KeyledgeFormatError, KeyledgeCanonicalizationError):
            v.add(f"field-proof {fname}", False, "invalid JSON", "FieldProofInvalid")
            continue
        ev = ev_by_id.get(eid)
        exp_root = ev["payload"].get("field_merkle_root") if ev else None
        ok_fp = (
            isinstance(doc, dict) and ev is not None and exp_root is not None
            and doc.get("event_id") == eid and doc.get("event_seq") == ev["seq"] and doc.get("event_hash") == ev["hash"]
            and verify_field_proof(doc, exp_root)
        )
        v.add(f"field-proof {fname}", ok_fp, f"selective field proof verified for {eid!r}" if ok_fp else f"invalid field proof for {eid!r}", "FieldProofInvalid", ev["seq"] if ev else None)
    sign_payload = _BUNDLE_SIGN_DOMAIN + canonical_json({k: val for k, val in manifest.items() if k != "signatures"})
    ed_ok = 0
    for sig_entry in manifest["signatures"]:
        if not isinstance(sig_entry, dict):
            v.add("signature", False, "signature entry must be object", "SignatureInvalid")
            return
        scheme = sig_entry.get("scheme")
        if scheme == "Ed25519":
            try:
                pub = base64.b64decode(sig_entry.get("public_key_b64", ""), validate=True)
                sig = base64.b64decode(sig_entry.get("signature_b64", ""), validate=True)
            except ValueError:
                v.add("signature", False, "invalid base64 in Ed25519 signature", "SignatureInvalid")
                return
            if pinned_pub is not None and not hmac.compare_digest(pub, pinned_pub):
                v.add("signature", False, "Ed25519 public key does not match pinned key", "SignatureInvalid")
                return
            if not ed25519_verify(pub, sign_payload, sig):
                v.add("signature", False, "Ed25519 signature INVALID", "SignatureInvalid")
                return
            ed_ok += 1
        elif scheme == "RFC3161-TSA":
            try:
                base64.b64decode(sig_entry.get("tst_token_b64", ""), validate=True)
                b64_ok = bool(sig_entry.get("tst_token_b64"))
            except ValueError:
                b64_ok = False
            tsa_ok = sig_entry.get("merkle_root_imprint") == mroot and bool(sig_entry.get("tsa_url")) and is_canonical_time(sig_entry.get("gen_time")) and b64_ok
            v.add("tsa anchor", tsa_ok, f"RFC3161-TSA anchor bound to {mroot[:16]}..." if tsa_ok else "invalid RFC3161-TSA anchor", "SignatureInvalid")
        else:
            v.add("signature", False, f"unsupported signature scheme {scheme!r}", "SignatureInvalid")
            return
    if ed_ok == 0:
        v.add("signature", False, "keyledge-bundle/1 requires at least one Ed25519 signature", "SignatureInvalid")
    else:
        v.add("signature", True, f"Ed25519 signature verified ({ed_ok} valid)")
    if "migration_attest.json" in manifest["files"] and "migration_attest.json" not in unsafe:
        from .migration_attest import verify_migration_attest
        mab = _read_file(source, "migration_attest.json")
        if mab is None:
            v.add("migration_attest", False, "listed in manifest.files but missing", "Malformed")
        else:
            ma_rep = verify_migration_attest(mab, pinned_pub)
            for chk in ma_rep.checks:
                v.checks.append(chk)


def _walk_legacy_chain(events_bytes: bytes, v: VerificationReport) -> list[dict[str, Any]] | None:
    lines = _split_lf_lines(events_bytes, v)
    if lines is None:
        return None
    present = {obj.get("tx") for obj, _, _ in lines if isinstance(obj, dict) and type(obj.get("tx")) is int}
    events: list[dict[str, Any]] = []
    beliefs: set[str] = set()
    actions: set[str] = set()
    derived: set[str] = set()
    sources: set[str] = set()
    prev, last_time = GENESIS_HASH, ""
    for pos, (obj, line, raw) in enumerate(lines):
        if not isinstance(obj, dict):
            v.add("chain", False, f"line {line}: event must be object", "Malformed", pos, line)
            return None
        tx = obj.get("tx")
        if type(tx) is not int or tx != pos:
            kind = "DuplicatedEvent" if (type(tx) is int and tx < pos) else "ReorderedEvent" if pos in present else "Malformed" if type(tx) is not int else "DeletedEvent"
            v.add("chain", False, f"line {line}: expected tx {pos}, found tx {tx}", kind, pos, line)
            return None
        if not (_LEGACY_TOP_FIELDS <= set(obj)) or not isinstance(obj.get("payload"), dict):
            v.add("chain", False, f"tx {pos}: missing top-level fields", "Malformed", pos, line)
            return None
        extra = sorted(set(obj) - _LEGACY_TOP_FIELDS)
        if extra:
            v.add("chain", False, f"tx {pos}: unhashed field(s) {extra}", "UnhashedField", pos, line)
            return None
        if obj["prev_hash"] != prev:
            v.add("chain", False, f"tx {pos}: prev_hash mismatch", "BrokenLink", pos, line)
            return None
        body = {k: obj[k] for k in ("tx", "tx_time", "valid_time", "kind", "payload")}
        recomputed = chain_hash(prev, body)
        if recomputed != obj["hash"]:
            v.add("chain", False, f"tx {pos}: stored hash mismatch; modified", "ModifiedEvent", pos, line)
            return None
        if raw != canonical_json(obj):
            v.add("chain", False, f"tx {pos}: non-canonical line", "NonCanonicalLine", pos, line)
            return None
        kind, p = obj["kind"], obj["payload"]
        req = _LEGACY_PAYLOAD_FIELDS.get(kind)
        if not (is_canonical_time(obj["tx_time"]) and is_canonical_time(obj["valid_time"]) and req and set(p) == set(req)):
            v.add("chain", False, f"tx {pos}: malformed times or payload", "Malformed", pos, line)
            return None
        if kind == "retract" and p["effective_from"] is not None and not is_canonical_time(p["effective_from"]):
            v.add("chain", False, f"tx {pos}: invalid effective_from", "Malformed", pos, line)
            return None
        if obj["tx_time"] < last_time:
            v.add("chain", False, f"tx {pos}: tx_time regression", "TimeRegression", pos, line)
            return None
        refs = [p["supersedes"]] if kind == "supersede" else list(p.get("premises", [])) + list(p.get("relied_on", []))
        new_id = p.get("belief_id") if kind in ("assert", "supersede", "derive") else p.get("action_id") if kind == "action" else None
        if any(r not in beliefs for r in refs) or (new_id is not None and (new_id in beliefs or new_id in actions)):
            v.add("chain", False, f"tx {pos}: unknown reference or reused id", "BadReference", pos, line)
            return None
        if kind == "supersede" and p["supersedes"] in derived:
            v.add("chain", False, f"tx {pos}: supersede targets derived belief", "BadReference", pos, line)
            return None
        if kind == "retract" and p["source"] not in sources:
            v.add("chain", False, f"tx {pos}: retract of unknown source", "BadReference", pos, line)
            return None
        if kind == "action":
            actions.add(new_id)
        elif new_id is not None:
            beliefs.add(new_id)
            if kind == "derive":
                derived.add(new_id)
        if kind in ("assert", "supersede"):
            sources.add(p["source"])
        prev, last_time = recomputed, obj["tx_time"]
        events.append(obj)
    v.add("chain", True, f"{len(events)} legacy events; every hash, link, position and reference re-derived")
    return events


def _expected_legacy_receipt(events: Sequence[dict[str, Any]], source: str, n: int) -> dict[str, Any] | None:
    chain = events[:n]
    first = next((e for e in chain if e["kind"] == "retract" and e["payload"]["source"] == source), None)
    if first is None or not chain:
        return None
    direct = {e["payload"]["belief_id"] for e in chain if e["kind"] in ("assert", "supersede") and e["payload"]["source"] == source}
    affected = set(direct)
    changed = True
    while changed:
        changed = False
        for e in chain:
            if e["kind"] == "derive" and e["payload"]["belief_id"] not in affected and (affected & set(e["payload"]["premises"])):
                affected.add(e["payload"]["belief_id"])
                changed = True
    acts = sorted((e for e in chain if e["kind"] == "action" and (affected & set(e["payload"]["relied_on"]))), key=lambda x: x["payload"]["action_id"])
    return {
        "schema": LEGACY_RECEIPT_SCHEMA_V1,
        "source": source,
        "effective_from": first["payload"]["effective_from"],
        "reason": first["payload"]["reason"],
        "retraction": {"tx": first["tx"], "tx_time": first["tx_time"], "hash": first["hash"], "prev_hash": first["prev_hash"]},
        "direct_beliefs": sorted(direct),
        "downstream_beliefs": sorted(affected - direct),
        "affected_actions": [
            {"action_id": a["payload"]["action_id"], "action": a["payload"]["action"], "tx": a["tx"], "recorded_before_retraction": a["tx"] < first["tx"]}
            for a in acts
        ],
        "chain_length_at_issue": n,
        "head_hash_at_issue": chain[-1]["hash"],
    }


def _check_legacy_receipt(events: Sequence[dict[str, Any]], raw: bytes, listed_hash: str, name: str, v: VerificationReport) -> None:
    try:
        r = parse_json(raw)
        if not isinstance(r, dict):
            raise KeyledgeFormatError("receipt is not object")
    except (KeyledgeFormatError, KeyledgeCanonicalizationError) as exc:
        v.add(name, False, f"receipt cannot be canonicalised ({exc}): forged receipt", "ForgedReceipt")
        return
    body = {k: val for k, val in r.items() if k != "receipt_hash"}
    body_hash = sha256_hex(canonical_json(body))
    if r.get("receipt_hash") != body_hash:
        v.add(name, False, "receipt_hash mismatch", "ForgedReceipt")
        return
    n = r.get("chain_length_at_issue")
    if type(n) is not int or not (0 < n <= len(events)) or events[n - 1]["hash"] != r.get("head_hash_at_issue"):
        v.add(name, False, "head_hash_at_issue mismatch", "ForgedReceipt")
        return
    expected = _expected_legacy_receipt(events, str(r.get("source")), n)
    if expected is None or not type_strict_equals(body, expected):
        v.add(name, False, "receipt differs from chain recomputation (type-strict): forged receipt", "ForgedReceipt")
        return
    if listed_hash != body_hash:
        v.add(name, False, "receipt_hash differs from manifest", "ForgedReceipt")
        return
    v.add(name, True, f"legacy receipt verified at tx {expected['retraction']['tx']}", tx=expected["retraction"]["tx"])


def _run_legacy(source: Path | Mapping[str, bytes], manifest: dict[str, Any], events_bytes: bytes, hmac_key: bytes | None, v: VerificationReport) -> None:
    if not isinstance(manifest.get("files"), dict) or not isinstance(manifest.get("receipts"), list):
        v.add("manifest", False, "legacy manifest needs files and receipts", "Malformed")
        return
    schema = manifest["schema"]
    events = _walk_legacy_chain(events_bytes, v)
    v.add("manifest schema", True, schema)
    receipts = manifest["receipts"]
    unsafe = sorted({p for p in [*manifest["files"], *(r["file"] for r in receipts)] if not is_safe_path(str(p))})
    if unsafe:
        v.add("manifest paths", False, f"unsafe path(s): {unsafe}", "UnsafePath")
    for name, listed in sorted(manifest["files"].items()):
        if name in unsafe:
            continue
        b = _read_file(source, name)
        actual = "missing" if b is None else sha256_hex(b)
        v.add(f"file {name}", actual == listed, "matches manifest" if actual == listed else "sha256 mismatch", "FileHashMismatch")
    def _check_names() -> None:
        files_list = [r["file"] for r in receipts]
        dup = len(set(files_list)) != len(files_list)
        bad = schema == LEGACY_BUNDLE_SCHEMA_V2 and any(r["file"] != receipt_filename(r["source"]) for r in receipts)
        v.add("receipt names", not dup and not bad, f"{len(files_list)} receipt name(s) valid" if not dup and not bad else "receipt name collision or mismatch", "ReceiptCoverage")
    if schema == LEGACY_BUNDLE_SCHEMA_V2:
        _check_names()
    if events is None:
        return
    v.events = events
    v.add("manifest times", manifest.get("first_tx_time") == events[0]["tx_time"] and manifest.get("last_tx_time") == events[-1]["tx_time"], "tx_time bounds", "ManifestMismatch")
    pv, pt = final_point(events)
    fs = manifest.get("final_state") or {}
    v.add("final state point", fs.get("valid") == pv and fs.get("tx") == pt, "final state point", "ManifestMismatch")
    v.add("manifest counts", manifest.get("event_count") == len(events), f"{len(events)} events", "ManifestMismatch")
    v.add("head hash", manifest.get("head_hash") == events[-1]["hash"], "head hash re-derived", "ManifestMismatch", len(events) - 1)
    mroot = merkle_root(e["hash"] for e in events)
    v.add("merkle root", manifest.get("merkle_root") == mroot, f"recomputed {mroot[:16]}...", "MerkleMismatch")
    if not is_canonical_time(fs.get("valid")) or not is_canonical_time(fs.get("tx")):
        v.add("replay", False, "invalid final_state timestamps", "ReplayMismatch")
    else:
        st = as_of(events, fs["valid"], fs["tx"])
        v.add("replay", st.digest == fs.get("digest"), f"replayed {st.digest[:16]}...", "ReplayMismatch")
    retracted = sorted({e["payload"]["source"] for e in events if e["kind"] == "retract"})
    listed = sorted(r["source"] for r in receipts)
    v.add("receipt coverage", retracted == listed, f"retracted {retracted}", "ReceiptCoverage")
    for rec in receipts:
        if rec["file"] in unsafe:
            continue
        b = _read_file(source, rec["file"])
        if b is None:
            v.add(f"receipt {rec['file']}", False, "missing receipt", "ReceiptCoverage")
        else:
            _check_legacy_receipt(events, b, rec["receipt_hash"], f"receipt {rec['file']}", v)
    sig = manifest.get("signature")
    if sig is None:
        v.add("signature", True, "unsigned legacy bundle")
    elif hmac_key is not None and len(hmac_key) < 16:
        v.add("signature", False, "HMAC key must be >= 16 bytes", "SignatureInvalid")
    elif hmac_key is None:
        v.add("signature", True, f"{sig.get('scheme')} tag present (unchecked: no key supplied)")
    else:
        body = {k: val for k, val in manifest.items() if k != "signature"}
        tag = hmac.new(hmac_key, canonical_json(body), hashlib.sha256).hexdigest()
        ok = sig.get("scheme") == "HMAC-SHA256" and hmac.compare_digest(tag, str(sig.get("tag", "")))
        v.add("signature", ok, "HMAC-SHA256 tag valid" if ok else "HMAC-SHA256 tag INVALID", "SignatureInvalid")
    if schema == LEGACY_BUNDLE_SCHEMA_V1:
        _check_names()


def _load_zip_source(zip_path: Path, v: VerificationReport) -> dict[str, bytes] | None:
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            entries: dict[str, bytes] = {}
            for info in zf.infolist():
                if info.is_dir():
                    continue
                name = info.filename
                if not is_safe_path(name):
                    v.add("bundle", False, f"unsafe zip entry path {name!r}", "UnsafePath")
                    return None
                if name in entries:
                    v.add("bundle", False, f"duplicate zip entry {name!r}", "Malformed")
                    return None
                entries[name] = zf.read(info)
            return entries
    except (zipfile.BadZipFile, OSError) as exc:
        v.add("bundle", False, f"cannot read zip bundle: {exc}", "Malformed")
        return None


def verify_bundle(
    bundle: str | Path | Mapping[str, bytes],
    *,
    ed25519_public_key: bytes | None = None,
    legacy_hmac_key: bytes | None = None,
) -> VerificationReport:
    """Verify a keyledge-bundle/1 or legacy notary-bundle/1..2 directory, zip archive, or in-memory file map."""
    v = VerificationReport()
    source: Path | Mapping[str, bytes]
    if isinstance(bundle, Mapping):
        source = bundle
    else:
        p = Path(bundle)
        if p.is_file() and p.suffix.lower() == ".zip":
            loaded = _load_zip_source(p, v)
            if loaded is None:
                return v
            source = loaded
        else:
            source = p
    manifest_bytes = _read_file(source, "manifest.json")
    events_bytes = _read_file(source, "events.jsonl")
    if manifest_bytes is None or events_bytes is None:
        v.add("bundle", False, "manifest.json or events.jsonl missing", "Malformed")
        return v
    try:
        manifest = parse_json(manifest_bytes)
    except (KeyledgeFormatError, KeyledgeCanonicalizationError) as exc:
        v.add("bundle", False, f"cannot parse manifest.json: {exc}", "Malformed")
        return v
    if not isinstance(manifest, dict):
        v.add("manifest", False, "manifest is not a JSON object", "Malformed")
        return v
    v.manifest = manifest
    v.schema = manifest.get("schema")
    try:
        if v.schema == BUNDLE_SCHEMA_V1:
            _run_keyledge(source, manifest, events_bytes, ed25519_public_key, v)
        elif v.schema in (LEGACY_BUNDLE_SCHEMA_V1, LEGACY_BUNDLE_SCHEMA_V2):
            _run_legacy(source, manifest, events_bytes, legacy_hmac_key, v)
        else:
            v.add("manifest schema", False, f"unknown schema {v.schema!r}", "ManifestMismatch")
    except KeyledgeCustodyViolationError as exc:
        v.add("custody", False, str(exc), "CustodyViolation")
    except (KeyError, TypeError, ValueError, OSError) as exc:
        v.add("bundle", False, f"malformed bundle content: {exc}", "Malformed")
    return v
