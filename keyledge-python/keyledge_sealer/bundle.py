"""Deterministic Ed25519-signed keyledge-bundle/1 writer (byte-identical to C# KeyledgeBundleWriter)."""
from __future__ import annotations

import base64
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from keyledge_wire import (
    BUNDLE_SCHEMA_V1, RECEIPT_SCHEMA_V1, KeyledgeFormatError, build_field_proof,
    canonical_json, canonical_json_str, merkle_root, public_key_from_seed,
    receipt_filename, sha256_hex, sign as ed25519_sign, validate_envelope,
)

_BUNDLE_SIGN_DOMAIN = b"keyledge:bundle:v1:"


@dataclass(frozen=True, slots=True)
class TsaAnchorMetadata:
    tsa_url: str
    tst_token_b64: str
    gen_time: str


def _branches(p: Mapping[str, Any]) -> list[list[str]]:
    return [list(p["premises"]), *(list(g) for g in (p.get("alt_premises") or ()))]


def _retracted_map(known: Sequence[Mapping[str, Any]]) -> dict[str, str | None]:
    r: dict[str, str | None] = {}
    for e in known:
        if e["kind"] != "retract":
            continue
        src, eff = e["payload"]["source_id"], e["payload"]["effective_from"]
        r[src] = eff if src not in r else (None if eff is None or r[src] is None else min(eff, r[src]))
    return r


def _compute_holds(known: Sequence[Mapping[str, Any]], valid: str) -> dict[str, bool]:
    beliefs, sups = {}, {}
    for e in known:
        k, p = e["kind"], e["payload"]
        if k in ("assert", "supersede", "derive"):
            beliefs[p["belief_id"]] = e
        if k == "supersede":
            sups.setdefault(p["supersedes"], []).append(e)
    ret = _retracted_map(known)
    withdrawn = lambda s: s in ret and (ret[s] is None or ret[s] <= valid)
    memo: dict[str, bool] = {}

    def holds(bid: str) -> bool:
        if bid in memo:
            return memo[bid]
        e = beliefs.get(bid)
        if e is None or e["valid_time"] > valid:
            memo[bid] = False
        elif e["kind"] == "derive":
            memo[bid] = any(all(holds(x) for x in g) for g in _branches(e["payload"]))
        elif withdrawn(e["payload"]["source_id"]):
            memo[bid] = False
        else:
            memo[bid] = not any(s["valid_time"] <= valid and not withdrawn(s["payload"]["source_id"]) for s in sups.get(bid, ()))
        return memo[bid]

    for bid in beliefs:
        holds(bid)
    return memo


def _final_point(evs: Sequence[Mapping[str, Any]]) -> tuple[str, str]:
    pts = [e["valid_time"] for e in evs] + [e["payload"]["effective_from"] for e in evs if e["kind"] == "retract" and e["payload"]["effective_from"] is not None]
    return max(pts), evs[-1]["tx_time"]


def _replay_digest(evs: Sequence[Mapping[str, Any]], valid: str, tx: str) -> str:
    known = [e for e in evs if e["tx_time"] <= tx]
    holds, ret = _compute_holds(known, valid), _retracted_map(known)
    withdrawn = lambda s: s in ret and (ret[s] is None or ret[s] <= valid)
    beliefs = [{"attribute_tag": e["payload"]["attribute_tag"], "belief_id": e["payload"]["belief_id"], "kind": e["kind"], "subject_commit": e["payload"]["subject_commit"], "value_commit": e["payload"]["value_commit"]} for e in sorted((x for x in known if x["kind"] in ("assert", "supersede", "derive") and holds.get(x["payload"]["belief_id"], False)), key=lambda x: x["payload"]["belief_id"])]
    actions = [{"action_class": e["payload"]["action_class"], "action_id": e["payload"]["action_id"], "relied_on": list(e["payload"]["relied_on"]), "still_justified": all(holds.get(b, False) for b in e["payload"]["relied_on"])} for e in sorted((x for x in known if x["kind"] == "action" and x["valid_time"] <= valid), key=lambda x: x["payload"]["action_id"])]
    releases = [{"model_digest": e["payload"]["model_digest"], "product_id": e["payload"]["product_id"], "release_id": e["payload"]["release_id"], "vendor_id": e["payload"]["vendor_id"], "withdrawn": withdrawn(e["payload"]["release_id"])} for e in sorted((x for x in known if x["kind"] == "release_attest" and x["valid_time"] <= valid), key=lambda x: x["payload"]["release_id"])]
    shredded = sorted({e["payload"]["dek_key_id"] for e in known if e["kind"] == "crypto_shred" and e["valid_time"] <= valid})
    return sha256_hex(canonical_json({"actions": actions, "beliefs": beliefs, "releases": releases, "shredded_deks": shredded, "tx": tx, "valid": valid}))


def _build_retract_receipt(chain: Sequence[Mapping[str, Any]], source_id: str, chain_head: str, eval_valid: str) -> dict[str, Any]:
    first = next(e for e in chain if e["kind"] == "retract" and e["payload"]["source_id"] == source_id)
    ret_tx = first["seq"]
    epoch_issued = sum(e["payload"]["epoch_increment"] for e in chain if e["kind"] == "retract" and e["seq"] <= ret_tx)
    direct = {e["payload"]["belief_id"] for e in chain if e["kind"] in ("assert", "supersede") and e["payload"]["source_id"] == source_id}
    touched, derives, changed = set(direct), [e for e in chain if e["kind"] == "derive"], True
    while changed:
        changed = False
        for d in derives:
            bid = d["payload"]["belief_id"]
            if bid not in touched and any(any(p in touched for p in g) for g in _branches(d["payload"])):
                touched.add(bid)
                changed = True
    holds = _compute_holds(chain, eval_valid)
    td = touched - direct
    preserved = sorted(b for b in td if holds.get(b, False))
    acts = [{"action_class": e["payload"]["action_class"], "action_id": e["payload"]["action_id"], "still_justified": all(holds.get(b, False) for b in e["payload"]["relied_on"]), "tx": e["seq"], "tx_time": e["tx_time"]} for e in sorted((x for x in chain if x["kind"] == "action" and any(b in touched for b in x["payload"]["relied_on"])), key=lambda x: x["payload"]["action_id"])]
    body: dict[str, Any] = {
        "affected_actions": acts, "chain_head_at_issue": chain_head,
        "derived_beliefs_preserved_independent_support": preserved, "derived_beliefs_withdrawn_sole_support_count": len(td) - len(preserved),
        "direct_beliefs_withdrawn": sorted(direct), "effective_from": first["payload"]["effective_from"],
        "epoch_fence_issued": epoch_issued, "kind": "retract", "reason_code": first["payload"]["reason_code"],
        "retraction_tx": ret_tx, "retraction_tx_time": first["tx_time"], "schema": RECEIPT_SCHEMA_V1, "source_id": source_id,
    }
    return dict(body, receipt_hash=sha256_hex(canonical_json(body)))


def _build_crypto_shred_receipt(ev: Mapping[str, Any]) -> dict[str, Any]:
    p = ev["payload"]
    body: dict[str, Any] = {
        "affected_worm_refs_count": len(p["affected_worm_refs"]), "authorized_by_oidc_commit": p.get("authorized_by_oidc_commit", ""),
        "dek_key_id": p["dek_key_id"], "kind": "crypto_shred",
        "kms_destruction_attestation_sha256": p["kms_destruction_attestation_sha256"], "ledger_tree_mutated": False,
        "reason_code": p["reason_code"], "recorded_at": ev["tx_time"], "schema": RECEIPT_SCHEMA_V1, "subject_commit": p["subject_commit"],
    }
    return dict(body, receipt_hash=sha256_hex(canonical_json(body)))


class KeyledgeBundleWriter:
    """Builds canonical Ed25519-signed keyledge-bundle/1 directories byte-identical to C#."""

    @staticmethod
    def build_bundle(envelopes: Sequence[Mapping[str, Any]], ed25519_seed32: bytes, key_id: str, selective_disclosures: Mapping[str, tuple[Mapping[str, str], Sequence[str]]] | None = None, tsa_anchor: TsaAnchorMetadata | None = None) -> dict[str, bytes]:
        if not envelopes:
            raise KeyledgeFormatError("bundle must contain at least one envelope")
        files: dict[str, bytes] = {}
        raw_hashes, lines = [], []
        for e in envelopes:
            validate_envelope(e)
            lines.append(canonical_json_str(e))
            raw_hashes.append(e["hash"][7:])
        files["events.jsonl"] = ("\n".join(lines) + "\n").encode("utf-8")
        tenant_id, head_hash, mroot = envelopes[0]["tenant_id"], raw_hashes[-1], merkle_root(raw_hashes)
        final_valid, final_tx = _final_point(envelopes)
        final_digest = _replay_digest(envelopes, final_valid, final_tx)
        receipts, seen_retracts = [], set()
        for e in envelopes:
            if e["kind"] == "retract":
                src = e["payload"]["source_id"]
                if src not in seen_retracts:
                    seen_retracts.add(src)
                    rec, fname = _build_retract_receipt(envelopes, src, head_hash, final_valid), receipt_filename(src)
                    files[fname] = (canonical_json_str(rec) + "\n").encode("utf-8")
                    receipts.append({"file": fname, "kind": "retract", "receipt_hash": rec["receipt_hash"], "target": src})
            elif e["kind"] == "crypto_shred":
                rec, dek = _build_crypto_shred_receipt(e), e["payload"]["dek_key_id"]
                fname = receipt_filename("shred-" + dek)
                files[fname] = (canonical_json_str(rec) + "\n").encode("utf-8")
                receipts.append({"file": fname, "kind": "crypto_shred", "receipt_hash": rec["receipt_hash"], "target": dek})
        receipts.sort(key=lambda r: (r["kind"], r["target"]))
        fps = []
        if selective_disclosures:
            ev_by_id = {(e["payload"].get("belief_id") or e["payload"].get("action_id")): e for e in envelopes if e["payload"].get("belief_id") or e["payload"].get("action_id")}
            for eid in sorted(selective_disclosures):
                if eid not in ev_by_id:
                    raise KeyledgeFormatError(f"unknown event_id {eid!r}")
                ev, (commits, disclosed) = ev_by_id[eid], selective_disclosures[eid]
                raw = (canonical_json_str(build_field_proof(commits, disclosed, eid, ev["seq"], ev["hash"])) + "\n").encode("utf-8")
                fname = f"field-proofs/{eid}.json"
                files[fname] = raw
                fps.append({"event_id": eid, "file": fname, "sha256": sha256_hex(raw)})
        manifest_body: dict[str, Any] = {
            "event_count": len(envelopes), "field_proofs": fps, "files": {k: sha256_hex(v) for k, v in sorted(files.items())},
            "final_state": {"digest": final_digest, "tx": final_tx, "valid": final_valid}, "final_state_digest": final_digest,
            "first_tx_time": envelopes[0]["tx_time"], "head_hash": head_hash, "last_tx_time": envelopes[-1]["tx_time"],
            "merkle_root": mroot, "receipts": receipts, "schema": BUNDLE_SCHEMA_V1, "tenant_id": tenant_id,
        }
        sig = ed25519_sign(ed25519_seed32, _BUNDLE_SIGN_DOMAIN + canonical_json(manifest_body))
        sigs: list[dict[str, Any]] = [{"cert_chain_pem": [], "key_id": key_id, "public_key_b64": base64.b64encode(public_key_from_seed(ed25519_seed32)).decode("ascii"), "scheme": "Ed25519", "signature_b64": base64.b64encode(sig).decode("ascii")}]
        if tsa_anchor is not None:
            sigs.append({"gen_time": tsa_anchor.gen_time, "merkle_root_imprint": mroot, "scheme": "RFC3161-TSA", "tsa_url": tsa_anchor.tsa_url, "tst_token_b64": tsa_anchor.tst_token_b64})
        files["manifest.json"] = (canonical_json_str(dict(manifest_body, signatures=sigs)) + "\n").encode("utf-8")
        return files

    @staticmethod
    def write_bundle(directory: str | Path, envelopes: Sequence[Mapping[str, Any]], ed25519_seed32: bytes, key_id: str, selective_disclosures: Mapping[str, tuple[Mapping[str, str], Sequence[str]]] | None = None, tsa_anchor: TsaAnchorMetadata | None = None) -> dict[str, bytes]:
        files = KeyledgeBundleWriter.build_bundle(envelopes, ed25519_seed32, key_id, selective_disclosures, tsa_anchor)
        root = Path(directory)
        root.mkdir(parents=True, exist_ok=True)
        for rel, data in files.items():
            full = root / rel
            full.parent.mkdir(parents=True, exist_ok=True)
            full.write_bytes(data)
        return files
