"""Deterministic bitemporal replay for keyledge-bundle/1 and legacy notary-bundle/1..2."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from keyledge_wire import canonical_json, is_canonical_time, sha256_hex


@dataclass(frozen=True, slots=True)
class ReplayState:
    valid: str
    tx: str
    state_dict: dict[str, Any]
    holding_belief_count: int
    action_count: int
    unjustified_action_count: int
    digest: str

    def to_dict_with_digest(self) -> dict[str, Any]:
        return dict(self.state_dict, digest=self.digest)


def _is_keyledge(events: Sequence[Mapping[str, Any]]) -> bool:
    return bool(events) and "seq" in events[0]


def _source_of(ev: Mapping[str, Any], is_kl: bool) -> str:
    return ev["payload"]["source_id"] if is_kl else ev["payload"]["source"]


def _premise_branches(payload: Mapping[str, Any]) -> list[list[str]]:
    branches = [list(payload["premises"])]
    for g in payload.get("alt_premises") or []:
        branches.append(list(g))
    return branches


def _build_retracted(known: Sequence[Mapping[str, Any]], is_kl: bool) -> dict[str, str | None]:
    retracted: dict[str, str | None] = {}
    for e in known:
        if e["kind"] != "retract":
            continue
        src = _source_of(e, is_kl)
        eff = e["payload"]["effective_from"]
        if src not in retracted:
            retracted[src] = eff
        elif eff is None or retracted[src] is None:
            retracted[src] = None
        else:
            retracted[src] = min(eff, retracted[src])
    return retracted


def compute_holds_map(known: Sequence[Mapping[str, Any]], valid: str) -> dict[str, bool]:
    is_kl = _is_keyledge(known)
    beliefs: dict[str, Mapping[str, Any]] = {}
    sups: dict[str, list[Mapping[str, Any]]] = {}
    for e in known:
        k, p = e["kind"], e["payload"]
        if k in ("assert", "supersede", "derive"):
            beliefs[p["belief_id"]] = e
        if k == "supersede":
            sups.setdefault(p["supersedes"], []).append(e)
    retracted = _build_retracted(known, is_kl)

    def withdrawn(src: str) -> bool:
        return src in retracted and (retracted[src] is None or retracted[src] <= valid)

    memo: dict[str, bool] = {}

    def holds(bid: str) -> bool:
        if bid in memo:
            return memo[bid]
        e = beliefs.get(bid)
        if e is None or e["valid_time"] > valid:
            memo[bid] = False
            return False
        p = e["payload"]
        if e["kind"] == "derive":
            memo[bid] = any(all(holds(x) for x in g) for g in _premise_branches(p))
            return memo[bid]
        if withdrawn(_source_of(e, is_kl)):
            memo[bid] = False
            return False
        memo[bid] = not any(s["valid_time"] <= valid and not withdrawn(_source_of(s, is_kl)) for s in sups.get(bid, ()))
        return memo[bid]

    for bid in beliefs:
        holds(bid)
    return memo


def final_point(events: Sequence[Mapping[str, Any]]) -> tuple[str, str]:
    pts = [e["valid_time"] for e in events] + [
        e["payload"]["effective_from"] for e in events if e["kind"] == "retract" and e["payload"].get("effective_from") is not None
    ]
    return max(pts), events[-1]["tx_time"]


def as_of(events: Sequence[Mapping[str, Any]], valid: str, tx: str) -> ReplayState:
    if not is_canonical_time(valid):
        raise ValueError(f"invalid valid time {valid!r}")
    if not is_canonical_time(tx):
        raise ValueError(f"invalid tx time {tx!r}")
    is_kl = _is_keyledge(events)
    known = [e for e in events if e["tx_time"] <= tx]
    holds = compute_holds_map(known, valid)
    if not is_kl:
        beliefs = [
            {
                "belief_id": e["payload"]["belief_id"],
                "subject": e["payload"]["subject"],
                "attribute": e["payload"]["attribute"],
                "value": e["payload"]["value"],
                "kind": e["kind"],
            }
            for e in sorted(
                (x for x in known if x["kind"] in ("assert", "supersede", "derive") and holds.get(x["payload"]["belief_id"], False)),
                key=lambda x: x["payload"]["belief_id"],
            )
        ]
        actions = [
            {
                "action_id": e["payload"]["action_id"],
                "action": e["payload"]["action"],
                "relied_on": list(e["payload"]["relied_on"]),
                "still_justified": all(holds.get(b, False) for b in e["payload"]["relied_on"]),
            }
            for e in sorted(
                (x for x in known if x["kind"] == "action" and x["valid_time"] <= valid),
                key=lambda x: x["payload"]["action_id"],
            )
        ]
        state = {"valid": valid, "tx": tx, "beliefs": beliefs, "actions": actions}
    else:
        retracted = _build_retracted(known, True)

        def withdrawn(src: str) -> bool:
            return src in retracted and (retracted[src] is None or retracted[src] <= valid)

        beliefs = [
            {
                "attribute_tag": e["payload"]["attribute_tag"],
                "belief_id": e["payload"]["belief_id"],
                "kind": e["kind"],
                "subject_commit": e["payload"]["subject_commit"],
                "value_commit": e["payload"]["value_commit"],
            }
            for e in sorted(
                (x for x in known if x["kind"] in ("assert", "supersede", "derive") and holds.get(x["payload"]["belief_id"], False)),
                key=lambda x: x["payload"]["belief_id"],
            )
        ]
        actions = [
            {
                "action_class": e["payload"]["action_class"],
                "action_id": e["payload"]["action_id"],
                "relied_on": list(e["payload"]["relied_on"]),
                "still_justified": all(holds.get(b, False) for b in e["payload"]["relied_on"]),
            }
            for e in sorted(
                (x for x in known if x["kind"] == "action" and x["valid_time"] <= valid),
                key=lambda x: x["payload"]["action_id"],
            )
        ]
        releases = [
            {
                "model_digest": e["payload"]["model_digest"],
                "product_id": e["payload"]["product_id"],
                "release_id": e["payload"]["release_id"],
                "vendor_id": e["payload"]["vendor_id"],
                "withdrawn": withdrawn(e["payload"]["release_id"]),
            }
            for e in sorted(
                (x for x in known if x["kind"] == "release_attest" and x["valid_time"] <= valid),
                key=lambda x: x["payload"]["release_id"],
            )
        ]
        shredded = sorted({e["payload"]["dek_key_id"] for e in known if e["kind"] == "crypto_shred" and e["valid_time"] <= valid})
        state = {"actions": actions, "beliefs": beliefs, "releases": releases, "shredded_deks": shredded, "tx": tx, "valid": valid}
    digest = sha256_hex(canonical_json(state))
    unjust = sum(1 for a in actions if not a["still_justified"])
    return ReplayState(valid, tx, state, len(beliefs), len(actions), unjust, digest)
