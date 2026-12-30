"""Lock-free in-process EpochFence token verifier and sub-10-us evaluator."""
from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
from typing import Any, Iterable, Sequence

from keyledge_wire import (
    EPOCH_FENCE_SCHEMA_V1, KeyledgeFormatError, canonical_json, canonical_json_str,
    parse_json, sign as ed25519_sign, validate_epoch_fence, verify as ed25519_verify,
)

_SIGN_DOMAIN = b"keyledge:epoch-fence:v1:"


class FenceMode(str, Enum):
    SHADOW = "shadow"
    ENFORCE = "enforce"


@dataclass(frozen=True, slots=True)
class EpochFenceDecision:
    allowed: bool
    verdict: str
    shadow_verdict: str
    fence_mode: str
    required_epoch: int
    observed_epoch: int
    reason_code: str | None
    token_key_id: str | None
    alert: bool

    def to_refusal_json(self, action_class: str, action_id: str) -> str:
        return canonical_json_str({
            "action_class": action_class, "action_id": action_id, "allowed": self.allowed,
            "fence_mode": self.fence_mode, "observed_epoch": self.observed_epoch,
            "reason_code": self.reason_code or "EPOCH_FENCE_REFUSED",
            "required_epoch": self.required_epoch, "schema": "keyledge-tool-refusal/1", "verdict": self.verdict,
        })


@dataclass(frozen=True, slots=True)
class _InstalledFence:
    epoch: int
    expires_at: datetime
    fail_mode: str
    reason_code: str
    key_id: str
    revoked_sources: frozenset[str]
    revoked_releases: frozenset[str]
    revoked_actions: frozenset[str]
    bloom: bytes


def build_bloom_filter(belief_ids: Iterable[str], byte_length: int = 64) -> bytes:
    """Build deterministic compact Bloom filter over revoked belief identifiers."""
    if byte_length <= 0:
        raise ValueError("byte_length must be positive")
    bloom, bits = bytearray(byte_length), byte_length * 8
    for bid in belief_ids:
        h = hashlib.sha256(bid.encode("utf-8")).digest()
        for i in range(4):
            pos = (h[2 * i] | (h[2 * i + 1] << 8)) % bits
            bloom[pos >> 3] |= 1 << (pos & 7)
    return bytes(bloom)


def sign_token(
    ed25519_seed32: bytes, tenant_id: str, ns_id: str, scope_id: str, epoch: int,
    issued_at: str, expires_at: str, revoked_sources: Iterable[str], revoked_releases: Iterable[str],
    revoked_action_classes: Iterable[str], revoked_belief_ids: Iterable[str],
    fail_mode: str, reason_code: str, key_id: str,
) -> dict[str, Any]:
    """Create and Ed25519-sign a canonical keyledge-epoch-fence/1 token."""
    body: dict[str, Any] = {
        "epoch": epoch, "expires_at": expires_at, "fail_mode": fail_mode, "issued_at": issued_at,
        "key_id": key_id, "ns_id": ns_id, "reason_code": reason_code,
        "revoked_action_classes": sorted(set(revoked_action_classes)),
        "revoked_belief_bloom_b64": base64.b64encode(build_bloom_filter(revoked_belief_ids)).decode("ascii"),
        "revoked_releases": sorted(set(revoked_releases)),
        "revoked_sources": sorted(set(revoked_sources)),
        "schema": EPOCH_FENCE_SCHEMA_V1, "scope_id": scope_id, "tenant_id": tenant_id,
    }
    sig = ed25519_sign(ed25519_seed32, _SIGN_DOMAIN + canonical_json(body))
    full = dict(body, sig_ed25519_b64=base64.b64encode(sig).decode("ascii"))
    validate_epoch_fence(full)
    return full


def _any_in_bloom(items: Sequence[str], bloom: bytes) -> bool:
    if not items or not bloom:
        return False
    bits, sha256 = len(bloom) * 8, hashlib.sha256
    for bid in items:
        h = sha256(bid.encode("utf-8")).digest()
        if all(bloom[((h[2 * i] | (h[2 * i + 1] << 8)) % bits) >> 3] & (1 << (((h[2 * i] | (h[2 * i + 1] << 8)) % bits) & 7)) for i in range(4)):
            return True
    return False


class EpochFenceEvaluator:
    """Lock-free volatile in-process EpochFence token verifier and evaluator."""

    def __init__(self) -> None:
        self._current: _InstalledFence | None = None

    @property
    def current_epoch(self) -> int:
        f = self._current
        return 0 if f is None else f.epoch

    def verify_and_install_token(self, token_json: str | bytes, ed25519_public_key32: bytes, now_utc: datetime | None = None) -> bool:
        try:
            tok = parse_json(token_json)
            if not isinstance(tok, dict):
                return False
            validate_epoch_fence(tok)
            sig = base64.b64decode(tok["sig_ed25519_b64"], validate=True)
            bloom = base64.b64decode(tok["revoked_belief_bloom_b64"], validate=True)
        except (KeyledgeFormatError, ValueError):
            return False
        body = {k: v for k, v in tok.items() if k != "sig_ed25519_b64"}
        if not ed25519_verify(ed25519_public_key32, _SIGN_DOMAIN + canonical_json(body), sig):
            return False
        prev = self._current
        exp = datetime.strptime(tok["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        if (prev is not None and tok["epoch"] < prev.epoch) or (now_utc is not None and now_utc > exp):
            return False
        self._current = _InstalledFence(
            tok["epoch"], exp, tok["fail_mode"], tok["reason_code"], tok["key_id"],
            frozenset(tok["revoked_sources"]), frozenset(tok["revoked_releases"]), frozenset(tok["revoked_action_classes"]), bloom,
        )
        return True

    def evaluate(
        self, required_epoch: int, action_class: str, relied_on_beliefs: Sequence[str],
        mode: FenceMode = FenceMode.SHADOW, now_utc: datetime | None = None,
        relied_on_sources: Sequence[str] | None = None, relied_on_releases: Sequence[str] | None = None,
    ) -> EpochFenceDecision:
        mn, f = mode.value, self._current
        if f is None:
            return EpochFenceDecision(True, "allow", "ALLOW", mn, required_epoch, 0, None, None, required_epoch > 0)
        if now_utc is not None and now_utc > f.expires_at:
            if f.fail_mode == "closed":
                return EpochFenceDecision(mode != FenceMode.ENFORCE, "block" if mode == FenceMode.ENFORCE else "would_block", "BLOCKED" if mode == FenceMode.ENFORCE else "WOULD_BLOCK", mn, required_epoch, f.epoch, "EPOCH_FENCE_TOKEN_EXPIRED", f.key_id, True)
            return EpochFenceDecision(True, "allow", "ALLOW", mn, required_epoch, f.epoch, "EPOCH_FENCE_TOKEN_EXPIRED_OPEN", f.key_id, True)
        viol = (
            "STALE_EPOCH_FENCE" if f.epoch < required_epoch else
            f.reason_code if action_class in f.revoked_actions else
            f.reason_code if (relied_on_sources and any(s in f.revoked_sources for s in relied_on_sources)) else
            f.reason_code if (relied_on_releases and any(r in f.revoked_releases for r in relied_on_releases)) else
            f.reason_code if (f.bloom and _any_in_bloom(relied_on_beliefs, f.bloom)) else None
        )
        if viol is None:
            return EpochFenceDecision(True, "allow", "ALLOW", mn, required_epoch, f.epoch, None, f.key_id, False)
        return EpochFenceDecision(mode != FenceMode.ENFORCE, "block" if mode == FenceMode.ENFORCE else "would_block", "BLOCKED" if mode == FenceMode.ENFORCE else "WOULD_BLOCK", mn, required_epoch, f.epoch, viol, f.key_id, True)
