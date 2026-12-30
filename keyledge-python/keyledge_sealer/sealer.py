"""Bounded non-blocking content-blind edge sealer with customer WORM AES-256-GCM dual-write."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import os
import threading
from typing import Any, Callable, Iterable, Mapping, Protocol, Sequence

from keyledge_wire import (
    ENVELOPE_SCHEMA_URL, ENVELOPE_SCHEMA_V1, GENESIS_HASH, KeyledgeFormatError,
    build_field_tree, canonical_json, canonical_json_str, chain_hash, commit_value,
    is_valid_ns_id, sha256_hex, validate_envelope, validate_worm_ref, validate_worm_scheme,
)

from .fence import EpochFenceDecision


class CommitmentSink(Protocol):
    def write_batch(self, canonical_envelopes: Sequence[bytes]) -> None: ...


class InMemoryCommitmentSink:
    def __init__(self) -> None:
        self._lock, self._items = threading.Lock(), []

    @property
    def flushed_envelopes(self) -> tuple[bytes, ...]:
        with self._lock:
            return tuple(self._items)

    def write_batch(self, canonical_envelopes: Sequence[bytes]) -> None:
        with self._lock:
            self._items.extend(canonical_envelopes)


@dataclass(slots=True)
class EphemeralDek:
    dek_key_id: str
    plaintext_dek: bytearray
    wrapped_dek: bytes


class KmsDekProvider(Protocol):
    def generate_data_key(self, scope_key: str) -> EphemeralDek: ...


class EphemeralLocalKmsDekProvider:
    def __init__(self, key_prefix: str = "kms://customer-kv/keyledge-dek") -> None:
        self._prefix, self._lock, self._counter = key_prefix, threading.Lock(), 0

    def generate_data_key(self, scope_key: str) -> EphemeralDek:
        with self._lock:
            self._counter += 1
            cid = self._counter
        dek = bytearray(os.urandom(32))
        return EphemeralDek(f"{self._prefix}-{scope_key}-{cid}", dek, hashlib.sha256(bytes(dek)).digest())


class WormBlobWriter(Protocol):
    @property
    def storage_scheme(self) -> str: ...
    def put_immutable_object(self, object_key: str, ciphertext: bytes, nonce: bytes, tag: bytes, wrapped_dek: bytes, dek_key_id: str) -> str: ...


class InMemoryWormBlobWriter:
    def __init__(self, storage_scheme: str = "azure-blob-immutable", bucket_prefix: str = "worm://customer-vault") -> None:
        validate_worm_scheme(storage_scheme)
        self._scheme, self._prefix, self._lock, self._blobs = storage_scheme, bucket_prefix, threading.Lock(), {}

    @property
    def storage_scheme(self) -> str:
        return self._scheme

    @property
    def count(self) -> int:
        with self._lock:
            return len(self._blobs)

    def put_immutable_object(self, object_key: str, ciphertext: bytes, nonce: bytes, tag: bytes, wrapped_dek: bytes, dek_key_id: str) -> str:
        validate_worm_scheme(self._scheme)
        uri = f"{self._prefix}/{object_key}"
        with self._lock:
            self._blobs[uri] = (ciphertext, nonce, tag, wrapped_dek, dek_key_id)
        return uri


@dataclass(frozen=True, slots=True)
class BeliefHandle:
    tenant_id: str
    scope_tier: str
    ns_id: str
    belief_id: str
    subject_commit: str
    attribute_tag: str
    value_commit: str
    field_merkle_root: str
    seq: int
    envelope_hash: str


@dataclass(frozen=True, slots=True)
class KeyledgeSealerOptions:
    tenant_id: str
    scope_tier: str
    ns_id: str
    stream_id: str
    blinding_key: bytes
    max_queue_bytes: int = 8 * 1024 * 1024
    batch_size: int = 64
    flush_interval_s: float = 0.05
    dry_run: bool = False
    worm_writer: WormBlobWriter | None = None
    kms_provider: KmsDekProvider | None = None
    sink: CommitmentSink | None = None
    clock: Callable[[], datetime] | None = None


def _zeroize(buf: bytearray) -> None:
    for i in range(len(buf)):
        buf[i] = 0


class KeyledgeSealer:
    """In-process zero-PII content-blind sealer with bounded async ring buffer and v1.0 custody lock."""

    def __init__(self, options: KeyledgeSealerOptions) -> None:
        if len(options.blinding_key) < 32:
            raise ValueError("blinding_key must be >= 32 bytes")
        if not is_valid_ns_id(options.ns_id, options.scope_tier):
            raise KeyledgeFormatError(f"invalid M-1 ns_id {options.ns_id!r} for scope_tier {options.scope_tier!r}")
        if options.worm_writer is not None:
            validate_worm_scheme(options.worm_writer.storage_scheme)
        if options.max_queue_bytes < 1024:
            raise ValueError("max_queue_bytes must be >= 1024")
        self._opt, self._blinding_key = options, bytearray(options.blinding_key)
        self._lock, self._ring, self._queued_bytes, self._dropped = threading.Lock(), deque(), 0, 0
        self._seq, self._prev_hash = 0, GENESIS_HASH
        self._envelopes: list[dict[str, Any]] = []
        self._field_commits: dict[str, dict[str, str]] = {}
        self._stop, self._thread = threading.Event(), None
        if not options.dry_run and options.sink is not None:
            self._thread = threading.Thread(target=self._drain_loop, daemon=True)
            self._thread.start()

    @property
    def queued_bytes(self) -> int:
        with self._lock:
            return self._queued_bytes

    @property
    def dropped_envelopes(self) -> int:
        with self._lock:
            return self._dropped

    @property
    def sealed_envelopes(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._envelopes)

    def get_field_commitments(self, event_id: str) -> dict[str, str] | None:
        with self._lock:
            c = self._field_commits.get(event_id)
            return None if c is None else dict(c)

    def commit_field(self, domain: str, field_path: str, value: Any) -> str:
        return commit_value(bytes(self._blinding_key), domain, field_path, value)

    def seal_to_customer_worm(self, object_key: str, scope_key: str, plaintext_utf8: bytes, worm_override: WormBlobWriter | None = None, kms_override: KmsDekProvider | None = None) -> dict[str, Any]:
        worm, kms = worm_override or self._opt.worm_writer, kms_override or self._opt.kms_provider
        if worm is None or kms is None:
            raise RuntimeError("worm_writer and kms_provider are required")
        validate_worm_scheme(worm.storage_scheme)
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        dek, nonce = kms.generate_data_key(scope_key), os.urandom(12)
        try:
            ct_tag = AESGCM(bytes(dek.plaintext_dek)).encrypt(nonce, plaintext_utf8, None)
        finally:
            _zeroize(dek.plaintext_dek)
        ct, tag = ct_tag[:-16], ct_tag[-16:]
        uri = worm.put_immutable_object(object_key, ct, nonce, tag, dek.wrapped_dek, dek.dek_key_id)
        return {"ciphertext_sha256": f"sha256:{sha256_hex(nonce + ct + tag)}", "dek_key_id": dek.dek_key_id, "object_uri_commit": self.commit_field("worm", "object_uri", uri), "storage_scheme": worm.storage_scheme}

    def _commit_belief(self, subject: Any, attr: str, value: Any, extra: Mapping[str, Any] | None) -> tuple[str, str, str, dict[str, str]]:
        sub_c, val_c = self.commit_field("subject", "id", subject), self.commit_field("value", attr, value)
        commits = {"subject": sub_c, "value": val_c, **{k: self.commit_field("field", k, v) for k, v in (extra or {}).items()}}
        return sub_c, val_c, build_field_tree(commits)[0], commits

    def _handle(self, bid: str, sub_c: str, attr: str, val_c: str, root: str, env: dict[str, Any]) -> BeliefHandle:
        return BeliefHandle(self._opt.tenant_id, self._opt.scope_tier, self._opt.ns_id, bid, sub_c, attr, val_c, root, env["seq"], env["hash"])

    def seal_assert(self, belief_id: str, subject: Any, attribute_tag: str, value: Any, source_id: str, valid_time: str | None = None, tx_time: str | None = None, extra_fields: Mapping[str, Any] | None = None, worm_ref: Mapping[str, Any] | None = None) -> tuple[dict[str, Any], BeliefHandle]:
        sub_c, val_c, root, commits = self._commit_belief(subject, attribute_tag, value, extra_fields)
        payload: dict[str, Any] = {"attribute_tag": attribute_tag, "belief_id": belief_id, "field_merkle_root": root, "source_id": source_id, "subject_commit": sub_c, "value_commit": val_c}
        if worm_ref is not None:
            validate_worm_ref(worm_ref)
            payload["worm_ref"] = dict(worm_ref)
        env = self._append("assert", payload, valid_time, tx_time, belief_id, commits)
        return env, self._handle(belief_id, sub_c, attribute_tag, val_c, root, env)

    def seal_supersede(self, belief_id: str, supersedes_belief_id: str, subject: Any, attribute_tag: str, value: Any, source_id: str, valid_time: str | None = None, tx_time: str | None = None, extra_fields: Mapping[str, Any] | None = None, worm_ref: Mapping[str, Any] | None = None) -> tuple[dict[str, Any], BeliefHandle]:
        sub_c, val_c, root, commits = self._commit_belief(subject, attribute_tag, value, extra_fields)
        payload: dict[str, Any] = {"attribute_tag": attribute_tag, "belief_id": belief_id, "field_merkle_root": root, "source_id": source_id, "subject_commit": sub_c, "supersedes": supersedes_belief_id, "value_commit": val_c}
        if worm_ref is not None:
            validate_worm_ref(worm_ref)
            payload["worm_ref"] = dict(worm_ref)
        env = self._append("supersede", payload, valid_time, tx_time, belief_id, commits)
        return env, self._handle(belief_id, sub_c, attribute_tag, val_c, root, env)

    def seal_derive(self, belief_id: str, subject: Any, attribute_tag: str, value: Any, premises: Sequence[str], rule_id: str, valid_time: str | None = None, tx_time: str | None = None, alt_premises: Sequence[Sequence[str]] | None = None, extra_fields: Mapping[str, Any] | None = None) -> tuple[dict[str, Any], BeliefHandle]:
        sub_c, val_c, root, commits = self._commit_belief(subject, attribute_tag, value, extra_fields)
        payload: dict[str, Any] = {"attribute_tag": attribute_tag, "belief_id": belief_id, "field_merkle_root": root, "premises": list(premises), "rule_id": rule_id, "subject_commit": sub_c, "value_commit": val_c}
        if alt_premises:
            payload["alt_premises"] = [list(g) for g in alt_premises]
        env = self._append("derive", payload, valid_time, tx_time, belief_id, commits)
        return env, self._handle(belief_id, sub_c, attribute_tag, val_c, root, env)

    def seal_retract(self, source_id: str, effective_from: str | None, reason_code: str, epoch_increment: int = 1, valid_time: str | None = None, tx_time: str | None = None) -> dict[str, Any]:
        return self._append("retract", {"effective_from": effective_from, "epoch_increment": epoch_increment, "reason_code": reason_code, "source_id": source_id}, valid_time, tx_time)

    def seal_crypto_shred(self, subject: Any, dek_key_id: str, kms_attestation_sha256: str, affected_worm_refs: Sequence[str], reason_code: str, authorized_by_oidc: Any = None, valid_time: str | None = None, tx_time: str | None = None) -> dict[str, Any]:
        p: dict[str, Any] = {"affected_worm_refs": list(affected_worm_refs), "dek_key_id": dek_key_id, "kms_destruction_attestation_sha256": kms_attestation_sha256, "reason_code": reason_code, "subject_commit": self.commit_field("subject", "id", subject)}
        if authorized_by_oidc is not None:
            p["authorized_by_oidc_commit"] = self.commit_field("oidc", "actor", authorized_by_oidc)
        return self._append("crypto_shred", p, valid_time, tx_time)

    def seal_release_attest(self, release_id: str, vendor_id: str, product_id: str, model_digest: str, prompt_digest: str, tool_manifest_sha256: str, eval_report_sha256: str, sbom_cyclonedx_sha256: str, processing_regions: Iterable[str], subprocessor_manifest_sha256: str, invalidates_passports: Iterable[str], affected_baseline_ids: Iterable[str], valid_time: str | None = None, tx_time: str | None = None) -> dict[str, Any]:
        return self._append("release_attest", {
            "affected_baseline_ids": sorted(affected_baseline_ids), "eval_report_sha256": eval_report_sha256,
            "invalidates_passports": sorted(invalidates_passports), "model_digest": model_digest,
            "processing_regions": sorted(processing_regions), "product_id": product_id, "prompt_digest": prompt_digest,
            "release_id": release_id, "sbom_cyclonedx_sha256": sbom_cyclonedx_sha256,
            "subprocessor_manifest_sha256": subprocessor_manifest_sha256, "tool_manifest_sha256": tool_manifest_sha256, "vendor_id": vendor_id,
        }, valid_time, tx_time)

    def seal_action(self, action_id: str, actor: Any, action_class: str, impact_tier: str, relied_on: Sequence[str], decision: EpochFenceDecision, sensitive_fields: Mapping[str, Any] | None = None, human_approval: Mapping[str, Any] | None = None, worm_ref: Mapping[str, Any] | None = None, prohibited_boundary_hit: bool = False, model_digest: str | None = None, prompt_digest: str | None = None, policy_bundle_sha256: str | None = None, valid_time: str | None = None, tx_time: str | None = None) -> dict[str, Any]:
        commits = {k: self.commit_field("action", k, v) for k, v in (sensitive_fields or {}).items()}
        p: dict[str, Any] = {
            "action_class": action_class, "action_id": action_id, "actor_commit": self.commit_field("actor", "id", actor),
            "epoch_fence": {"fence_mode": decision.fence_mode, "observed_epoch": decision.observed_epoch, "required_epoch": decision.required_epoch, "verdict": decision.verdict},
            "impact_tier": impact_tier, "prohibited_boundary_hit": prohibited_boundary_hit, "relied_on": list(relied_on),
        }
        if commits:
            p["field_merkle_root"] = build_field_tree(commits)[0]
        for k, v in (("model_digest", model_digest), ("prompt_digest", prompt_digest), ("policy_bundle_sha256", policy_bundle_sha256)):
            if v is not None:
                p[k] = v
        if human_approval is not None:
            p["human_approval"] = dict(human_approval)
        if worm_ref is not None:
            validate_worm_ref(worm_ref)
            p["worm_ref"] = dict(worm_ref)
        return self._append("action", p, valid_time, tx_time, action_id if commits else None, commits or None)

    def dry_run_inspect(self) -> str:
        with self._lock:
            return "".join(canonical_json_str(e) + "\n" for e in self._envelopes)

    def flush(self) -> None:
        if self._opt.dry_run or self._opt.sink is None:
            return
        while (batch := self._dequeue_batch(self._opt.batch_size)):
            self._opt.sink.write_batch(batch)

    def close(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        self.flush()
        _zeroize(self._blinding_key)

    def __enter__(self) -> KeyledgeSealer:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def _append(self, kind: str, payload: dict[str, Any], valid_time: str | None, tx_time: str | None, event_id: str | None = None, commits: dict[str, str] | None = None) -> dict[str, Any]:
        now = (self._opt.clock() if self._opt.clock else datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock:
            body: dict[str, Any] = {
                "$schema": ENVELOPE_SCHEMA_URL, "kind": kind, "ns_id": self._opt.ns_id, "payload": payload,
                "schema": ENVELOPE_SCHEMA_V1, "scope_tier": self._opt.scope_tier, "seq": self._seq,
                "stream_id": self._opt.stream_id, "tenant_id": self._opt.tenant_id, "tx_time": tx_time or now, "valid_time": valid_time or now,
            }
            raw_hash = chain_hash(self._prev_hash, body)
            env = dict(body, hash=f"sha256:{raw_hash}", prev_hash=self._prev_hash)
            validate_envelope(env)
            raw = canonical_json(env)
            self._prev_hash, self._seq = raw_hash, self._seq + 1
            self._envelopes.append(env)
            if event_id is not None and commits is not None:
                self._field_commits[event_id] = commits
            if not self._opt.dry_run and self._opt.sink is not None:
                while self._ring and self._queued_bytes + len(raw) > self._opt.max_queue_bytes:
                    self._queued_bytes -= len(self._ring.popleft())
                    self._dropped += 1
                if len(raw) <= self._opt.max_queue_bytes:
                    self._ring.append(raw)
                    self._queued_bytes += len(raw)
                else:
                    self._dropped += 1
            return env

    def _dequeue_batch(self, max_items: int) -> list[bytes]:
        with self._lock:
            out: list[bytes] = []
            while len(out) < max_items and self._ring:
                item = self._ring.popleft()
                self._queued_bytes -= len(item)
                out.append(item)
            return out

    def _drain_loop(self) -> None:
        while not self._stop.wait(self._opt.flush_interval_s):
            batch = self._dequeue_batch(self._opt.batch_size)
            if batch and self._opt.sink is not None:
                self._opt.sink.write_batch(batch)
