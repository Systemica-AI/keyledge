"""Tests for keyledge_sealer: v1.0 custody lock, DEK zeroization, 1000-turn zero-PII proof, EpochFence timing."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sys
import time

PY_PKG = Path(__file__).resolve().parents[1]
if str(PY_PKG) not in sys.path:
    sys.path.insert(0, str(PY_PKG))

import pytest

from keyledge_sealer import (
    EphemeralDek,
    EphemeralLocalKmsDekProvider,
    EpochFenceDecision,
    EpochFenceEvaluator,
    FenceMode,
    InMemoryCommitmentSink,
    InMemoryWormBlobWriter,
    KeyledgeSealer,
    KeyledgeSealerOptions,
    sign_token,
)
from keyledge_wire import (
    KeyledgeCustodyViolationError,
    canonical_json_str,
    public_key_from_seed,
)

BLIND_KEY = b"keyledge-32byte-blinding-secret!"
ED_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
SEAT_NS = "ns:seat.4724df9b-3f94-4ed3-8bc9-c8700dc55baf"


class _ProbeKms:
    def __init__(self) -> None:
        self.last_dek: bytearray | None = None

    def generate_data_key(self, scope_key: str) -> EphemeralDek:
        dek = bytearray(range(1, 33))
        self.last_dek = dek
        return EphemeralDek(f"kms://customer-kv/dek-{scope_key}", dek, b"\x00" * 32)


def test_strict_v1_custody_lock_and_dek_zeroization() -> None:
    with pytest.raises(KeyledgeCustodyViolationError):
        InMemoryWormBlobWriter("keyledge-cmk-vault")

    kms = _ProbeKms()
    worm = InMemoryWormBlobWriter("gcs-bucket-lock")
    with KeyledgeSealer(
        KeyledgeSealerOptions(
            tenant_id="tnt_cust", scope_tier="seat", ns_id=SEAT_NS,
            stream_id="agent:cust", blinding_key=BLIND_KEY,
            worm_writer=worm, kms_provider=kms, dry_run=True,
        )
    ) as sealer:
        wr = sealer.seal_to_customer_worm("obj-1", "subj-1", b"secret SIN 914-882-001")
        assert wr["storage_scheme"] == "gcs-bucket-lock"
        assert worm.count == 1
        assert kms.last_dek is not None and all(b == 0 for b in kms.last_dek)

        forbidden_ref = {
            "ciphertext_sha256": "sha256:" + "a" * 64,
            "dek_key_id": "kms://forbidden/1",
            "object_uri_commit": "hmac256:" + "b" * 64,
            "storage_scheme": "keyledge-cmk-vault",
        }
        with pytest.raises(KeyledgeCustodyViolationError):
            sealer.seal_assert("blf_bad", "subj", "acct", "1234", "src_1", worm_ref=forbidden_ref)


def test_thousand_synthetic_pii_turns_emit_zero_plaintext_bytes() -> None:
    sink = InMemoryCommitmentSink()
    worm = InMemoryWormBlobWriter("azure-blob-immutable")
    kms = EphemeralLocalKmsDekProvider()
    sentinels: list[str] = []
    allow = EpochFenceDecision(True, "allow", "ALLOW", "shadow", 1, 1, None, "k1", False)

    with KeyledgeSealer(
        KeyledgeSealerOptions(
            tenant_id="tnt_zero_pii", scope_tier="seat", ns_id=SEAT_NS,
            stream_id="agent:canadian-bank-underwriter", blinding_key=BLIND_KEY,
            worm_writer=worm, kms_provider=kms, sink=sink, max_queue_bytes=8 * 1024 * 1024,
        )
    ) as sealer:
        for i in range(1000):
            sin = f"SIN-914-{i:03d}-{(i * 7) % 1000:03d}"
            acct = f"CA-ACCT-00419-{i:06d}"
            client = f"ClientTremblay{i:05d}"
            invoice = f"INV-TOTAL-{100000 + i * 137}"
            sentinels.extend((sin, acct, client, invoice))

            wr = sealer.seal_to_customer_worm(f"turn-{i}", f"subj-{i}", f"{client}|{sin}|{acct}|{invoice}".encode("utf-8"))
            _, handle = sealer.seal_assert(
                f"blf_{i:04d}", client, "bank_account", acct, "src_crm",
                valid_time="2027-02-14T15:00:00Z", tx_time="2027-02-14T15:00:00Z",
                extra_fields={"sin": sin, "invoice_total": invoice}, worm_ref=wr,
            )
            sealer.seal_action(
                f"act_{i:04d}", client, "payment.schedule_eft", "high", [handle.belief_id], allow,
                sensitive_fields={"sin": sin, "account": acct, "invoice": invoice}, worm_ref=wr,
                valid_time="2027-02-14T15:01:00Z", tx_time="2027-02-14T15:01:00Z",
            )
        sealer.flush()
        dump = sealer.dry_run_inspect()
        assert len(sealer.sealed_envelopes) == 2000

    assert len(sink.flushed_envelopes) == 2000
    assert worm.count == 1000
    leaks = [s for s in sentinels if s in dump]
    assert leaks == [], f"Plaintext leaked: {leaks[:5]}"


def test_epoch_fence_in_process_modes_and_10k_timing() -> None:
    pub = public_key_from_seed(ED_SEED)
    tok = sign_token(
        ED_SEED, "tnt_perf", SEAT_NS, "agent:payments", 18,
        "2027-02-14T15:05:00Z", "2027-02-14T15:10:00Z",
        ["src_spoofed"], ["rel_vendor_109"], ["payment.schedule_eft"], ["blf_tainted_01"],
        "open_with_alert", "FINRA_F4_CONTAINMENT", "hsm-ed25519-ca-01",
    )
    tok_json = canonical_json_str(tok)
    ev = EpochFenceEvaluator()
    now = datetime(2027, 2, 14, 15, 6, 0, tzinfo=timezone.utc)

    assert ev.verify_and_install_token(tok_json, pub, now) is True
    bad_pub = bytes([pub[0] ^ 0xFF]) + pub[1:]
    assert ev.verify_and_install_token(tok_json, bad_pub, now) is False

    sh = ev.evaluate(18, "payment.schedule_eft", ["blf_clean_01"], FenceMode.SHADOW, now)
    assert sh.allowed is True and sh.shadow_verdict == "WOULD_BLOCK" and sh.verdict == "would_block"

    enf = ev.evaluate(18, "payment.schedule_eft", ["blf_clean_01"], FenceMode.ENFORCE, now)
    assert enf.allowed is False and enf.shadow_verdict == "BLOCKED" and enf.verdict == "block"
    assert '"verdict":"block"' in enf.to_refusal_json("payment.schedule_eft", "act_1")

    assert ev.evaluate(18, "read.balance", ["blf_tainted_01"], FenceMode.ENFORCE, now).allowed is False
    assert ev.evaluate(18, "read.balance", ["blf_clean_01"], FenceMode.ENFORCE, now).allowed is True

    beliefs = ("blf_clean_01", "blf_clean_02")
    for _ in range(500):
        ev.evaluate(18, "read.balance", beliefs, FenceMode.ENFORCE, now)
    samples_us: list[float] = []
    for _ in range(10_000):
        t0 = time.perf_counter_ns()
        d = ev.evaluate(18, "read.balance", beliefs, FenceMode.ENFORCE, now)
        t1 = time.perf_counter_ns()
        assert d.allowed is True
        samples_us.append((t1 - t0) / 1000.0)
    samples_us.sort()
    p50 = samples_us[5000]
    p95 = samples_us[9500]
    assert p50 < 25.0 and p95 < 50.0, f"Unexpectedly slow Python EpochFence: p50={p50:.3f} us, p95={p95:.3f} us"
