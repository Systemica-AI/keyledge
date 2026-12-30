"""Tests for keyledge_wire: RFC 8032 Ed25519 vs cryptography, RFC 8785 JCS, HMAC, RFC 6962 proofs."""
from __future__ import annotations

import hashlib
import random
from pathlib import Path
import sys

PY_PKG = Path(__file__).resolve().parents[1]
if str(PY_PKG) not in sys.path:
    sys.path.insert(0, str(PY_PKG))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import pytest

from keyledge_wire import (
    KeyledgeCanonicalizationError,
    KeyledgeCustodyViolationError,
    KeyledgeFormatError,
    build_field_proof,
    build_field_tree,
    build_proof,
    canonical_json,
    canonical_json_str,
    commit,
    commit_value,
    is_valid_ns_id,
    merkle_root,
    parse_json,
    public_key_from_seed,
    sha256_hex,
    sign,
    validate_worm_scheme,
    verify,
    verify_field_proof,
    verify_proof,
)

RFC8032_VECTORS = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]


@pytest.mark.parametrize("seed_hex,pub_hex,msg_hex,sig_hex", RFC8032_VECTORS)
def test_ed25519_matches_rfc8032_vectors_and_cryptography(seed_hex: str, pub_hex: str, msg_hex: str, sig_hex: str) -> None:
    seed, pub, msg, expected_sig = bytes.fromhex(seed_hex), bytes.fromhex(pub_hex), bytes.fromhex(msg_hex), bytes.fromhex(sig_hex)
    assert public_key_from_seed(seed) == pub
    sig = sign(seed, msg)
    assert sig == expected_sig
    assert verify(pub, msg, sig) is True
    assert verify(pub, msg + b"\x00", sig) is False
    bad = bytearray(sig)
    bad[0] ^= 1
    assert verify(pub, msg, bytes(bad)) is False

    # Cross-check against cryptography's OpenSSL Ed25519
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    assert priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw) == pub
    assert priv.sign(msg) == sig


def test_ed25519_cross_verifies_25_random_keys_with_cryptography() -> None:
    rng = random.Random(20261219)
    for i in range(25):
        seed = rng.randbytes(32)
        msg = rng.randbytes(i * 17)
        priv = Ed25519PrivateKey.from_private_bytes(seed)
        c_pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        c_sig = priv.sign(msg)
        assert public_key_from_seed(seed) == c_pub
        assert sign(seed, msg) == c_sig
        assert verify(c_pub, msg, c_sig) is True


def test_canonical_json_hmac_and_merkle_selective_proofs() -> None:
    assert canonical_json_str(parse_json('{"\U0001f600":2,"\ufb01":1}')) == '{"\ufb01":1,"\U0001f600":2}'
    assert canonical_json_str(parse_json("-0")) == "0"
    with pytest.raises(KeyledgeCanonicalizationError):
        parse_json("1.0")
    with pytest.raises(KeyledgeCanonicalizationError):
        canonical_json({"x": 1.5})
    with pytest.raises(KeyledgeFormatError):
        parse_json('{"a":1,"a":2}')
    with pytest.raises(KeyledgeFormatError):
        parse_json(b"\xef\xbb\xbf{}")
    with pytest.raises(KeyledgeFormatError):
        parse_json('"\\ud800"')

    key = b"0123456789abcdef0123456789abcdef"
    c1 = commit_value(key, "subject", "sin", "914-882-001")
    c2 = commit_value(key, "other", "sin", "914-882-001")
    assert c1.startswith("hmac256:") and len(c1) == 72 and c1 != c2
    with pytest.raises(ValueError):
        commit(b"short", "d", "f", b"x")

    commits = {
        "amount_cents": commit_value(key, "action", "amount_cents", 1240000),
        "currency": commit_value(key, "action", "currency", "CAD"),
        "sin": commit_value(key, "action", "sin", "914-882-001"),
    }
    root, leaves = build_field_tree(commits)
    assert len(leaves) == 3
    proof = build_field_proof(commits, ["amount_cents"], "act_01", 3, "sha256:" + "a" * 64)
    text = canonical_json_str(proof)
    assert "amount_cents" in text and "sin" not in text and "914-882-001" not in text
    assert verify_field_proof(proof, root) is True
    assert verify_field_proof(proof, "sha256:" + "b" * 64) is False

    for n in range(1, 10):
        hl = [hashlib.sha256(f"leaf-{i}".encode()).hexdigest() for i in range(n)]
        mr = merkle_root(hl)
        for i in range(n):
            ap = build_proof(hl, i)
            assert verify_proof(hl[i], i, n, ap, mr) is True
            if n > 1:
                assert verify_proof(hl[(i + 1) % n], i, n, ap, mr) is False


def test_m1_namespace_and_v1_custody_lock() -> None:
    assert is_valid_ns_id("ns:seat.4724df9b-3f94-4ed3-8bc9-c8700dc55baf", "seat")
    assert not is_valid_ns_id("ns:seat.not-a-uuid", "seat")
    assert is_valid_ns_id("ns:division.div_underwriting", "division")
    for s in ("azure-blob-immutable", "gcs-bucket-lock", "s3-object-lock"):
        validate_worm_scheme(s)
    with pytest.raises(KeyledgeCustodyViolationError):
        validate_worm_scheme("keyledge-cmk-vault")
    with pytest.raises(KeyledgeFormatError):
        validate_worm_scheme("unknown-scheme")
