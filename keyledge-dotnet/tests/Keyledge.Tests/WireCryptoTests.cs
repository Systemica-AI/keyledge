using System.Text;
using Keyledge.Wire;
using Xunit;

namespace Keyledge.Tests;

public sealed class WireCryptoTests
{
    [Theory]
    // Official RFC 8032 Section 7.1 Test Vector 1 (empty message)
    [InlineData(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")]
    // Official RFC 8032 Section 7.1 Test Vector 2 (1-byte 0x72)
    [InlineData(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")]
    // Official RFC 8032 Section 7.1 Test Vector 3 (2-byte 0xaf82)
    [InlineData(
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a")]
    public void Ed25519_matches_official_rfc8032_vectors(string seedHex, string pubHex, string msgHex, string sigHex)
    {
        byte[] seed = Convert.FromHexString(seedHex);
        byte[] pub = Convert.FromHexString(pubHex);
        byte[] msg = Convert.FromHexString(msgHex);
        byte[] expectedSig = Convert.FromHexString(sigHex);

        Assert.Equal(pub, Ed25519.PublicKeyFromSeed(seed));
        byte[] actualSig = Ed25519.Sign(seed, msg);
        Assert.Equal(expectedSig, actualSig);
        Assert.True(Ed25519.Verify(pub, msg, actualSig));

        // Flip 1 bit in signature -> rejected
        byte[] badSig = actualSig.ToArray();
        badSig[0] ^= 0x01;
        Assert.False(Ed25519.Verify(pub, msg, badSig));

        // Flip 1 bit in message -> rejected
        byte[] badMsg = [.. msg, 0x00];
        Assert.False(Ed25519.Verify(pub, badMsg, actualSig));
    }

    [Fact]
    public void CanonicalJson_enforces_codepoint_order_integers_and_strict_parsing()
    {
        // U+FB01 (fi ligature) < U+1F600 (grinning face) in Unicode code point, reversed in UTF-16!
        var obj = JsonText.Parse("{\"😀\":2,\"ﬁ\":1}");
        Assert.Equal("{\"ﬁ\":1,\"😀\":2}", CanonicalJson.SerializeToString(obj));

        // -0 normalized to 0; huge integers preserved
        Assert.Equal("0", CanonicalJson.SerializeToString(JsonText.Parse("-0")));
        Assert.Equal("123456789012345678901234567890", CanonicalJson.SerializeToString(JsonText.Parse("123456789012345678901234567890")));

        // Floats and exponents rejected on canonicalization
        Assert.Throws<KeyledgeCanonicalizationException>(() => CanonicalJson.Serialize(JsonText.Parse("1.0")));
        Assert.Throws<KeyledgeCanonicalizationException>(() => CanonicalJson.Serialize(JsonText.Parse("1e3")));

        // Duplicate keys, BOM, lone surrogate rejected at parse
        Assert.Throws<KeyledgeFormatException>(() => JsonText.Parse("{\"a\":1,\"a\":2}"));
        Assert.Throws<KeyledgeFormatException>(() => JsonText.Parse([0xEF, 0xBB, 0xBF, (byte)'{', (byte)'}']));
        Assert.Throws<KeyledgeFormatException>(() => JsonText.Parse("\"\\ud800\""));
    }

    [Fact]
    public void Keyed_hmac_commitment_uses_exact_domain_separation()
    {
        byte[] key = Encoding.UTF8.GetBytes("0123456789abcdef0123456789abcdef");
        string c1 = KeyledgeCommitment.CommitValue(key, "subject", "sin", new JString("914-882-001"));
        string c2 = KeyledgeCommitment.CommitValue(key, "other", "sin", new JString("914-882-001"));
        Assert.StartsWith("hmac256:", c1);
        Assert.Equal(72, c1.Length);
        Assert.NotEqual(c1, c2);
        Assert.Throws<ArgumentException>(() => KeyledgeCommitment.Commit(new byte[16], "d", "f", "x"u8));
    }

    [Fact]
    public void Rfc6962_merkle_and_selective_field_proofs_verify_and_detect_tamper()
    {
        byte[] key = Encoding.UTF8.GetBytes("keyledge-test-blinding-key-32byt");
        var commits = new Dictionary<string, string>
        {
            ["amount_cents"] = KeyledgeCommitment.CommitValue(key, "action", "amount_cents", JNumber.Of(1240000)),
            ["currency"] = KeyledgeCommitment.CommitValue(key, "action", "currency", new JString("CAD")),
            ["sin"] = KeyledgeCommitment.CommitValue(key, "action", "sin", new JString("914-882-001")),
            ["approval_ts"] = KeyledgeCommitment.CommitValue(key, "action", "approval_ts", new JString("2027-02-14T15:04:05Z")),
        };
        var (root, leaves) = MerkleTree.BuildFieldTree(commits);
        Assert.Equal(4, leaves.Count);

        var proofDoc = MerkleTree.BuildFieldProof(commits, ["amount_cents"], "act_01", 3, "sha256:" + new string('a', 64));
        string proofText = CanonicalJson.SerializeToString(proofDoc);
        Assert.Contains("amount_cents", proofText);
        Assert.DoesNotContain("sin", proofText);
        Assert.DoesNotContain("914-882-001", proofText);
        Assert.True(MerkleTree.VerifyFieldProof(proofDoc, root));
        Assert.False(MerkleTree.VerifyFieldProof(proofDoc, "sha256:" + new string('b', 64)));

        // Odd tree sizes (1..9) inclusion proof round-trip
        for (int n = 1; n <= 9; n++)
        {
            var hexLeaves = Enumerable.Range(0, n).Select(i => CanonicalJson.Sha256Hex(Encoding.UTF8.GetBytes($"leaf-{i}"))).ToArray();
            string mroot = MerkleTree.Root(hexLeaves);
            for (int i = 0; i < n; i++)
            {
                string[] path = MerkleTree.BuildProof(hexLeaves, i);
                Assert.True(MerkleTree.VerifyProof(hexLeaves[i], i, n, path, mroot));
                Assert.False(MerkleTree.VerifyProof(hexLeaves[(i + 1) % n], i, n, path, mroot) && n > 1);
            }
        }
    }

    [Fact]
    public void M1_namespace_and_v1_custody_lock_validators_work()
    {
        Assert.True(WireValidators.IsValidNsId("ns:seat.4724df9b-3f94-4ed3-8bc9-c8700dc55baf", "seat"));
        Assert.False(WireValidators.IsValidNsId("ns:seat.not-a-uuid", "seat"));
        Assert.False(WireValidators.IsValidNsId("ns:project.alpha", "seat"));
        Assert.True(WireValidators.IsValidNsId("ns:org.example", "org"));

        foreach (string ok in new[] { "azure-blob-immutable", "gcs-bucket-lock", "s3-object-lock" })
            WireValidators.ValidateWormScheme(ok);
        Assert.Throws<KeyledgeCustodyViolationException>(() => WireValidators.ValidateWormScheme("keyledge-cmk-vault"));
        Assert.Throws<KeyledgeFormatException>(() => WireValidators.ValidateWormScheme("local-disk"));
    }
}
