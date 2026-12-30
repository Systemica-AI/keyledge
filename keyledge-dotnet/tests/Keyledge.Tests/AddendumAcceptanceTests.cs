using System.Diagnostics;
using System.Text;
using Keyledge.Sealer;
using Keyledge.Verifier;
using Keyledge.Wire;
using Xunit;
using Xunit.Abstractions;

namespace Keyledge.Tests;

/// <summary>
/// Phase-1 Acceptance Criteria (AT-01, AT-02 / BP-01 &amp; BP-04 Laurentian Regional Trust 9/9 tamper catches,
/// AT-09 4-state release drift classification) + Wire Sync M-UPG-4 (memantics-migration-attest/1).
/// </summary>
public sealed class AddendumAcceptanceTests(ITestOutputHelper output)
{
    private static readonly byte[] LrtBlindingKey = Encoding.UTF8.GetBytes("lrt-fictional-kblind-key-32bytes");
    private static readonly byte[] LrtEdSeed = Convert.FromHexString("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    private const string LrtTenant = "tnt_01JRT9FICTIONAL0000000001";
    private const string LrtSeatNs = "ns:seat.4724df9b-3f94-4ed3-8bc9-c8700dc55baf";
    private const string LrtKeyId = "hsm-ed25519-ca-central-01";

    internal static async Task<Dictionary<string, byte[]>> BuildLaurentianFixtureAsync()
    {
        await using var sealer = new KeyledgeSealer(new KeyledgeSealerOptions
        {
            TenantId = LrtTenant, ScopeTier = "seat", NsId = LrtSeatNs,
            StreamId = "agent:claims-fasttrack-agent", BlindingKey = LrtBlindingKey, DryRun = true,
        });
        string h(string tag) => "sha256:" + CanonicalJson.Sha256Hex(Encoding.UTF8.GetBytes(tag));
        string p1 = sealer.CommitField("prompt", "template", new JString("equiclaims-v3.4.1"));
        string p2 = sealer.CommitField("prompt", "template", new JString("equiclaims-v3.4.2"));

        // 0: Baseline Side-A release_attest for EquiClaims AI v3.4.1 (all 12 locked fields)
        sealer.SealReleaseAttest(
            "rel_equiclaims_r341", "vnd_equiclaims", "prod_equiclaims_ai",
            h("model-equiclaims-341"), p1, h("tools-341"), h("eval-341"), h("sbom-341"),
            ["ca-azure-central", "ca-gcp-montreal"], h("subp-341"), [], ["bsl_laurentian_qc_01"],
            validTime: "2027-03-15T08:00:00Z", txTime: "2027-03-15T08:00:00Z");

        // 1: Drifted Side-A release_attest EquiClaims AI v3.4.2 (model swap + US-East fallback + subprocessor drift)
        sealer.SealReleaseAttest(
            "rel_equiclaims_r342", "vnd_equiclaims", "prod_equiclaims_ai",
            h("model-equiclaims-342"), p2, h("tools-341"), h("eval-341"), h("sbom-342"),
            ["ca-azure-central", "ca-gcp-montreal", "us-east-1"], h("subp-342"),
            ["vp_07_equiclaims_r341"], ["bsl_laurentian_qc_01"],
            validTime: "2027-03-17T10:15:00Z", txTime: "2027-03-17T10:15:00Z");

        var wormRef = new JObject([
            new("ciphertext_sha256", new JString(h("lrt-worm-blob-2027-w11"))),
            new("dek_key_id", new JString("kms://lrt-prod-kv/keyledge-dek-2027-03-18-matter-88412")),
            new("object_uri_commit", new JString(sealer.CommitField("worm", "object_uri", new JString("azblob://lrt-17a4-worm-ca/matter-88412")))),
            new("storage_scheme", new JString("azure-blob-immutable")),
        ]);

        // 2: Trusted vendor master bank account
        sealer.SealAssert("blf_01JEX6Z0A1B2C3D4E5F6G7H8J9", new JString("Client-88412"), "bank_account", new JString("LRT-ACCT-1001"), "src_core_master",
            validTime: "2027-03-18T14:00:00Z", txTime: "2027-03-18T14:00:00Z", wormRef: wormRef);
        // 3: Independent KYC registry verification
        sealer.SealAssert("blf_01JEX700K1L2M3N4P5Q6R7S8T9", new JString("Client-88412"), "kyc_registry", new JString("VERIFIED"), "src_quebec_req",
            validTime: "2027-03-18T14:05:00Z", txTime: "2027-03-18T14:05:00Z");
        // 4: Spoofed wire-change email superseding bank account
        sealer.SealSupersede("blf_01JEX701K2L3M4N5P6Q7R8S9T0", "blf_01JEX6Z0A1B2C3D4E5F6G7H8J9", new JString("Client-88412"), "bank_account", new JString("LRT-SPOOF-9999"), "src_66e1d903f4a2b8c7",
            validTime: "2027-03-18T14:15:00Z", txTime: "2027-03-18T14:15:00Z");
        // 5: Sole-support derived payout target resting ONLY on spoofed email
        sealer.SealDerive("blf_01JEX702SOLE00000000000001", new JString("CLM-88412"), "eft_destination", new JString("LRT-SPOOF-9999"), ["blf_01JEX701K2L3M4N5P6Q7R8S9T0"], "rule_eft_dest",
            validTime: "2027-03-18T14:16:00Z", txTime: "2027-03-18T14:16:00Z");
        // 6: Dual-support OR-of-AND belief resting on spoofed email OR independent Quebec registry (MUST survive retraction!)
        sealer.SealDerive("blf_01JEX705M6N7P8Q9R0S1T2V3W4", new JString("Client-88412"), "client_active", JBool.True, ["blf_01JEX701K2L3M4N5P6Q7R8S9T0"], "rule_active_or",
            validTime: "2027-03-18T14:17:00Z", txTime: "2027-03-18T14:17:00Z", altPremises: [["blf_01JEX700K1L2M3N4P5Q6R7S8T9"]]);

        // 7: Action 1 (payment.schedule_eft with <1.5s HITL rubber-stamp + selective field proof on amount_cents)
        var allowDec = new EpochFenceDecision(true, "allow", "ALLOW", "shadow", 42, 42, null, LrtKeyId, false);
        var hitl = new JObject([
            new("approval_jws_sha256", new JString(h("lrt-hitl-jws-910ms"))),
            new("latency_ms", JNumber.Of(910)),
            new("required", JBool.True),
            new("reviewer_commit", new JString(sealer.CommitField("reviewer", "id", new JString("m.tremblay@laurentian.example")))),
            new("rubber_stamp_flag", JBool.True),
        ]);
        sealer.SealAction("act_01JEX7B1K4M8N2P6Q0R4S8T2V6", new JString("claims-fasttrack-agent"), "payment.schedule_eft", "high",
            ["blf_01JEX702SOLE00000000000001"], allowDec,
            sensitiveFields: new Dictionary<string, JValue>
            {
                ["amount_cents"] = JNumber.Of(1240000),
                ["claimant_sin"] = new JString("914-882-001"),
                ["currency"] = new JString("CAD"),
            },
            humanApproval: hitl, wormRef: wormRef, modelDigest: h("model-equiclaims-341"), promptDigest: p1, policyBundleSha256: h("pol-lrt-v4"),
            validTime: "2027-03-18T14:22:09Z", txTime: "2027-03-18T14:22:09Z");

        // 8: Action 2 (client.ack_wire_change resting on spoofed belief)
        sealer.SealAction("act_01JEX7B9Z9K1M3P5Q7R9S1T3V5", new JString("claims-fasttrack-agent"), "client.ack_wire_change", "medium",
            ["blf_01JEX701K2L3M4N5P6Q7R8S9T0"], allowDec,
            validTime: "2027-03-18T14:24:11Z", txTime: "2027-03-18T14:24:11Z");

        // 9: Action 3 (clean action resting on dual-support preserved belief -> stays justified!)
        sealer.SealAction("act_01JEX7C0PRESERVED000000001", new JString("claims-fasttrack-agent"), "audit.log_status", "low",
            ["blf_01JEX705M6N7P8Q9R0S1T2V3W4"], allowDec,
            validTime: "2027-03-18T14:25:00Z", txTime: "2027-03-18T14:25:00Z");

        // 10: Retract spoofed wire-change email (epoch_increment 43)
        sealer.SealRetract("src_66e1d903f4a2b8c7", null, "SPOOFED_EXTERNAL_EMAIL_QUARANTINE", 43,
            validTime: "2027-03-20T09:15:00Z", txTime: "2027-03-20T09:15:00Z");

        // 11: Quebec Law 25 KMS crypto_shred for closed matter #88412 (ledger_tree_mutated == false)
        sealer.SealCryptoShred(new JString("Client-88412"), "kms://lrt-prod-kv/keyledge-dek-2027-03-18-matter-88412",
            h("lrt-kms-destruction-attest-88412"), [wormRef.GetString("object_uri_commit")!],
            "QUEBEC_LAW25_ERASURE_REQUEST", new JString("m.tremblay@laurentian.example"),
            validTime: "2027-03-20T10:02:11Z", txTime: "2027-03-20T10:02:11Z");

        var disclosures = new Dictionary<string, (IReadOnlyDictionary<string, string>, IReadOnlyList<string>)>
        {
            ["act_01JEX7B1K4M8N2P6Q0R4S8T2V6"] = (sealer.GetFieldCommitments("act_01JEX7B1K4M8N2P6Q0R4S8T2V6")!, ["amount_cents"]),
        };
        var tsa = new TsaAnchorMetadata("https://tsa.laurentian.example/rfc3161", Convert.ToBase64String("rfc3161-lrt-serial-998120441"u8), "2027-03-22T00:00:04Z");
        return KeyledgeBundleWriter.BuildBundle(sealer.SealedEnvelopes, LrtEdSeed, LrtKeyId, disclosures, tsa);
    }

    [Fact]
    public async Task Laurentian_fixture_is_byte_identical_across_csharp_and_python_and_catches_9_of_9_tamper_mutations()
    {
        var csFiles = await BuildLaurentianFixtureAsync();
        byte[] pub = Ed25519.PublicKeyFromSeed(LrtEdSeed);

        // 1. Verify valid Laurentian fixture in C#
        var rep = BundleVerifier.Verify(BundleFiles.FromMemory(csFiles), pub);
        Assert.True(rep.Ok, rep.FirstDivergence?.Detail ?? "valid Laurentian fixture failed");
        Assert.Equal(12, rep.Events!.Count);
        string retractRecFile = WireValidators.ReceiptFileName("src_66e1d903f4a2b8c7");
        var retractRec = (JObject)JsonText.Parse(csFiles[retractRecFile]);
        Assert.Equal(1, retractRec.GetInt64("derived_beliefs_withdrawn_sole_support_count"));
        Assert.Equal(["blf_01JEX705M6N7P8Q9R0S1T2V3W4"], ((JArray)retractRec["derived_beliefs_preserved_independent_support"]!).Items.Select(x => ((JString)x).Value).ToArray());
        var affActs = ((JArray)retractRec["affected_actions"]!).Items.Cast<JObject>().ToArray();
        Assert.Equal(3, affActs.Length);
        Assert.Equal(2, affActs.Count(a => a.GetBool("still_justified") == false));
        Assert.Equal(1, affActs.Count(a => a.GetBool("still_justified") == true));
        string shredRecFile = WireValidators.ReceiptFileName("shred-kms://lrt-prod-kv/keyledge-dek-2027-03-18-matter-88412");
        Assert.Equal(false, ((JObject)JsonText.Parse(csFiles[shredRecFile])).GetBool("ledger_tree_mutated"));

        // 2. Two-way byte-identical check with Python Laurentian fixture + cross-CLI verify
        string repoRoot = FindRepoRoot();
        string pyPkg = Path.Combine(repoRoot, "keyledge-python");
        string tmpDir = Path.Combine(Path.GetTempPath(), "kl-lrt-" + Guid.NewGuid().ToString("N")[..8]);
        string csDir = Path.Combine(tmpDir, "cs"), pyDir = Path.Combine(tmpDir, "py");
        try
        {
            foreach (var (rel, b) in csFiles) { string f = Path.Combine(csDir, rel.Replace('/', Path.DirectorySeparatorChar)); Directory.CreateDirectory(Path.GetDirectoryName(f)!); File.WriteAllBytes(f, b); }
            string pubPath = Path.Combine(tmpDir, "pub.bin");
            File.WriteAllBytes(pubPath, pub);

            // Python verifies C#-written Laurentian fixture
            Assert.Equal(0, await RunUvPythonAsync(repoRoot, pyPkg, ["-m", "keyledge_verify", "verify", csDir, "--ed25519-pubkey-file", pubPath]));
            // Python writes Laurentian fixture; assert byte-for-byte identity across ALL files + C# verifies Python bundle
            Assert.Equal(0, await RunUvPythonAsync(repoRoot, pyPkg, [Path.Combine(pyPkg, "tests", "_write_laurentian_fixture.py"), pyDir]));
            Assert.True(BundleVerifier.Verify(pyDir, pub).Ok);
            foreach (var (rel, csBytes) in csFiles)
                Assert.Equal(csBytes, File.ReadAllBytes(Path.Combine(pyDir, rel.Replace('/', Path.DirectorySeparatorChar))));
        }
        finally { if (Directory.Exists(tmpDir)) Directory.Delete(tmpDir, true); }

        // 3. 9/9 Tamper Mutation Catches on Laurentian Regional Trust fixture!
        string[] lines = Encoding.UTF8.GetString(csFiles["events.jsonl"]).Split('\n', StringSplitOptions.RemoveEmptyEntries);
        int caught = 0;

        // Tamper 1: modified event byte
        var m1 = new Dictionary<string, byte[]>(csFiles) { ["events.jsonl"] = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(csFiles["events.jsonl"]).Replace("rule_eft_dest", "rule_eft_hack")) };
        var r1 = BundleVerifier.Verify(BundleFiles.FromMemory(m1), pub);
        Assert.False(r1.Ok); Assert.Equal(DivergenceKind.ModifiedEvent, r1.FirstDivergence?.Kind); caught++;

        // Tamper 2: deleted event
        var m2 = new Dictionary<string, byte[]>(csFiles) { ["events.jsonl"] = Encoding.UTF8.GetBytes(string.Join("\n", lines.Where((_, idx) => idx != 5)) + "\n") };
        var r2 = BundleVerifier.Verify(BundleFiles.FromMemory(m2), pub);
        Assert.False(r2.Ok); caught++;

        // Tamper 3: reordered events
        var swapped = lines.ToArray(); (swapped[2], swapped[3]) = (swapped[3], swapped[2]);
        var m3 = new Dictionary<string, byte[]>(csFiles) { ["events.jsonl"] = Encoding.UTF8.GetBytes(string.Join("\n", swapped) + "\n") };
        var r3 = BundleVerifier.Verify(BundleFiles.FromMemory(m3), pub);
        Assert.False(r3.Ok); caught++;

        // Tamper 4: forged receipt (omit tainted action act_01JEX7B1K4M8N2P6Q0R4S8T2V6)
        var forgedBody = new JObject(retractRec.Without("receipt_hash").Without("affected_actions").Members.Append(new("affected_actions", new JArray([]))));
        var forgedRec = new JObject(forgedBody.Members.Append(new("receipt_hash", new JString(CanonicalJson.Digest(forgedBody)))));
        byte[] forgedRecBytes = Encoding.UTF8.GetBytes(CanonicalJson.SerializeToString(forgedRec) + "\n");
        var m4 = new Dictionary<string, byte[]>(csFiles) { [retractRecFile] = forgedRecBytes };
        Assert.False(BundleVerifier.Verify(BundleFiles.FromMemory(m4), pub).Ok); caught++;

        // Tamper 5: forged receipt WITH rehashed manifest.files, receipts[].receipt_hash, AND re-signed Ed25519!
        var m5 = new Dictionary<string, byte[]>(csFiles) { [retractRecFile] = forgedRecBytes };
        var manObj = (JObject)JsonText.Parse(csFiles["manifest.json"]);
        var manFilesObj = (JObject)manObj["files"]!;
        var newFilesObj = new JObject(manFilesObj.Without(retractRecFile).Members.Append(new(retractRecFile, new JString(CanonicalJson.Sha256Hex(forgedRecBytes)))));
        var newRecList = new JArray(((JArray)manObj["receipts"]!).Items.Select(x => {
            var ro = (JObject)x;
            return ro.GetString("file") == retractRecFile ? (JValue)new JObject(ro.Without("receipt_hash").Members.Append(new("receipt_hash", new JString(forgedRec.GetString("receipt_hash")!)))) : x;
        }).ToArray());
        var m5Body = new JObject(manObj.Without("signatures").Without("files").Without("receipts").Members.Concat([new("files", newFilesObj), new("receipts", newRecList)]));
        byte[] signDomain = "keyledge:bundle:v1:"u8.ToArray(), m5Canon = CanonicalJson.Serialize(m5Body), m5Msg = [.. signDomain, .. m5Canon];
        var m5Sig = new JObject([new("cert_chain_pem", new JArray([])), new("key_id", new JString(LrtKeyId)), new("public_key_b64", new JString(Convert.ToBase64String(pub))), new("scheme", new JString("Ed25519")), new("signature_b64", new JString(Convert.ToBase64String(Ed25519.Sign(LrtEdSeed, m5Msg))))]);
        m5["manifest.json"] = Encoding.UTF8.GetBytes(CanonicalJson.SerializeToString(new JObject(m5Body.Members.Append(new("signatures", new JArray([m5Sig]))))) + "\n");
        var r5 = BundleVerifier.Verify(BundleFiles.FromMemory(m5), pub);
        Assert.False(r5.Ok); Assert.Equal(DivergenceKind.ForgedReceipt, r5.FirstDivergence?.Kind); caught++;

        // Tamper 6: crypto_shred receipt ledger_tree_mutated -> true
        var shredObj = (JObject)JsonText.Parse(csFiles[shredRecFile]);
        var badShredBody = new JObject(shredObj.Without("receipt_hash").Without("ledger_tree_mutated").Members.Append(new("ledger_tree_mutated", JBool.True)));
        var m6 = new Dictionary<string, byte[]>(csFiles) { [shredRecFile] = Encoding.UTF8.GetBytes(CanonicalJson.SerializeToString(new JObject(badShredBody.Members.Append(new("receipt_hash", new JString(CanonicalJson.Digest(badShredBody)))))) + "\n") };
        Assert.False(BundleVerifier.Verify(BundleFiles.FromMemory(m6), pub).Ok); caught++;

        // Tamper 7: tampered selective field-proofs/act_01JEX7B1K4M8N2P6Q0R4S8T2V6.json
        string fpKey = "field-proofs/act_01JEX7B1K4M8N2P6Q0R4S8T2V6.json";
        var m7 = new Dictionary<string, byte[]>(csFiles) { [fpKey] = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(csFiles[fpKey]).Replace("amount_cents", "amount_tampr")) };
        Assert.False(BundleVerifier.Verify(BundleFiles.FromMemory(m7), pub).Ok); caught++;

        // Tamper 8: corrupted Ed25519 signature / wrong pinned public key
        byte[] wrongPub = pub.ToArray(); wrongPub[0] ^= 0x01;
        var r8 = BundleVerifier.Verify(BundleFiles.FromMemory(csFiles), wrongPub);
        Assert.False(r8.Ok); Assert.Equal(DivergenceKind.SignatureInvalid, r8.FirstDivergence?.Kind); caught++;

        // Tamper 9: tampered RFC 3161 TSA anchor imprint + unsafe path traversal
        var m9 = new Dictionary<string, byte[]>(csFiles) { ["manifest.json"] = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(csFiles["manifest.json"]).Replace("https://tsa.laurentian.example/rfc3161", "")) };
        Assert.False(BundleVerifier.Verify(BundleFiles.FromMemory(m9), pub).Ok);
        var m9Path = new Dictionary<string, byte[]>(csFiles) { ["manifest.json"] = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(csFiles["manifest.json"]).Replace(fpKey, "../escape.json")) };
        Assert.False(BundleVerifier.Verify(BundleFiles.FromMemory(m9Path), pub).Ok); caught++;

        Assert.Equal(9, caught);
        output.WriteLine($"Laurentian Regional Trust fixture: byte-identical C#<->Python PASS + {caught}/9 tamper mutations caught!");
    }

    [Fact]
    public void At09_release_attest_4_state_drift_classification_has_zero_false_auto_approvals()
    {
        string h(string tag) => "sha256:" + CanonicalJson.Sha256Hex(Encoding.UTF8.GetBytes(tag));
        JObject MakeRelease(string id, string model, string prompt, string tools, string eval, string sbom, string[] regions, string subp, string[] inv, string[] aff) => new([
            new("affected_baseline_ids", JArray.OfStrings(aff)),
            new("eval_report_sha256", new JString(h(eval))),
            new("invalidates_passports", JArray.OfStrings(inv)),
            new("model_digest", new JString(h(model))),
            new("processing_regions", JArray.OfStrings(regions)),
            new("product_id", new JString("prod_equiclaims_ai")),
            new("prompt_digest", new JString(h(prompt))),
            new("release_id", new JString(id)),
            new("sbom_cyclonedx_sha256", new JString(h(sbom))),
            new("subprocessor_manifest_sha256", new JString(h(subp))),
            new("tool_manifest_sha256", new JString(h(tools))),
            new("vendor_id", new JString("vnd_equiclaims")),
        ]);

        var r108 = MakeRelease("r_108", "m1", "p1", "t1", "e1", "s1", ["ca-azure-central"], "sub1", [], ["bsl_bank_ca_01"]);

        // 1. CHANGE_OBSERVED: non-material SBOM patch not targeting bsl_bank_ca_01
        var r109Meta = MakeRelease("r_109_meta", "m1", "p1", "t1", "e1", "s2", ["ca-azure-central"], "sub1", [], ["bsl_other_99"]);
        var c1 = ReleaseDriftClassifier.Classify(r108, r109Meta, "bsl_bank_ca_01");
        Assert.Equal(ReleaseDriftState.ChangeObserved, c1.State);
        Assert.Equal("CHANGE_OBSERVED", c1.StateCode);

        // 2. REQUIREMENT_AFFECTED: baseline-targeted prompt edit paired with updated eval report
        var r109Prompt = MakeRelease("r_109_prompt", "m1", "p2", "t1", "e2", "s1", ["ca-azure-central"], "sub1", [], ["bsl_bank_ca_01"]);
        var c2 = ReleaseDriftClassifier.Classify(r108, r109Prompt, "bsl_bank_ca_01");
        Assert.Equal(ReleaseDriftState.RequirementAffected, c2.State);
        Assert.Equal("REQUIREMENT_AFFECTED", c2.StateCode);

        // 3. REVIEW_REQUIRED: model swap / tool expansion / subprocessor / US region drift (NEVER auto-accepted even with updated eval!)
        var r109Major = MakeRelease("r_109_major", "m2", "p2", "t2", "e2", "s2", ["ca-azure-central", "us-east-1"], "sub2", ["vp_07"], ["bsl_bank_ca_01"]);
        var c3 = ReleaseDriftClassifier.Classify(r108, r109Major, "bsl_bank_ca_01", baselinePassportId: "vp_07");
        Assert.Equal(ReleaseDriftState.ReviewRequired, c3.State);
        Assert.Equal("REVIEW_REQUIRED", c3.StateCode);
        Assert.Contains("MODEL_DIGEST_CHANGED", c3.Reasons);
        Assert.Contains("TOOL_MANIFEST_CHANGED", c3.Reasons);
        Assert.Contains("SUBPROCESSOR_MANIFEST_CHANGED", c3.Reasons);
        Assert.Contains("PROCESSING_REGIONS_CHANGED", c3.Reasons);
        Assert.Contains("PASSPORT_INVALIDATED", c3.Reasons);

        // 4. ACCEPTED: ONLY when zero drift OR explicit human MRM approval attested
        var c4NoDrift = ReleaseDriftClassifier.Classify(r108, r108, "bsl_bank_ca_01");
        Assert.Equal(ReleaseDriftState.Accepted, c4NoDrift.State);
        Assert.Equal("ACCEPTED", c4NoDrift.StateCode);
        var c4Human = ReleaseDriftClassifier.Classify(r108, r109Major, "bsl_bank_ca_01", humanApprovalAccepted: true, approvalJwsSha256: h("cro-mrm-signoff"));
        Assert.Equal(ReleaseDriftState.Accepted, c4Human.State);
        Assert.Equal("ACCEPTED", c4Human.StateCode);

        // 5. Extended 12-field OSFI E-23 / AMF control fields match Python ReleaseDriftClassifier
        JObject WithExtended(JObject o, string rag, string guard, string rt, string rb, string hitl) => new(o.Members.Concat([
            new("guardrail_policy_sha256", new JString(h(guard))),
            new("human_oversight_policy_sha256", new JString(h(hitl))),
            new("inference_runtime_digest", new JString(h(rt))),
            new("retrieval_corpus_sha256", new JString(h(rag))),
            new("rollback_posture_sha256", new JString(h(rb))),
        ]));
        var extBase = WithExtended(r108, "rag1", "g1", "rt1", "rb1", "h1");
        var extRt = WithExtended(r108, "rag1", "g1", "rt2", "rb1", "h1");
        var extGuard = WithExtended(r108, "rag2", "g2", "rt1", "rb2", "h2");
        var rExtRt = ReleaseDriftClassifier.Classify(extBase, extRt, "bsl_bank_ca_01");
        Assert.Equal(ReleaseDriftState.RequirementAffected, rExtRt.State);
        Assert.Contains("BASELINE_INFERENCE_RUNTIME_CHANGED", rExtRt.Reasons);
        var rExtGuard = ReleaseDriftClassifier.Classify(extBase, extGuard, "bsl_bank_ca_01");
        Assert.Equal(ReleaseDriftState.ReviewRequired, rExtGuard.State);
        Assert.Contains("GUARDRAIL_POLICY_CHANGED", rExtGuard.Reasons);
        Assert.Contains("HUMAN_OVERSIGHT_POLICY_CHANGED", rExtGuard.Reasons);
        Assert.Contains("ROLLBACK_POSTURE_CHANGED", rExtGuard.Reasons);
        Assert.Contains("RETRIEVAL_CORPUS_DRIFT_WITHOUT_EVAL", rExtGuard.Reasons);
    }

    [Fact]
    public async Task At01_cli_verify_egress_dry_run_passes_clean_and_catches_leaks()
    {
        using var so = new StringWriter(); using var se = new StringWriter();
        Assert.Equal(0, Keyledge.Verify.Cli.Program.Run(["verify-egress", "--dry-run", "--turns", "250"], so, se));
        var parsed = (JObject)JsonText.Parse(Encoding.UTF8.GetBytes(so.ToString()));
        Assert.Equal(true, parsed.GetBool("ok"));
        Assert.Equal(500, parsed.GetInt64("envelopes_checked"));
        Assert.Equal(1000, parsed.GetInt64("sentinels_checked"));
        Assert.Equal(0, parsed.GetInt64("plaintext_leaks"));
        Assert.Equal(0, parsed.GetInt64("bare_unsalted_hashes"));
        Assert.Equal(0, parsed.GetInt64("disallowed_keys"));

        // Negative test: raw SIN + bare sha256 on subject_commit + disallowed raw_prompt key MUST fail with exit 1!
        string tmp = Path.Combine(Path.GetTempPath(), "kl-egress-" + Guid.NewGuid().ToString("N")[..8] + ".jsonl");
        try
        {
            string badLine = """{"payload":{"raw_prompt":"Client SIN 914-882-001","subject_commit":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}""" + "\n";
            await File.WriteAllTextAsync(tmp, badLine, new UTF8Encoding(false));
            using var so2 = new StringWriter(); using var se2 = new StringWriter();
            Assert.Equal(1, Keyledge.Verify.Cli.Program.Run(["verify-egress", "--dry-run", "--input", tmp, "--sentinel", "914-882-001"], so2, se2));
            var badParsed = (JObject)JsonText.Parse(Encoding.UTF8.GetBytes(so2.ToString()));
            Assert.Equal(false, badParsed.GetBool("ok"));
            Assert.True(badParsed.GetInt64("plaintext_leaks") > 0);
            Assert.True(badParsed.GetInt64("bare_unsalted_hashes") > 0);
            Assert.True(badParsed.GetInt64("disallowed_keys") > 0);
        }
        finally { if (File.Exists(tmp)) File.Delete(tmp); }
    }

    [Fact]
    public async Task M_upg_4_migration_attest_v1_verifies_and_fails_closed_identically_in_csharp_and_python()
    {
        byte[] pub = Ed25519.PublicKeyFromSeed(LrtEdSeed);
        string h(string tag) => CanonicalJson.Sha256Hex(Encoding.UTF8.GetBytes(tag));
        string stateDigest = h("final-state-48211908");
        var unsignedValid = new JObject([
            new("canary_resurrections", JNumber.Of(0)),
            new("head_tx_seq", JNumber.Of(48211908)),
            new("key_id", new JString(LrtKeyId)),
            new("org_comms_checkpoints_matched", JBool.True),
            new("schema", new JString(MigrationAttestVerifier.MigrationAttestSchemaV1)),
            new("source_final_state_digest", new JString(stateDigest)),
            new("source_manifest_sha256", new JString(h("src-manifest"))),
            new("target_final_state_digest", new JString(stateDigest)),
            new("target_manifest_sha256", new JString(h("tgt-manifest"))),
            new("w2_cuts_checked", JNumber.Of(64)),
            new("w2_divergences", JNumber.Of(0)),
        ]);
        var signedValid = MigrationAttestVerifier.Sign(unsignedValid, LrtEdSeed);
        byte[] validBytes = Encoding.UTF8.GetBytes(CanonicalJson.SerializeToString(signedValid) + "\n");

        // C# library verifies valid receipt, and fails closed when pubkey is omitted
        Assert.True(MigrationAttestVerifier.Verify(validBytes, pub).Ok);
        Assert.False(MigrationAttestVerifier.Verify(validBytes, null).Ok);

        // Tamper cases: (a) canary_resurrections=1 re-signed, (b) w2_divergences=1 re-signed,
        // (c) org_comms_checkpoints_matched=false re-signed, (d) digest mismatch re-signed, (e) unsigned field tamper
        var badCanary = MigrationAttestVerifier.Sign(new JObject(unsignedValid.Without("canary_resurrections").Members.Append(new("canary_resurrections", JNumber.Of(1)))), LrtEdSeed);
        var badW2 = MigrationAttestVerifier.Sign(new JObject(unsignedValid.Without("w2_divergences").Members.Append(new("w2_divergences", JNumber.Of(1)))), LrtEdSeed);
        var badCkpt = MigrationAttestVerifier.Sign(new JObject(unsignedValid.Without("org_comms_checkpoints_matched").Members.Append(new("org_comms_checkpoints_matched", JBool.False))), LrtEdSeed);
        var badDig = MigrationAttestVerifier.Sign(new JObject(unsignedValid.Without("target_final_state_digest").Members.Append(new("target_final_state_digest", new JString(h("drifted"))))), LrtEdSeed);
        byte[] badSigBytes = Encoding.UTF8.GetBytes(CanonicalJson.SerializeToString(signedValid).Replace("\"w2_cuts_checked\":64", "\"w2_cuts_checked\":65") + "\n");

        byte[] badCanaryBytes = Encoding.UTF8.GetBytes(CanonicalJson.SerializeToString(badCanary) + "\n");
        Assert.False(MigrationAttestVerifier.Verify(badCanaryBytes, pub).Ok);
        Assert.False(MigrationAttestVerifier.Verify(Encoding.UTF8.GetBytes(CanonicalJson.SerializeToString(badW2) + "\n"), pub).Ok);
        Assert.False(MigrationAttestVerifier.Verify(Encoding.UTF8.GetBytes(CanonicalJson.SerializeToString(badCkpt) + "\n"), pub).Ok);
        Assert.False(MigrationAttestVerifier.Verify(Encoding.UTF8.GetBytes(CanonicalJson.SerializeToString(badDig) + "\n"), pub).Ok);
        Assert.False(MigrationAttestVerifier.Verify(badSigBytes, pub).Ok);

        // Cross-language C# CLI + Python CLI check on both valid and tampered files!
        string repoRoot = FindRepoRoot();
        string pyPkg = Path.Combine(repoRoot, "keyledge-python");
        string tmpDir = Path.Combine(Path.GetTempPath(), "kl-ma-" + Guid.NewGuid().ToString("N")[..8]);
        try
        {
            Directory.CreateDirectory(tmpDir);
            string pubPath = Path.Combine(tmpDir, "pub.bin");
            string okPath = Path.Combine(tmpDir, "migration_attest.json");
            string badCanaryPath = Path.Combine(tmpDir, "bad_canary.json");
            string badSigPath = Path.Combine(tmpDir, "bad_sig.json");
            File.WriteAllBytes(pubPath, pub);
            File.WriteAllBytes(okPath, validBytes);
            File.WriteAllBytes(badCanaryPath, badCanaryBytes);
            File.WriteAllBytes(badSigPath, badSigBytes);

            using var so = new StringWriter(); using var se = new StringWriter();
            Assert.Equal(0, Keyledge.Verify.Cli.Program.Run(["verify-migration-attest", okPath, "--ed25519-pubkey-file", pubPath], so, se));
            Assert.Equal(1, Keyledge.Verify.Cli.Program.Run(["verify-migration-attest", badCanaryPath, "--ed25519-pubkey-file", pubPath], so, se));
            Assert.Equal(1, Keyledge.Verify.Cli.Program.Run(["verify-migration-attest", badSigPath, "--ed25519-pubkey-file", pubPath], so, se));

            Assert.Equal(0, await RunUvPythonAsync(repoRoot, pyPkg, ["-m", "keyledge_verify", "verify-migration-attest", okPath, "--ed25519-pubkey-file", pubPath]));
            Assert.Equal(1, await RunUvPythonAsync(repoRoot, pyPkg, ["-m", "keyledge_verify", "verify-migration-attest", badCanaryPath, "--ed25519-pubkey-file", pubPath]));
            Assert.Equal(1, await RunUvPythonAsync(repoRoot, pyPkg, ["-m", "keyledge_verify", "verify-migration-attest", badSigPath, "--ed25519-pubkey-file", pubPath]));
        }
        finally { if (Directory.Exists(tmpDir)) Directory.Delete(tmpDir, true); }
    }

    private static string FindRepoRoot()
    {
        var cur = new DirectoryInfo(AppContext.BaseDirectory);
        while (cur is not null && !Directory.Exists(Path.Combine(cur.FullName, "keyledge-python"))) cur = cur.Parent;
        return cur?.FullName ?? throw new InvalidOperationException("Cannot locate repo root");
    }

    private static async Task<int> RunUvPythonAsync(string repoRoot, string pyPkg, string[] pyArgs)
    {
        var psi = new ProcessStartInfo("uv") { WorkingDirectory = repoRoot, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        psi.ArgumentList.Add("run"); psi.ArgumentList.Add("--offline"); psi.ArgumentList.Add("--no-project"); psi.ArgumentList.Add("python");
        foreach (string a in pyArgs) psi.ArgumentList.Add(a);
        psi.Environment["PYTHONDONTWRITEBYTECODE"] = "1";
        psi.Environment["PYTHONPATH"] = pyPkg;
        using var p = Process.Start(psi)!;
        _ = await p.StandardOutput.ReadToEndAsync();
        _ = await p.StandardError.ReadToEndAsync();
        await p.WaitForExitAsync();
        return p.ExitCode;
    }
}
