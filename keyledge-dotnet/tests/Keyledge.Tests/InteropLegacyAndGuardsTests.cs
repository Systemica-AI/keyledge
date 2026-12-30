using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Keyledge.Sealer;
using Keyledge.Verifier;
using Keyledge.Wire;
using Xunit;
using Xunit.Abstractions;

namespace Keyledge.Tests;

public sealed class InteropLegacyAndGuardsTests(ITestOutputHelper output)
{
    private static readonly byte[] InteropBlindingKey = Encoding.UTF8.GetBytes("keyledge-interop-blinding-key-32");
    private static readonly byte[] InteropEdSeed = Convert.FromHexString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    private const string SeatNs = "ns:seat.4724df9b-3f94-4ed3-8bc9-c8700dc55baf";

    private static string? ResolveLegacyFixturesRoot()
    {
        string? envDir = Environment.GetEnvironmentVariable("KEYLEDGE_LEGACY_FIXTURES_DIR")?.Trim();
        if (!string.IsNullOrEmpty(envDir)) return envDir;
        string repoRoot = FindRepoRoot();
        foreach (string candidate in new[]
        {
            Path.Combine(repoRoot, "keyledge-python", "tests", "fixtures", "legacy"),
            Path.Combine(repoRoot, "tests", "fixtures", "legacy-notary"),
        })
        {
            if (Directory.Exists(candidate)) return candidate;
        }
        return null;
    }

    private static Dictionary<string, byte[]> BuildPortableLegacyBundle(string schema, byte[]? hmacKey)
    {
        string prev = WireConstants.GenesisHash;
        var events = new List<JObject>();
        void Add(long tx, string t, string kind, JObject payload)
        {
            var body = new JObject([
                new("kind", new JString(kind)), new("payload", payload),
                new("tx", JNumber.Of(tx)), new("tx_time", new JString(t)), new("valid_time", new JString(t)),
            ]);
            string h = CanonicalJson.ChainHash(prev, body);
            events.Add(new JObject(body.Members.Concat([new("hash", new JString(h)), new("prev_hash", new JString(prev))])));
            prev = h;
        }
        Add(0, "2026-01-10T09:00:00Z", "assert", new JObject([new("attribute", new JString("acct")), new("belief_id", new JString("b0")), new("source", new JString("src_a")), new("subject", new JString("S1")), new("value", new JString("A1"))]));
        Add(1, "2026-01-10T09:01:00Z", "derive", new JObject([new("attribute", new JString("pay")), new("belief_id", new JString("b1")), new("premises", JArray.OfStrings(["b0"])), new("rule", new JString("r1")), new("subject", new JString("S1")), new("value", new JString("A1"))]));
        Add(2, "2026-01-10T09:02:00Z", "action", new JObject([new("action", new JString("pay.send")), new("action_id", new JString("a0")), new("actor", new JString("bot")), new("relied_on", JArray.OfStrings(["b1"]))]));
        Add(3, "2026-01-10T09:03:00Z", "retract", new JObject([new("effective_from", JNull.Instance), new("reason", new JString("spoofed")), new("source", new JString("src_a"))]));

        byte[] eventsBytes = Encoding.UTF8.GetBytes(string.Join("\n", events.Select(CanonicalJson.SerializeToString)) + "\n");
        var recBody = new JObject([
            new("affected_actions", new JArray([new JObject([new("action", new JString("pay.send")), new("action_id", new JString("a0")), new("recorded_before_retraction", JBool.True), new("tx", JNumber.Of(2))])])),
            new("chain_length_at_issue", JNumber.Of(4)),
            new("direct_beliefs", JArray.OfStrings(["b0"])),
            new("downstream_beliefs", JArray.OfStrings(["b1"])),
            new("effective_from", JNull.Instance),
            new("head_hash_at_issue", new JString(events[^1].GetString("hash")!)),
            new("reason", new JString("spoofed")),
            new("retraction", new JObject([new("hash", new JString(events[3].GetString("hash")!)), new("prev_hash", new JString(events[3].GetString("prev_hash")!)), new("tx", JNumber.Of(3)), new("tx_time", new JString(events[3].GetString("tx_time")!))])),
            new("schema", new JString(WireConstants.LegacyReceiptSchemaV1)),
            new("source", new JString("src_a")),
        ]);
        string recHash = CanonicalJson.Digest(recBody);
        var rec = new JObject(recBody.Members.Append(new("receipt_hash", new JString(recHash))));
        byte[] recBytes = Encoding.UTF8.GetBytes(CanonicalJson.SerializeToString(rec) + "\n");
        string recFile = schema == WireConstants.LegacyBundleSchemaV2 ? WireValidators.ReceiptFileName("src_a") : "receipts/src_a.json";
        var finalStateObj = new JObject([
            new("valid", new JString("2026-01-10T09:03:00Z")),
            new("tx", new JString("2026-01-10T09:03:00Z")),
            new("beliefs", new JArray([])),
            new("actions", new JArray([
                new JObject([
                    new("action_id", new JString("a0")),
                    new("action", new JString("pay.send")),
                    new("relied_on", JArray.OfStrings(["b1"])),
                    new("still_justified", JBool.False),
                ]),
            ])),
        ]);
        string finalDigest = CanonicalJson.Digest(finalStateObj);
        var filesMap = new Dictionary<string, byte[]>(StringComparer.Ordinal) { ["events.jsonl"] = eventsBytes, [recFile] = recBytes };
        var manifest = new JObject([
            new("event_count", JNumber.Of(events.Count)),
            new("files", new JObject(filesMap.OrderBy(kv => kv.Key, CodePointComparer.Instance).Select(kv => new KeyValuePair<string, JValue>(kv.Key, new JString(CanonicalJson.Sha256Hex(kv.Value)))))),
            new("final_state", new JObject([new("digest", new JString(finalDigest)), new("tx", new JString("2026-01-10T09:03:00Z")), new("valid", new JString("2026-01-10T09:03:00Z"))])),
            new("first_tx_time", new JString(events[0].GetString("tx_time")!)),
            new("head_hash", new JString(events[^1].GetString("hash")!)),
            new("last_tx_time", new JString(events[^1].GetString("tx_time")!)),
            new("merkle_root", new JString(MerkleTree.Root(events.Select(e => e.GetString("hash")!)))),
            new("receipts", new JArray([new JObject([new("file", new JString(recFile)), new("receipt_hash", new JString(recHash)), new("source", new JString("src_a"))])])),
            new("schema", new JString(schema)),
        ]);
        if (hmacKey is not null)
        {
            string tag = Convert.ToHexStringLower(HMACSHA256.HashData(hmacKey, CanonicalJson.Serialize(manifest)));
            manifest = new JObject(manifest.Members.Append(new("signature", new JObject([new("key_id", new JString("demo-hmac-1")), new("scheme", new JString("HMAC-SHA256")), new("tag", new JString(tag))]))));
        }
        filesMap["manifest.json"] = Encoding.UTF8.GetBytes(CanonicalJson.SerializeToString(manifest) + "\n");
        return filesMap;
    }

    internal static async Task<Dictionary<string, byte[]>> BuildCanonicalInteropBundleAsync()
    {
        await using var sealer = new KeyledgeSealer(new KeyledgeSealerOptions
        {
            TenantId = "tnt_interop_01", ScopeTier = "seat", NsId = SeatNs,
            StreamId = "agent:credit-underwriter-prod", BlindingKey = InteropBlindingKey, DryRun = true,
        });
        string shaA = "sha256:" + CanonicalJson.Sha256Hex("model-v1"u8);
        string shaTool = "sha256:" + CanonicalJson.Sha256Hex("tools-v1"u8);
        string shaEval = "sha256:" + CanonicalJson.Sha256Hex("eval-v1"u8);
        string shaSbom = "sha256:" + CanonicalJson.Sha256Hex("sbom-v1"u8);
        string shaSubp = "sha256:" + CanonicalJson.Sha256Hex("subp-v1"u8);
        string shaPol = "sha256:" + CanonicalJson.Sha256Hex("policy-v1"u8);
        string shaJws = "sha256:" + CanonicalJson.Sha256Hex("approval-jws-1"u8);
        string shaKms = "sha256:" + CanonicalJson.Sha256Hex("kms-destroy-attest-1"u8);
        string promptC = sealer.CommitField("prompt", "template", new JString("underwrite-v1"));

        // 0: Side-A release_attest with all 12 normative fields
        sealer.SealReleaseAttest(
            "rel_vendor_109", "vnd_01JEX4", "prod_underwriting_copilot", shaA, promptC,
            shaTool, shaEval, shaSbom, ["ca-gcp-montreal", "ca-azure-central"], shaSubp,
            ["psp_01JEX108_prev"], ["bsl_insurer_qc_04", "bsl_bank_ca_01"],
            validTime: "2027-02-14T15:00:00Z", txTime: "2027-02-14T15:00:00Z");

        var wormRef = new JObject([
            new("ciphertext_sha256", new JString("sha256:" + CanonicalJson.Sha256Hex("cipher-blob-1"u8))),
            new("dek_key_id", new JString("kms://customer-kv/dek-subj-91a4")),
            new("object_uri_commit", new JString(sealer.CommitField("worm", "object_uri", new JString("worm://customer/turn-1")))),
            new("storage_scheme", new JString("azure-blob-immutable")),
        ]);

        // 1: assert from trusted vendor master
        sealer.SealAssert("blf_master_1", new JString("Acme Ltd"), "bank_account", new JString("ACCT-1111"), "src_vendor_master",
            validTime: "2027-02-14T15:01:00Z", txTime: "2027-02-14T15:01:00Z", wormRef: wormRef);
        // 2: assert from independent company registry (for OR-of-AND survivor proof)
        sealer.SealAssert("blf_registry_1", new JString("Acme Ltd"), "tax_status", new JString("VERIFIED"), "src_company_registry",
            validTime: "2027-02-14T15:01:00Z", txTime: "2027-02-14T15:01:00Z");
        // 3: supersede from spoofed email
        sealer.SealSupersede("blf_spoof_2", "blf_master_1", new JString("Acme Ltd"), "bank_account", new JString("ACCT-6666"), "src_email_0423",
            validTime: "2027-02-14T15:02:00Z", txTime: "2027-02-14T15:02:00Z");
        // 4: assert sourced directly from Side-A supplier release rel_vendor_109
        sealer.SealAssert("blf_vendor_score", new JString("Acme Ltd"), "risk_score", JNumber.Of(720), "rel_vendor_109",
            validTime: "2027-02-14T15:02:00Z", txTime: "2027-02-14T15:02:00Z");
        // 5: sole-support derived belief resting on spoofed email
        sealer.SealDerive("blf_pay_sole", new JString("INV-7"), "pay_to", new JString("ACCT-6666"), ["blf_spoof_2"], "rule_pay_current",
            validTime: "2027-02-14T15:03:00Z", txTime: "2027-02-14T15:03:00Z");
        // 6: OR-of-AND derived belief with BOTH spoofed primary branch AND independent registry branch (MUST survive retraction!)
        sealer.SealDerive("blf_kyc_or", new JString("Acme Ltd"), "kyc_cleared", JBool.True, ["blf_spoof_2"], "rule_kyc_or",
            validTime: "2027-02-14T15:03:00Z", txTime: "2027-02-14T15:03:00Z", altPremises: [["blf_registry_1"]]);
        // 7: action relying on sole-support belief + vendor score + human_approval + selective fields + worm_ref
        var allowDec = new EpochFenceDecision(true, "allow", "ALLOW", "shadow", 17, 17, null, "hsm-01", false);
        var humanApproval = new JObject([
            new("approval_jws_sha256", new JString(shaJws)),
            new("latency_ms", JNumber.Of(842)),
            new("required", JBool.True),
            new("reviewer_commit", new JString(sealer.CommitField("reviewer", "id", new JString("cro@bank.example")))),
            new("rubber_stamp_flag", JBool.True),
        ]);
        sealer.SealAction("act_eft_01", new JString("payments-agent"), "payment.schedule_eft", "high", ["blf_pay_sole", "blf_vendor_score"], allowDec,
            sensitiveFields: new Dictionary<string, JValue>
            {
                ["invoice_total_cents"] = JNumber.Of(1240000),
                ["sin"] = new JString("914-882-001"),
                ["currency"] = new JString("CAD"),
            },
            humanApproval: humanApproval, wormRef: wormRef, modelDigest: shaA, promptDigest: promptC, policyBundleSha256: shaPol,
            validTime: "2027-02-14T15:04:00Z", txTime: "2027-02-14T15:04:00Z");
        // 8: action relying on OR-of-AND preserved belief (remains justified!)
        sealer.SealAction("act_kyc_02", new JString("kyc-agent"), "kyc.record", "medium", ["blf_kyc_or"], allowDec,
            validTime: "2027-02-14T15:04:00Z", txTime: "2027-02-14T15:04:00Z");
        // 9: retract spoofed email src_email_0423
        sealer.SealRetract("src_email_0423", null, "SPOOFED_EXTERNAL_EMAIL_QUARANTINE", 1,
            validTime: "2027-02-14T15:05:00Z", txTime: "2027-02-14T15:05:00Z");
        // 10: retract Side-A supplier release rel_vendor_109
        sealer.SealRetract("rel_vendor_109", null, "VENDOR_UNAPPROVED_MODEL_UPDATE", 1,
            validTime: "2027-02-14T15:06:00Z", txTime: "2027-02-14T15:06:00Z");
        // 11: crypto_shred event (KMS DEK destruction, ledger_tree_mutated == false)
        sealer.SealCryptoShred(new JString("Acme Ltd"), "kms://customer-kv/dek-subj-91a4", shaKms,
            [wormRef.GetString("object_uri_commit")!], "LAW25_RIGHT_TO_ERASURE", new JString("dpo@bank.example"),
            validTime: "2027-02-14T15:07:00Z", txTime: "2027-02-14T15:07:00Z");

        var disclosures = new Dictionary<string, (IReadOnlyDictionary<string, string>, IReadOnlyList<string>)>
        {
            ["act_eft_01"] = (sealer.GetFieldCommitments("act_eft_01")!, ["invoice_total_cents"]),
        };
        var tsa = new TsaAnchorMetadata("https://tsa.example/rfc3161", Convert.ToBase64String("rfc3161-tst-token"u8), "2027-02-14T15:08:00Z");
        return KeyledgeBundleWriter.BuildBundle(sealer.SealedEnvelopes, InteropEdSeed, "hsm-ed25519-ca-central-01", disclosures, tsa);
    }

    [Fact]
    public async Task Keyledge_bundle_v1_verifies_and_detects_all_tamper_and_custody_mutations()
    {
        var files = await BuildCanonicalInteropBundleAsync();
        byte[] pub = Ed25519.PublicKeyFromSeed(InteropEdSeed);
        var rep = BundleVerifier.Verify(BundleFiles.FromMemory(files), pub);
        Assert.True(rep.Ok, rep.FirstDivergence?.Detail ?? "unexpected failure");
        Assert.Equal(WireConstants.BundleSchemaV1, rep.Schema);
        Assert.Equal(12, rep.Events!.Count);

        // Verify OR-of-AND receipt preserved blf_kyc_or while withdrawing blf_pay_sole!
        string emailRecFile = WireValidators.ReceiptFileName("src_email_0423");
        var emailRec = (JObject)JsonText.Parse(files[emailRecFile]);
        Assert.Equal(1, emailRec.GetInt64("derived_beliefs_withdrawn_sole_support_count"));
        Assert.Equal(["blf_kyc_or"], ((JArray)emailRec["derived_beliefs_preserved_independent_support"]!).Items.Select(x => ((JString)x).Value).ToArray());

        // Verify crypto_shred receipt enforces ledger_tree_mutated == false
        string shredRecFile = WireValidators.ReceiptFileName("shred-kms://customer-kv/dek-subj-91a4");
        var shredRec = (JObject)JsonText.Parse(files[shredRecFile]);
        Assert.Equal(false, shredRec.GetBool("ledger_tree_mutated"));

        // Tamper 1: mutate ledger_tree_mutated -> true (even if receipt_hash & manifest rehashed!) MUST FAIL!
        var badShredFiles = new Dictionary<string, byte[]>(files);
        var mutatedShredBody = new JObject(shredRec.Without("receipt_hash").Without("ledger_tree_mutated").Members.Append(new("ledger_tree_mutated", JBool.True)));
        var mutatedShred = new JObject(mutatedShredBody.Members.Append(new("receipt_hash", new JString(CanonicalJson.Digest(mutatedShredBody)))));
        badShredFiles[shredRecFile] = Encoding.UTF8.GetBytes(CanonicalJson.SerializeToString(mutatedShred) + "\n");
        Assert.False(BundleVerifier.Verify(BundleFiles.FromMemory(badShredFiles), pub).Ok);

        // Tamper 2: wrong pinned Ed25519 public key MUST FAIL!
        byte[] wrongPub = pub.ToArray(); wrongPub[0] ^= 1;
        var wrongKeyRep = BundleVerifier.Verify(BundleFiles.FromMemory(files), wrongPub);
        Assert.False(wrongKeyRep.Ok);
        Assert.Equal(DivergenceKind.SignatureInvalid, wrongKeyRep.FirstDivergence?.Kind);

        // Tamper 3: modified event byte -> ModifiedEvent
        var modFiles = new Dictionary<string, byte[]>(files);
        modFiles["events.jsonl"] = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(files["events.jsonl"]).Replace("rule_pay_current", "rule_pay_tamperd"));
        var modRep = BundleVerifier.Verify(BundleFiles.FromMemory(modFiles), pub);
        Assert.False(modRep.Ok);
        Assert.Equal(DivergenceKind.ModifiedEvent, modRep.FirstDivergence?.Kind);

        // Tamper 4: tampered selective field proof MUST FAIL!
        var badFpFiles = new Dictionary<string, byte[]>(files);
        badFpFiles["field-proofs/act_eft_01.json"] = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(files["field-proofs/act_eft_01.json"]).Replace("invoice_total_cents", "invoice_total_tampr"));
        Assert.False(BundleVerifier.Verify(BundleFiles.FromMemory(badFpFiles), pub).Ok);

        // Tamper 5: CLI verify / replay / explain exit codes 0, 1, 2
        string tmpDir = Path.Combine(Path.GetTempPath(), "kl-cli-" + Guid.NewGuid().ToString("N")[..8]);
        try
        {
            Directory.CreateDirectory(tmpDir);
            foreach (var (rel, b) in files) { string f = Path.Combine(tmpDir, rel.Replace('/', Path.DirectorySeparatorChar)); Directory.CreateDirectory(Path.GetDirectoryName(f)!); File.WriteAllBytes(f, b); }
            string pubPath = Path.Combine(tmpDir, "pub.bin");
            File.WriteAllBytes(pubPath, pub);
            using var so = new StringWriter(); using var se = new StringWriter();
            Assert.Equal(0, Keyledge.Verify.Cli.Program.Run(["verify", tmpDir, "--ed25519-pubkey-file", pubPath], so, se));
            Assert.Equal(0, Keyledge.Verify.Cli.Program.Run(["replay", tmpDir, "--valid-at", "2027-02-14T15:07:00Z", "--ed25519-pubkey-file", pubPath], so, se));
            Assert.Equal(0, Keyledge.Verify.Cli.Program.Run(["explain", tmpDir, "--ed25519-pubkey-file", pubPath], so, se));
            Assert.Equal(2, Keyledge.Verify.Cli.Program.Run(["bogus", tmpDir], so, se));
            File.WriteAllBytes(Path.Combine(tmpDir, "events.jsonl"), modFiles["events.jsonl"]);
            Assert.Equal(1, Keyledge.Verify.Cli.Program.Run(["verify", tmpDir, "--ed25519-pubkey-file", pubPath], so, se));
            Assert.Equal(1, Keyledge.Verify.Cli.Program.Run(["replay", tmpDir, "--valid-at", "2027-02-14T15:07:00Z"], so, se));
        }
        finally { if (Directory.Exists(tmpDir)) Directory.Delete(tmpDir, true); }
    }

    [Fact]
    public void Legacy_notary_bundle_v1_and_v2_golden_fixtures_verify_and_replay_identically()
    {
        // Always verify portable self-contained notary-bundle/1 and notary-bundle/2 fixtures (clean checkout / CI safe)
        byte[] portableKey = Encoding.UTF8.GetBytes("keyledge-portable-legacy-hmac-32b");
        foreach (var (schema, key) in new (string, byte[]?)[]
        {
            (WireConstants.LegacyBundleSchemaV1, portableKey),
            (WireConstants.LegacyBundleSchemaV2, portableKey),
            (WireConstants.LegacyBundleSchemaV2, null),
        })
        {
            var bundle = BuildPortableLegacyBundle(schema, key);
            var rep = BundleVerifier.Verify(BundleFiles.FromMemory(bundle), legacyHmacKey: key);
            Assert.True(rep.Ok, $"portable {schema} failed: {rep.FirstDivergence?.Detail}");
            Assert.Equal(4, rep.Events!.Count);
            var stBefore = Replay.AsOf(rep.Events, "2026-01-10T09:02:00Z", "2026-01-10T09:02:00Z");
            var stAfter = Replay.AsOf(rep.Events, "2026-01-10T09:03:00Z", "2026-01-10T09:03:00Z");
            Assert.Equal(2, stBefore.HoldingBeliefCount);
            Assert.Equal(0, stBefore.UnjustifiedActionCount);
            Assert.Equal(0, stAfter.HoldingBeliefCount);
            Assert.Equal(1, stAfter.UnjustifiedActionCount);
            var tampered = new Dictionary<string, byte[]>(bundle)
            {
                ["events.jsonl"] = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(bundle["events.jsonl"]).Replace("pay.send", "pay.hack")),
            };
            Assert.False(BundleVerifier.Verify(BundleFiles.FromMemory(tampered), legacyHmacKey: key).Ok);
            if (key is not null)
            {
                byte[] wrongKey = Encoding.UTF8.GetBytes("keyledge-wrong-legacy-hmac-key32!");
                Assert.False(BundleVerifier.Verify(BundleFiles.FromMemory(bundle), legacyHmacKey: wrongKey).Ok);
            }
        }

        string? legacyRoot = ResolveLegacyFixturesRoot();
        if (legacyRoot is null || !Directory.Exists(legacyRoot))
        {
            output.WriteLine("Portable legacy notary-bundle/1..2 verification passed (set KEYLEDGE_LEGACY_FIXTURES_DIR for external golden corpus).");
            return;
        }
        byte[] hmacKey = BundleVerifier.ReadKeyFile(Path.Combine(legacyRoot, "demo-hmac-key.txt"));
        string[] passFixtures = ["supplier-signed", "supplier-unsigned", "legacy-v1-supplier-signed", "unicode-edge", "unicode-sources", "probe-u2028", "probe-receipt-name-collision", "random-seed-3", "random-seed-11", "random-seed-24"];
        string[] failFixtures = ["legacy-v1-name-collision", "probe-extra-event-field", "probe-noncanonical-line", "probe-receipt-type-confusion", "tamper-deleted", "tamper-forged-position", "tamper-forged-receipt", "tamper-forged-receipt-rehashed", "tamper-full-rehash", "tamper-modified", "tamper-reordered"];

        int replayPointsChecked = 0;
        foreach (string name in passFixtures)
        {
            string dir = Path.Combine(legacyRoot, name, "bundle");
            var rep = BundleVerifier.Verify(dir, legacyHmacKey: hmacKey);
            Assert.True(rep.Ok, $"{name} failed: {rep.FirstDivergence?.Name}: {rep.FirstDivergence?.Detail}");
            string replaysPath = Path.Combine(legacyRoot, name, "replays.json");
            if (File.Exists(replaysPath))
            {
                var pts = (JArray)JsonText.Parse(File.ReadAllBytes(replaysPath));
                foreach (var pt in pts.Items.Cast<JObject>())
                {
                    var st = Replay.AsOf(rep.Events!, pt.GetString("valid")!, pt.GetString("tx")!);
                    Assert.Equal(pt.GetString("digest"), st.Digest);
                    replayPointsChecked++;
                }
            }
        }
        foreach (string name in failFixtures)
        {
            string dir = Path.Combine(legacyRoot, name, "bundle");
            var rep = BundleVerifier.Verify(dir, legacyHmacKey: hmacKey);
            Assert.False(rep.Ok, $"Expected {name} to FAIL verification!");
        }
        output.WriteLine($"C# Legacy notary-bundle/1..2 fixtures: {passFixtures.Length}/{passFixtures.Length} pass, {failFixtures.Length}/{failFixtures.Length} fail-caught, {replayPointsChecked} exact replay points matched!");
    }

    [Fact]
    public async Task Cross_language_csharp_and_python_bundles_are_byte_for_byte_identical()
    {
        string repoRoot = FindRepoRoot();
        string pyPkg = Path.Combine(repoRoot, "keyledge-python");
        string tmpDir = Path.Combine(Path.GetTempPath(), "kl-interop-" + Guid.NewGuid().ToString("N")[..8]);
        string csDir = Path.Combine(tmpDir, "cs-bundle"), pyDir = Path.Combine(tmpDir, "py-bundle");
        try
        {
            var csFiles = await BuildCanonicalInteropBundleAsync();
            foreach (var (rel, b) in csFiles)
            {
                string f = Path.Combine(csDir, rel.Replace('/', Path.DirectorySeparatorChar));
                Directory.CreateDirectory(Path.GetDirectoryName(f)!);
                File.WriteAllBytes(f, b);
            }
            string pubFile = Path.Combine(tmpDir, "pub.bin");
            File.WriteAllBytes(pubFile, Ed25519.PublicKeyFromSeed(InteropEdSeed));

            // 1. Verify C#-written bundle with Python keyledge_verify CLI
            var psiVerify = MakeUvPython(repoRoot, pyPkg, ["-m", "keyledge_verify", "verify", csDir, "--ed25519-pubkey-file", pubFile]);
            using (var p = Process.Start(psiVerify)!) { string stdout = await p.StandardOutput.ReadToEndAsync(); string stderr = await p.StandardError.ReadToEndAsync(); await p.WaitForExitAsync(); Assert.True(p.ExitCode == 0, $"Python verify of C# bundle failed: {stdout}\n{stderr}"); }

            // 2. Write exact same scenario in Python and verify byte-for-byte identity + C# verify of Python bundle
            string pyScript = Path.Combine(pyPkg, "tests", "_write_interop_bundle.py");
            var psiGen = MakeUvPython(repoRoot, pyPkg, [pyScript, pyDir]);
            using (var p = Process.Start(psiGen)!) { string stdout = await p.StandardOutput.ReadToEndAsync(); string stderr = await p.StandardError.ReadToEndAsync(); await p.WaitForExitAsync(); Assert.True(p.ExitCode == 0, $"Python bundle gen failed: {stdout}\n{stderr}"); }

            var pyRep = BundleVerifier.Verify(pyDir, Ed25519.PublicKeyFromSeed(InteropEdSeed));
            Assert.True(pyRep.Ok, $"C# verify of Python bundle failed: {pyRep.FirstDivergence?.Name}: {pyRep.FirstDivergence?.Detail}");

            foreach (var (rel, csBytes) in csFiles)
            {
                string pyFile = Path.Combine(pyDir, rel.Replace('/', Path.DirectorySeparatorChar));
                Assert.True(File.Exists(pyFile), $"Python bundle missing {rel}");
                byte[] pyBytes = File.ReadAllBytes(pyFile);
                Assert.Equal(csBytes, pyBytes);
            }
            output.WriteLine($"Two-way C# <-> Python byte-identical interop PASS across {csFiles.Count} files!");
        }
        finally { if (Directory.Exists(tmpDir)) Directory.Delete(tmpDir, true); }
    }

    [Fact]
    public void Sloc_budgets_zero_forbidden_ip_and_zero_network_imports_enforced()
    {
        string repoRoot = FindRepoRoot();
        string dotnetSrc = Path.Combine(repoRoot, "keyledge-dotnet", "src");

        int wireSloc = CountCsSloc(Path.Combine(dotnetSrc, "Keyledge.Wire"));
        int sealerSloc = CountCsSloc(Path.Combine(dotnetSrc, "Keyledge.Sealer"));
        int afSloc = CountCsSloc(Path.Combine(dotnetSrc, "Keyledge.AgentFramework"));
        output.WriteLine($"C# SLOC: Keyledge.Wire={wireSloc} (<=450), Keyledge.Sealer={sealerSloc} (<=800), Keyledge.AgentFramework={afSloc} (<=350)");
        Assert.True(wireSloc <= 450, $"Keyledge.Wire SLOC {wireSloc} > 450");
        Assert.True(sealerSloc <= 800, $"Keyledge.Sealer SLOC {sealerSloc} > 800");
        Assert.True(afSloc <= 350, $"Keyledge.AgentFramework SLOC {afSloc} > 350");

        // AT-10: Zero Core IP egress, zero internal lab codenames, zero HELD Arena claims across Apache-2.0 package files
        // Allow ONLY the exact public wire schema literal "memantics-migration-attest/1" (ADR-002 v1.4 §4.6 M-UPG-4)
        string[] forbiddenIp = [
            "Mem" + "antics", "Sl" + "ean", "Affin" + "itics", "Synap" + "tics", "Syste" + "mica",
            "NX" + "IA", "Sof" + "tronics", "Gem" + "ina", "Cod" + "exa",
            "HELD-PENDING-" + "STAGE-21", "TABLE-" + "038", "Cog" + "nee", "Light" + "RAG",
            "MQ " + "V4", "Mem" + "Derive", "Moat " + "V3", "Dialogue" + "Aware",
        ];
        string allowedWireLiteral = "mem" + "antics-migration-attest/1";
        string dotnetRoot = Path.Combine(repoRoot, "keyledge-dotnet");
        foreach (string cs in EnumerateSourceCs(dotnetSrc).Concat([Path.Combine(dotnetRoot, "README.md")]))
        {
            string raw = File.ReadAllText(cs, Encoding.UTF8);
            Assert.DoesNotContain("using Mem" + "antics", raw, StringComparison.Ordinal);
            Assert.DoesNotContain("Mem" + "antics.", raw, StringComparison.Ordinal);
            string scrubbed = raw.Replace(allowedWireLiteral, "", StringComparison.Ordinal);
            foreach (string term in forbiddenIp)
                Assert.DoesNotContain(term, scrubbed, StringComparison.OrdinalIgnoreCase);
        }

        // Verify IsAotCompatible=true on all .NET src libraries & CLI
        foreach (string proj in new[] { "Keyledge.Wire", "Keyledge.Sealer", "Keyledge.AgentFramework", "Keyledge.Verifier", "Keyledge.Verify.Cli" })
        {
            string csproj = File.ReadAllText(Path.Combine(dotnetSrc, proj, $"{proj}.csproj"), Encoding.UTF8);
            Assert.Contains("<IsAotCompatible>true</IsAotCompatible>", csproj, StringComparison.Ordinal);
        }

        // Zero network imports in Keyledge.Verifier and Keyledge.Verify.Cli (including generated GlobalUsings!)
        foreach (string proj in new[] { "Keyledge.Verifier", "Keyledge.Verify.Cli" })
        {
            foreach (string cs in Directory.EnumerateFiles(Path.Combine(dotnetSrc, proj), "*.cs", SearchOption.AllDirectories))
            {
                string text = File.ReadAllText(cs, Encoding.UTF8);
                Assert.DoesNotContain("System.Net.Sockets", text, StringComparison.Ordinal);
                Assert.DoesNotContain("System.Net.Http", text, StringComparison.Ordinal);
            }
        }

        // Zero NuGet PackageReferences in Wire, Sealer, Verifier, Verify.Cli
        foreach (string proj in new[] { "Keyledge.Wire", "Keyledge.Sealer", "Keyledge.Verifier", "Keyledge.Verify.Cli" })
        {
            string csproj = File.ReadAllText(Path.Combine(dotnetSrc, proj, $"{proj}.csproj"), Encoding.UTF8);
            Assert.DoesNotContain("PackageReference", csproj, StringComparison.Ordinal);
        }
    }

    private static IEnumerable<string> EnumerateSourceCs(string dir) =>
        Directory.EnumerateFiles(dir, "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase)
                     && !f.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase));

    private static int CountCsSloc(string dir)
    {
        int total = 0;
        foreach (string f in EnumerateSourceCs(dir))
        {
            bool inBlock = false;
            foreach (string line in File.ReadLines(f, Encoding.UTF8))
            {
                string s = line.Trim();
                if (inBlock) { if (s.Contains("*/", StringComparison.Ordinal)) inBlock = false; continue; }
                if (s.Length == 0 || s.StartsWith("//", StringComparison.Ordinal)) continue;
                if (s.StartsWith("/*", StringComparison.Ordinal)) { if (!s.Contains("*/", StringComparison.Ordinal)) inBlock = true; continue; }
                total++;
            }
        }
        return total;
    }

    private static string FindRepoRoot()
    {
        var cur = new DirectoryInfo(AppContext.BaseDirectory);
        while (cur is not null && !Directory.Exists(Path.Combine(cur.FullName, "keyledge-python"))) cur = cur.Parent;
        return cur?.FullName ?? throw new InvalidOperationException("Cannot locate repo root");
    }

    private static ProcessStartInfo MakeUvPython(string repoRoot, string pyPkg, string[] pyArgs)
    {
        var psi = new ProcessStartInfo("uv") { WorkingDirectory = repoRoot, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        psi.ArgumentList.Add("run"); psi.ArgumentList.Add("--offline"); psi.ArgumentList.Add("--no-project"); psi.ArgumentList.Add("python");
        foreach (string a in pyArgs) psi.ArgumentList.Add(a);
        psi.Environment["PYTHONDONTWRITEBYTECODE"] = "1";
        psi.Environment["PYTHONPATH"] = pyPkg;
        return psi;
    }
}
