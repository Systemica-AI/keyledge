using System.Diagnostics;
using System.Text;
using Keyledge.AgentFramework;
using Keyledge.Sealer;
using Keyledge.Wire;
using Microsoft.Agents.AI;
using Microsoft.Extensions.AI;
using Xunit;
using Xunit.Abstractions;

namespace Keyledge.Tests;

public sealed class SealerCustodyFenceAndAgentTests(ITestOutputHelper output)
{
    private static readonly byte[] TestBlindingKey = Encoding.UTF8.GetBytes("keyledge-32byte-blinding-secret!");
    private static readonly byte[] TestEdSeed = Convert.FromHexString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    private const string SeatNs = "ns:seat.4724df9b-3f94-4ed3-8bc9-c8700dc55baf";

    private sealed class TestAgentSession : AgentSession;

    private sealed class ProbeKmsProvider : IKmsDekProvider
    {
        public byte[]? LastPlaintextDekRef { get; private set; }
        public EphemeralDek GenerateDataKey(string scopeKey)
        {
            byte[] dek = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
            LastPlaintextDekRef = dek;
            return new($"kms://customer-kv/dek-{scopeKey}", dek, new byte[32]);
        }
    }

    [Fact]
    public async Task Strict_v1_custody_lock_rejects_keyledge_cmk_vault_and_zeroizes_dek()
    {
        Assert.Throws<KeyledgeCustodyViolationException>(() => new InMemoryWormBlobWriter("keyledge-cmk-vault"));

        var kms = new ProbeKmsProvider();
        var worm = new InMemoryWormBlobWriter("azure-blob-immutable");
        await using var sealer = new KeyledgeSealer(new KeyledgeSealerOptions
        {
            TenantId = "tnt_custody", ScopeTier = "seat", NsId = SeatNs,
            StreamId = "agent:custody-test", BlindingKey = TestBlindingKey,
            WormWriter = worm, KmsProvider = kms, DryRun = true,
        });

        var wormRef = sealer.SealToCustomerWorm("obj-1", "subj-1", "secret SIN 914-882-001"u8);
        Assert.Equal("azure-blob-immutable", wormRef.GetString("storage_scheme"));
        Assert.Equal(1, worm.Count);
        Assert.NotNull(kms.LastPlaintextDekRef);
        Assert.All(kms.LastPlaintextDekRef!, b => Assert.Equal((byte)0, b));

        // Direct injection of forbidden scheme in envelope payload must also throw KeyledgeCustodyViolationException
        var forbiddenRef = new JObject([
            new("ciphertext_sha256", new JString("sha256:" + new string('a', 64))),
            new("dek_key_id", new JString("kms://forbidden/1")),
            new("object_uri_commit", new JString("hmac256:" + new string('b', 64))),
            new("storage_scheme", new JString("keyledge-cmk-vault")),
        ]);
        Assert.Throws<KeyledgeCustodyViolationException>(() =>
            sealer.SealAssert("blf_bad", new JString("subj"), "acct", new JString("1234"), "src_1", wormRef: forbiddenRef));
    }

    [Fact]
    public async Task Thousand_synthetic_pii_turns_emit_zero_plaintext_bytes()
    {
        var sink = new InMemoryCommitmentSink();
        var worm = new InMemoryWormBlobWriter("s3-object-lock");
        var kms = new EphemeralLocalKmsDekProvider();
        await using var sealer = new KeyledgeSealer(new KeyledgeSealerOptions
        {
            TenantId = "tnt_zero_pii", ScopeTier = "seat", NsId = SeatNs,
            StreamId = "agent:canadian-bank-underwriter", BlindingKey = TestBlindingKey,
            WormWriter = worm, KmsProvider = kms, Sink = sink, MaxQueueBytes = 8 * 1024 * 1024,
        });

        var sentinels = new List<string>(4000);
        var allowDecision = new EpochFenceDecision(true, "allow", "ALLOW", "shadow", 1, 1, null, "k1", false);
        for (int i = 0; i < 1000; i++)
        {
            string sin = $"SIN-914-{i:D3}-{(i * 7) % 1000:D3}";
            string acct = $"CA-ACCT-00419-{i:D6}";
            string client = $"ClientTremblay{i:D5}";
            string invoice = $"INV-TOTAL-{100000 + i * 137}";
            sentinels.Add(sin); sentinels.Add(acct); sentinels.Add(client); sentinels.Add(invoice);

            var wr = sealer.SealToCustomerWorm($"turn-{i}", $"subj-{i}", Encoding.UTF8.GetBytes($"{client}|{sin}|{acct}|{invoice}"));
            var (_, handle) = sealer.SealAssert($"blf_{i:D4}", new JString(client), "bank_account", new JString(acct), "src_crm",
                validTime: "2027-02-14T15:00:00Z", txTime: "2027-02-14T15:00:00Z",
                extraFields: new Dictionary<string, JValue> { ["sin"] = new JString(sin), ["invoice_total"] = new JString(invoice) },
                wormRef: wr);
            sealer.SealAction($"act_{i:D4}", new JString(client), "payment.schedule_eft", "high", [handle.BeliefId], allowDecision,
                sensitiveFields: new Dictionary<string, JValue> { ["sin"] = new JString(sin), ["account"] = new JString(acct), ["invoice"] = new JString(invoice) },
                wormRef: wr, validTime: "2027-02-14T15:01:00Z", txTime: "2027-02-14T15:01:00Z");
        }
        await sealer.FlushAsync();

        string dryRunDump = sealer.DryRunInspect();
        Assert.Equal(2000, sealer.SealedEnvelopes.Count);
        Assert.Equal(2000, sink.FlushedEnvelopes.Count);
        Assert.Equal(1000, worm.Count);

        int leakCount = 0;
        foreach (string s in sentinels)
        {
            if (dryRunDump.Contains(s, StringComparison.Ordinal)) leakCount++;
        }
        Assert.Equal(0, leakCount);
        output.WriteLine($"C# 1000-turn zero-PII proof: envelopes={sealer.SealedEnvelopes.Count}, sentinels_checked={sentinels.Count}, plaintext_leaks={leakCount}");
    }

    [Fact]
    public void EpochFence_in_process_evaluation_executes_under_10_us()
    {
        byte[] pub = Ed25519.PublicKeyFromSeed(TestEdSeed);
        var tok = EpochFenceEvaluator.SignToken(
            TestEdSeed, "tnt_perf", SeatNs, "agent:payments", 18,
            "2027-02-14T15:05:00Z", "2027-02-14T15:10:00Z",
            ["src_spoofed"], ["rel_vendor_109"], ["payment.schedule_eft"], ["blf_tainted_01"],
            "open_with_alert", "FINRA_F4_CONTAINMENT", "hsm-ed25519-ca-01");
        string tokJson = CanonicalJson.SerializeToString(tok);
        var eval = new EpochFenceEvaluator();
        var now = DateTimeOffset.Parse("2027-02-14T15:06:00Z", System.Globalization.CultureInfo.InvariantCulture);

        Assert.True(eval.VerifyAndInstallToken(tokJson, pub, now));
        // Forged key rejected
        byte[] wrongPub = pub.ToArray(); wrongPub[0] ^= 0xFF;
        Assert.False(eval.VerifyAndInstallToken(tokJson, wrongPub, now));

        // Shadow vs Enforce semantics
        var shadowDec = eval.Evaluate(18, "payment.schedule_eft", ["blf_clean_01"], FenceMode.Shadow, now);
        Assert.True(shadowDec.Allowed);
        Assert.Equal("WOULD_BLOCK", shadowDec.ShadowVerdict);
        Assert.Equal("would_block", shadowDec.Verdict);

        var enforceDec = eval.Evaluate(18, "payment.schedule_eft", ["blf_clean_01"], FenceMode.Enforce, now);
        Assert.False(enforceDec.Allowed);
        Assert.Equal("BLOCKED", enforceDec.ShadowVerdict);
        Assert.Equal("block", enforceDec.Verdict);

        var bloomHit = eval.Evaluate(18, "read.balance", ["blf_tainted_01"], FenceMode.Enforce, now);
        Assert.False(bloomHit.Allowed);

        var cleanAllow = eval.Evaluate(18, "read.balance", ["blf_clean_01"], FenceMode.Enforce, now);
        Assert.True(cleanAllow.Allowed);

        // Warmup + 3 windows of 10,000 calls (eliminates single-window OS preemption flakes while keeping strict AT-03 SLA)
        string[] beliefs = ["blf_clean_01", "blf_clean_02"];
        for (int i = 0; i < 2000; i++) _ = eval.Evaluate(18, "read.balance", beliefs, FenceMode.Enforce, now);
        Thread.Sleep(50);
        double[] samplesUs = new double[10000];
        double[] winP50 = new double[3], winP95 = new double[3], winP99 = new double[3];
        var prevPri = Thread.CurrentThread.Priority;
        try
        {
            Thread.CurrentThread.Priority = ThreadPriority.Highest;
            for (int w = 0; w < 3; w++)
            {
                if (w > 0) Thread.Sleep(50);
                for (int i = 0; i < samplesUs.Length; i++)
                {
                    long t0 = Stopwatch.GetTimestamp();
                    var d = eval.Evaluate(18, "read.balance", beliefs, FenceMode.Enforce, now);
                    long t1 = Stopwatch.GetTimestamp();
                    Assert.True(d.Allowed);
                    samplesUs[i] = Stopwatch.GetElapsedTime(t0, t1).TotalMicroseconds;
                }
                Array.Sort(samplesUs);
                winP50[w] = samplesUs[5000];
                winP95[w] = samplesUs[9500];
                winP99[w] = samplesUs[9900];
            }
        }
        finally { Thread.CurrentThread.Priority = prevPri; }
        double medP95 = MedianOf3(winP95[0], winP95[1], winP95[2]);
        double medP99 = MedianOf3(winP99[0], winP99[1], winP99[2]);
        output.WriteLine(
            $"C# EpochFence.Evaluate (3x10000): " +
            $"w1={winP50[0]:F3}/{winP95[0]:F3}/{winP99[0]:F3} us, " +
            $"w2={winP50[1]:F3}/{winP95[1]:F3}/{winP99[1]:F3} us, " +
            $"w3={winP50[2]:F3}/{winP95[2]:F3}/{winP99[2]:F3} us | median_of_3(p99)={medP99:F3} us");
        for (int w = 0; w < 3; w++)
            Assert.True(winP50[w] < 10.0, $"Window {w + 1} expected p50 < 10 us, got {winP50[w]:F3} us");
        Assert.True(medP95 < 10.0, $"Expected median_of_3(p95) < 10 us, got {medP95:F3} us");
        Assert.True(medP99 < 10.0, $"Expected median_of_3(p99) < 10 us (AT-03), got {medP99:F3} us");
    }

    [Fact]
    public async Task Sealer_hash_and_enqueue_executes_under_200_us_p99()
    {
        byte[] pub = Ed25519.PublicKeyFromSeed(TestEdSeed);
        var tok = EpochFenceEvaluator.SignToken(
            TestEdSeed, "tnt_perf", SeatNs, "agent:payments", 18,
            "2027-02-14T15:05:00Z", "2027-02-14T15:10:00Z",
            [], [], [], [], "open_with_alert", "OK", "hsm-ed25519-ca-01");
        var fence = new EpochFenceEvaluator();
        var now = DateTimeOffset.Parse("2027-02-14T15:06:00Z", System.Globalization.CultureInfo.InvariantCulture);
        Assert.True(fence.VerifyAndInstallToken(CanonicalJson.SerializeToString(tok), pub, now));

        var actor = new JString("payments-agent");
        string[] beliefs = ["blf_clean_01", "blf_clean_02"];
        var fields = new Dictionary<string, JValue> { ["amount_cents"] = JNumber.Of(1240000), ["currency"] = new JString("CAD") };

        // Allow .NET 10 Tier-1 JIT + Dynamic PGO promotion to settle before steady-state p99 sampling
        await using (var warmSealer = new KeyledgeSealer(new KeyledgeSealerOptions
        {
            TenantId = "tnt_perf", ScopeTier = "seat", NsId = SeatNs,
            StreamId = "agent:payments", BlindingKey = TestBlindingKey, Sink = new InMemoryCommitmentSink(), FlushInterval = TimeSpan.FromSeconds(5),
        }))
        {
            for (int pass = 0; pass < 2; pass++)
            {
                for (int i = 0; i < 300; i++)
                {
                    var dec = fence.Evaluate(18, "payment.eft", beliefs, FenceMode.Enforce, now);
                    warmSealer.SealAction($"act_w{pass}_{i:D4}", actor, "payment.eft", "high", beliefs, dec, sensitiveFields: fields, validTime: "2027-02-14T15:06:00Z", txTime: "2027-02-14T15:06:00Z");
                }
                await Task.Delay(150);
            }
        }

        double[] samplesUs = new double[1000];
        double[] winP50 = new double[3], winP95 = new double[3], winP99 = new double[3];
        for (int w = 0; w < 3; w++)
        {
            if (w > 0) await Task.Delay(50);
            var sink = new InMemoryCommitmentSink();
            await using var sealer = new KeyledgeSealer(new KeyledgeSealerOptions
            {
                TenantId = "tnt_perf", ScopeTier = "seat", NsId = SeatNs,
                StreamId = "agent:payments", BlindingKey = TestBlindingKey, Sink = sink, FlushInterval = TimeSpan.FromSeconds(5),
            });
            var prevPri = Thread.CurrentThread.Priority;
            try
            {
                Thread.CurrentThread.Priority = ThreadPriority.Highest;
                for (int i = 0; i < samplesUs.Length; i++)
                {
                    long t0 = Stopwatch.GetTimestamp();
                    var dec = fence.Evaluate(18, "payment.eft", beliefs, FenceMode.Enforce, now);
                    sealer.SealAction($"act_b{w}_{i:D4}", actor, "payment.eft", "high", beliefs, dec, sensitiveFields: fields, validTime: "2027-02-14T15:06:00Z", txTime: "2027-02-14T15:06:00Z");
                    long t1 = Stopwatch.GetTimestamp();
                    samplesUs[i] = Stopwatch.GetElapsedTime(t0, t1).TotalMicroseconds;
                }
            }
            finally { Thread.CurrentThread.Priority = prevPri; }
            Array.Sort(samplesUs);
            winP50[w] = samplesUs[500];
            winP95[w] = samplesUs[950];
            winP99[w] = samplesUs[990];
            await sealer.FlushAsync();
            // Verify single-pass serialized bytes enqueued to sink are byte-identical to CanonicalJson.Serialize(env)!
            Assert.Equal(CanonicalJson.Serialize(sealer.SealedEnvelopes[^1]), sink.FlushedEnvelopes[^1]);
        }
        double medP99 = MedianOf3(winP99[0], winP99[1], winP99[2]);
        output.WriteLine(
            $"C# Total Hash+Enqueue (3x1000): " +
            $"w1={winP50[0]:F3}/{winP95[0]:F3}/{winP99[0]:F3} us, " +
            $"w2={winP50[1]:F3}/{winP95[1]:F3}/{winP99[1]:F3} us, " +
            $"w3={winP50[2]:F3}/{winP95[2]:F3}/{winP99[2]:F3} us | median_of_3(p99)={medP99:F3} us");
        for (int w = 0; w < 3; w++)
            Assert.True(winP50[w] < 100.0, $"Window {w + 1} expected p50 < 100 us, got {winP50[w]:F3} us");
        Assert.True(medP99 < 200.0, $"Expected median_of_3(p99) < 200 us (AT-03), got {medP99:F3} us");
    }

    private static double MedianOf3(double a, double b, double c)
    {
        double[] v = [a, b, c];
        Array.Sort(v);
        return v[1];
    }

    [Fact]
    public async Task AgentFramework_collision_k3_concurrent_session_isolation_and_history_safe_refusal()
    {
        await using var sealer = new KeyledgeSealer(new KeyledgeSealerOptions
        {
            TenantId = "tnt_k3", ScopeTier = "seat", NsId = SeatNs,
            StreamId = "agent:k3-test", BlindingKey = TestBlindingKey, DryRun = true,
        });
        var fence = new EpochFenceEvaluator();
        byte[] pub = Ed25519.PublicKeyFromSeed(TestEdSeed);
        var tok = EpochFenceEvaluator.SignToken(
            TestEdSeed, "tnt_k3", SeatNs, "agent:k3-test", 18,
            "2027-02-14T15:05:00Z", "2027-02-14T15:10:00Z",
            [], [], ["payment.schedule_eft"], [],
            "open_with_alert", "FINRA_F4_HALT", "hsm-01");
        Assert.True(fence.VerifyAndInstallToken(CanonicalJson.SerializeToString(tok), pub));

        // ONE shared KeyledgeContextProvider across 20 concurrent sessions (Collision K-3!)
        var provider = new KeyledgeContextProvider(sealer, fence);
        var sessions = Enumerable.Range(0, 20).Select(_ => new TestAgentSession()).ToArray();
        await Task.WhenAll(Enumerable.Range(0, 20).Select(i => Task.Run(() =>
        {
            var (_, h) = sealer.SealAssert($"blf_s{i:D2}", new JString($"subj-{i}"), "acct", new JString($"val-{i}"), "src_crm",
                validTime: "2027-02-14T15:00:00Z", txTime: "2027-02-14T15:00:00Z");
            provider.RecordSessionBelief(sessions[i], h);
        })));
        for (int i = 0; i < 20; i++)
        {
            var st = provider.GetSessionState(sessions[i]);
            var single = Assert.Single(st.ActiveBeliefs);
            Assert.Equal($"blf_s{i:D2}", single.BeliefId);
            Assert.Equal(18, st.ObservedEpoch);
        }

        // Shadow mode: allows tool execution, emits WOULD_BLOCK
        var shadowMw = new KeyledgeFunctionMiddleware(sealer, fence, provider, new KeyledgeFunctionMiddlewareOptions { Mode = FenceMode.Shadow });
        bool shadowNextCalled = false;
        var shadowCtx = new KeyledgeFunctionInvocationContext { FunctionName = "ScheduleEft", ActionClass = "payment.schedule_eft", Session = sessions[0], RequiredEpoch = 18 };
        object? shadowResult = await shadowMw.InvokeAsync(shadowCtx, (_, _) => { shadowNextCalled = true; return ValueTask.FromResult<object?>("EXECUTED"); });
        Assert.True(shadowNextCalled);
        Assert.Equal("EXECUTED", shadowResult);
        Assert.Equal("WOULD_BLOCK", shadowCtx.LastDecision?.ShadowVerdict);
        Assert.False(shadowCtx.Terminate);

        // Enforce mode: blocks tool, returns deterministic JSON refusal, NEVER sets Terminate=true!
        var enforceMw = new KeyledgeFunctionMiddleware(sealer, fence, provider, new KeyledgeFunctionMiddlewareOptions { Mode = FenceMode.Enforce });
        bool enforceNextCalled = false;
        var enforceCtx = new KeyledgeFunctionInvocationContext { FunctionName = "ScheduleEft", ActionClass = "payment.schedule_eft", Session = sessions[1], RequiredEpoch = 18 };
        object? enforceResult = await enforceMw.InvokeAsync(enforceCtx, (_, _) => { enforceNextCalled = true; return ValueTask.FromResult<object?>("SHOULD_NOT_RUN"); });
        Assert.False(enforceNextCalled);
        Assert.False(enforceCtx.Terminate);
        Assert.NotNull(enforceCtx.LastRefusal);
        Assert.False(enforceCtx.LastRefusal!.Terminate);
        Assert.Equal("FINRA_F4_HALT", enforceCtx.LastRefusal.ReasonCode);
        string refusalJson = Assert.IsType<string>(enforceResult);
        Assert.Equal(enforceCtx.LastRefusal.ToJson(), refusalJson);
        var parsedRefusal = Assert.IsType<JObject>(JsonText.Parse(refusalJson));
        Assert.Equal("keyledge-tool-refusal/1", parsedRefusal.GetString("schema"));
        Assert.Equal("block", parsedRefusal.GetString("verdict"));
        Assert.Equal(false, parsedRefusal.GetBool("allowed"));
        Assert.Equal("FINRA_F4_HALT", parsedRefusal.GetString("reason_code"));

        // DelegatingAIFunction wrapper works directly with Microsoft.Extensions.AI.AIFunction
        AIFunction inner = AIFunctionFactory.Create((string amount) => $"sent:{amount}", "schedule_eft");
        AIFunction wrapped = enforceMw.WrapFunction(inner, "payment.schedule_eft", () => sessions[1]);
        object? wrappedRes = await wrapped.InvokeAsync(new AIFunctionArguments { ["amount"] = "500" });
        Assert.Contains("\"verdict\":\"block\"", Assert.IsType<string>(wrappedRes));
    }
}
