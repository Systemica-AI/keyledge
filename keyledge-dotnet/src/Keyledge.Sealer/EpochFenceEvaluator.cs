using System.Collections.Frozen;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Keyledge.Wire;

namespace Keyledge.Sealer;

/// <summary>In-process enforcement mode for <see cref="EpochFenceEvaluator"/>.</summary>
public enum FenceMode
{
    /// <summary>Observe violations and emit <c>WOULD_BLOCK</c> without blocking tool execution (v1 default).</summary>
    Shadow,
    /// <summary>Block violating tool calls with a deterministic structured refusal payload.</summary>
    Enforce,
}

/// <summary>Result of evaluating an in-process EpochFence check.</summary>
public sealed record EpochFenceDecision(bool Allowed, string Verdict, string ShadowVerdict, string FenceModeName, long RequiredEpoch, long ObservedEpoch, string? ReasonCode, string? TokenKeyId, bool Alert)
{
    /// <summary>Deterministic canonical JSON refusal string preserving balanced tool-call/tool-result history.</summary>
    public string ToRefusalJson(string actionClass, string actionId) => CanonicalJson.SerializeToString(new JObject([
        new("action_class", new JString(actionClass)), new("action_id", new JString(actionId)),
        new("allowed", JBool.Of(Allowed)), new("fence_mode", new JString(FenceModeName)),
        new("observed_epoch", JNumber.Of(ObservedEpoch)), new("reason_code", new JString(ReasonCode ?? "EPOCH_FENCE_REFUSED")),
        new("required_epoch", JNumber.Of(RequiredEpoch)), new("schema", new JString("keyledge-tool-refusal/1")), new("verdict", new JString(Verdict)),
    ]));
}

/// <summary>
/// Lock-free volatile in-process verifier and evaluator for <c>keyledge-epoch-fence/1</c> tokens.
/// Ed25519 verification executes once on refresh; hot-path <see cref="Evaluate"/> runs strictly in memory in &lt;10 us.
/// </summary>
public sealed class EpochFenceEvaluator
{
    private static readonly byte[] SignDomain = "keyledge:epoch-fence:v1:"u8.ToArray();
    private InstalledFence? _current;

    private sealed record InstalledFence(long Epoch, DateTimeOffset ExpiresAt, string FailMode, string ReasonCode, string KeyId, FrozenSet<string> RevokedSources, FrozenSet<string> RevokedReleases, FrozenSet<string> RevokedActions, byte[] Bloom);

    /// <summary>Currently installed epoch (0 when no token is installed).</summary>
    public long CurrentEpoch => Volatile.Read(ref _current)?.Epoch ?? 0;

    /// <summary>Build a compact deterministic Bloom filter over revoked belief identifiers.</summary>
    public static byte[] BuildBloomFilter(IEnumerable<string> beliefIds, int byteLength = 64)
    {
        if (byteLength <= 0) throw new ArgumentOutOfRangeException(nameof(byteLength));
        byte[] bloom = new byte[byteLength];
        int bits = byteLength * 8;
        Span<byte> hash = stackalloc byte[32];
        foreach (string id in beliefIds)
        {
            SHA256.HashData(Encoding.UTF8.GetBytes(id), hash);
            for (int i = 0; i < 4; i++) { int pos = (hash[2 * i] | (hash[2 * i + 1] << 8)) % bits; bloom[pos >> 3] |= (byte)(1 << (pos & 7)); }
        }
        return bloom;
    }

    /// <summary>Create and Ed25519-sign a canonical <c>keyledge-epoch-fence/1</c> token JSON object.</summary>
    public static JObject SignToken(ReadOnlySpan<byte> ed25519Seed32, string tenantId, string nsId, string scopeId, long epoch, string issuedAt, string expiresAt, IEnumerable<string> revokedSources, IEnumerable<string> revokedReleases, IEnumerable<string> revokedActionClasses, IEnumerable<string> revokedBeliefIds, string failMode, string reasonCode, string keyId)
    {
        var body = new JObject([
            new("epoch", JNumber.Of(epoch)), new("expires_at", new JString(expiresAt)), new("fail_mode", new JString(failMode)),
            new("issued_at", new JString(issuedAt)), new("key_id", new JString(keyId)), new("ns_id", new JString(nsId)),
            new("reason_code", new JString(reasonCode)), new("revoked_action_classes", JArray.OfStrings(revokedActionClasses.Distinct(StringComparer.Ordinal).Order(CodePointComparer.Instance))),
            new("revoked_belief_bloom_b64", new JString(Convert.ToBase64String(BuildBloomFilter(revokedBeliefIds)))),
            new("revoked_releases", JArray.OfStrings(revokedReleases.Distinct(StringComparer.Ordinal).Order(CodePointComparer.Instance))),
            new("revoked_sources", JArray.OfStrings(revokedSources.Distinct(StringComparer.Ordinal).Order(CodePointComparer.Instance))),
            new("schema", new JString(WireConstants.EpochFenceSchemaV1)), new("scope_id", new JString(scopeId)), new("tenant_id", new JString(tenantId)),
        ]);
        var full = new JObject(body.Members.Append(new("sig_ed25519_b64", new JString(Convert.ToBase64String(Ed25519.Sign(ed25519Seed32, BuildSigningPayload(body)))))));
        WireValidators.ValidateEpochFence(full);
        return full;
    }

    /// <summary>Verify Ed25519 signature once and atomically install a <c>keyledge-epoch-fence/1</c> token.</summary>
    public bool VerifyAndInstallToken(string tokenJson, ReadOnlySpan<byte> ed25519PublicKey32, DateTimeOffset? nowUtc = null)
    {
        if (JsonText.Parse(tokenJson) is not JObject tok) return false;
        try { WireValidators.ValidateEpochFence(tok); } catch (KeyledgeFormatException) { return false; }
        byte[] sig, bloom;
        try { sig = Convert.FromBase64String(tok.GetString("sig_ed25519_b64")!); bloom = Convert.FromBase64String(tok.GetString("revoked_belief_bloom_b64")!); }
        catch (FormatException) { return false; }
        if (!Ed25519.Verify(ed25519PublicKey32, BuildSigningPayload(tok.Without("sig_ed25519_b64")), sig)) return false;
        long epoch = tok.GetInt64("epoch")!.Value;
        var prev = Volatile.Read(ref _current);
        if (prev is not null && epoch < prev.Epoch) return false;
        var exp = DateTimeOffset.Parse(tok.GetString("expires_at")!, CultureInfo.InvariantCulture);
        if (nowUtc is DateTimeOffset now && now > exp) return false;
        static FrozenSet<string> Set(JObject o, string k) => ((JArray)o[k]!).Items.Select(x => ((JString)x).Value).ToFrozenSet(StringComparer.Ordinal);
        Volatile.Write(ref _current, new InstalledFence(epoch, exp, tok.GetString("fail_mode")!, tok.GetString("reason_code")!, tok.GetString("key_id")!, Set(tok, "revoked_sources"), Set(tok, "revoked_releases"), Set(tok, "revoked_action_classes"), bloom));
        return true;
    }

    /// <summary>Evaluate revocation state in memory with zero network calls and zero hot-path heap allocations.</summary>
    public EpochFenceDecision Evaluate(long requiredEpoch, string actionClass, IReadOnlyList<string> reliedOnBeliefs, FenceMode mode = FenceMode.Shadow, DateTimeOffset? nowUtc = null, IReadOnlyList<string>? reliedOnSources = null, IReadOnlyList<string>? reliedOnReleases = null)
    {
        string modeName = mode == FenceMode.Enforce ? "enforce" : "shadow";
        var f = Volatile.Read(ref _current);
        if (f is null) return new(true, "allow", "ALLOW", modeName, requiredEpoch, 0, null, null, Alert: requiredEpoch > 0);
        if (nowUtc is DateTimeOffset now && now > f.ExpiresAt)
        {
            if (f.FailMode == "closed") return mode == FenceMode.Enforce ? new(false, "block", "BLOCKED", modeName, requiredEpoch, f.Epoch, "EPOCH_FENCE_TOKEN_EXPIRED", f.KeyId, true) : new(true, "would_block", "WOULD_BLOCK", modeName, requiredEpoch, f.Epoch, "EPOCH_FENCE_TOKEN_EXPIRED", f.KeyId, true);
            return new(true, "allow", "ALLOW", modeName, requiredEpoch, f.Epoch, "EPOCH_FENCE_TOKEN_EXPIRED_OPEN", f.KeyId, true);
        }
        string? violation = f.Epoch < requiredEpoch ? "STALE_EPOCH_FENCE"
            : f.RevokedActions.Contains(actionClass) ? f.ReasonCode
            : reliedOnSources is not null && AnyInSet(reliedOnSources, f.RevokedSources) ? f.ReasonCode
            : reliedOnReleases is not null && AnyInSet(reliedOnReleases, f.RevokedReleases) ? f.ReasonCode
            : f.Bloom.Length > 0 && AnyInBloom(reliedOnBeliefs, f.Bloom) ? f.ReasonCode : null;
        if (violation is null) return new(true, "allow", "ALLOW", modeName, requiredEpoch, f.Epoch, null, f.KeyId, false);
        return mode == FenceMode.Enforce ? new(false, "block", "BLOCKED", modeName, requiredEpoch, f.Epoch, violation, f.KeyId, true) : new(true, "would_block", "WOULD_BLOCK", modeName, requiredEpoch, f.Epoch, violation, f.KeyId, true);
    }

    private static byte[] BuildSigningPayload(JObject body) { byte[] c = CanonicalJson.Serialize(body), m = new byte[SignDomain.Length + c.Length]; SignDomain.CopyTo(m, 0); c.CopyTo(m, SignDomain.Length); return m; }
    private static bool AnyInSet(IReadOnlyList<string> items, FrozenSet<string> set) { if (set.Count == 0) return false; for (int i = 0; i < items.Count; i++) if (set.Contains(items[i])) return true; return false; }
    private static bool AnyInBloom(IReadOnlyList<string> items, byte[] bloom)
    {
        if (items.Count == 0) return false;
        int bits = bloom.Length * 8;
        Span<byte> buf = stackalloc byte[256], hash = stackalloc byte[32];
        for (int i = 0; i < items.Count; i++)
        {
            string id = items[i]; int len = Encoding.UTF8.GetByteCount(id);
            if (len <= buf.Length) { Encoding.UTF8.GetBytes(id, buf); SHA256.HashData(buf[..len], hash); } else SHA256.HashData(Encoding.UTF8.GetBytes(id), hash);
            bool hit = true;
            for (int k = 0; k < 4; k++) { int pos = (hash[2 * k] | (hash[2 * k + 1] << 8)) % bits; if ((bloom[pos >> 3] & (1 << (pos & 7))) == 0) { hit = false; break; } }
            if (hit) return true;
        }
        return false;
    }
}
