using System.Text;
using System.Text.RegularExpressions;

namespace Keyledge.Wire;

/// <summary>Normative schema identifiers and constants for Keyledge wire and bundle formats.</summary>
public static class WireConstants
{
    /// <summary>Envelope JSON Schema URL.</summary>
    public const string EnvelopeSchemaUrl = "https://schemas.keyledge.com/envelope/1";
    /// <summary>Envelope schema tag.</summary>
    public const string EnvelopeSchemaV1 = "keyledge-envelope/1";
    /// <summary>Signed revocation token schema tag.</summary>
    public const string EpochFenceSchemaV1 = "keyledge-epoch-fence/1";
    /// <summary>Examiner bundle schema tag.</summary>
    public const string BundleSchemaV1 = "keyledge-bundle/1";
    /// <summary>Receipt schema tag.</summary>
    public const string ReceiptSchemaV1 = "keyledge-receipt/1";
    /// <summary>Selective field proof schema tag.</summary>
    public const string FieldProofSchemaV1 = "keyledge-field-proof/1";
    /// <summary>Legacy notary-bundle v1 schema tag.</summary>
    public const string LegacyBundleSchemaV1 = "notary-bundle/1";
    /// <summary>Legacy notary-bundle v2 schema tag.</summary>
    public const string LegacyBundleSchemaV2 = "notary-bundle/2";
    /// <summary>Legacy notary-receipt v1 schema tag.</summary>
    public const string LegacyReceiptSchemaV1 = "notary-receipt/1";
    /// <summary>Genesis chain previous hash (64 zeros).</summary>
    public const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";
    /// <summary>Deferred v1.1 storage scheme forbidden in v1.0.</summary>
    public const string DeferredCmkVaultScheme = "keyledge-cmk-vault";
    /// <summary>Allowed customer-controlled WORM storage schemes in v1.0.</summary>
    public static readonly IReadOnlySet<string> AllowedWormSchemes = new HashSet<string>(StringComparer.Ordinal) { "azure-blob-immutable", "gcs-bucket-lock", "s3-object-lock" };
    /// <summary>Supported keyledge-envelope/1 event kinds.</summary>
    public static readonly IReadOnlySet<string> EventKinds = new HashSet<string>(StringComparer.Ordinal) { "assert", "supersede", "derive", "retract", "crypto_shred", "release_attest", "action" };
    /// <summary>The 12 mandatory fields on a Side-A release_attest payload.</summary>
    public static readonly string[] ReleaseAttestRequiredFields = ["release_id", "vendor_id", "product_id", "model_digest", "prompt_digest", "tool_manifest_sha256", "eval_report_sha256", "sbom_cyclonedx_sha256", "processing_regions", "subprocessor_manifest_sha256", "invalidates_passports", "affected_baseline_ids"];
}

/// <summary>Strict validators for Keyledge v1 wire envelopes, EpochFence tokens, receipts, and custody rules.</summary>
public static partial class WireValidators
{
    /// <summary>Validate canonical UTC timestamp <c>YYYY-MM-DDTHH:MM:SSZ</c> (ASCII digits only).</summary>
    public static bool IsCanonicalTime(string? s) => s is not null && TimeRx().IsMatch(s);
    /// <summary>Validate lowercase 64-hex digest with <paramref name="prefix"/>.</summary>
    public static bool IsPrefixedHex(string? s, string prefix) => s is not null && s.Length == prefix.Length + 64 && s.StartsWith(prefix, StringComparison.Ordinal) && Hex64Rx().IsMatch(s[prefix.Length..]);
    /// <summary>Validate strict 64-char lowercase hex string.</summary>
    public static bool IsRawHex64(string? s) => s is not null && Hex64Rx().IsMatch(s);
    /// <summary>Validate M-1 UUID-canonical <paramref name="nsId"/> (optionally matching <paramref name="scopeTier"/>).</summary>
    public static bool IsValidNsId(string? nsId, string? scopeTier = null) => !string.IsNullOrEmpty(nsId) && (scopeTier is null || nsId.StartsWith($"ns:{scopeTier}.", StringComparison.Ordinal)) && (nsId.StartsWith("ns:seat.", StringComparison.Ordinal) ? SeatNsRx().IsMatch(nsId) : SlugNsRx().IsMatch(nsId));
    /// <summary>Enforce strict v1.0 WORM custody lock; rejects deferred <c>keyledge-cmk-vault</c>.</summary>
    public static void ValidateWormScheme(string? scheme) { if (scheme == WireConstants.DeferredCmkVaultScheme) throw new KeyledgeCustodyViolationException("worm_ref.storage_scheme 'keyledge-cmk-vault' is strictly forbidden in v1.0 builds"); if (scheme is null || !WireConstants.AllowedWormSchemes.Contains(scheme)) throw new KeyledgeFormatException($"unsupported worm_ref.storage_scheme '{scheme ?? "(null)"}'"); }
    /// <summary>Validate a <c>worm_ref</c> JSON object under v1.0 custody rules.</summary>
    public static void ValidateWormRef(JObject w) { ValidateWormScheme(w.GetString("storage_scheme")); if (!IsPrefixedHex(w.GetString("object_uri_commit"), "hmac256:") || string.IsNullOrEmpty(w.GetString("dek_key_id")) || !IsPrefixedHex(w.GetString("ciphertext_sha256"), "sha256:")) throw new KeyledgeFormatException("invalid worm_ref fields"); }
    /// <summary>Check if string list is sorted ascending by Unicode code point.</summary>
    public static bool IsCodePointSorted(IReadOnlyList<string> items) { for (int i = 1; i < items.Count; i++) if (CodePointComparer.Instance.Compare(items[i - 1], items[i]) > 0) return false; return true; }

    /// <summary>Validate all 12 mandatory fields and code-point sorted arrays of a <c>release_attest</c> payload.</summary>
    public static void ValidateReleaseAttestPayload(JObject p)
    {
        foreach (string f in WireConstants.ReleaseAttestRequiredFields) if (!p.ContainsKey(f)) throw new KeyledgeFormatException($"release_attest missing '{f}'");
        foreach (string f in new[] { "release_id", "vendor_id", "product_id" }) if (string.IsNullOrEmpty(p.GetString(f))) throw new KeyledgeFormatException($"release_attest.{f} required");
        foreach (string f in new[] { "model_digest", "tool_manifest_sha256", "eval_report_sha256", "sbom_cyclonedx_sha256", "subprocessor_manifest_sha256" }) if (!IsPrefixedHex(p.GetString(f), "sha256:")) throw new KeyledgeFormatException($"release_attest.{f} invalid sha256");
        string? pd = p.GetString("prompt_digest"); if (!IsPrefixedHex(pd, "hmac256:") && !IsPrefixedHex(pd, "sha256:")) throw new KeyledgeFormatException("release_attest.prompt_digest invalid");
        foreach (string f in new[] { "processing_regions", "invalidates_passports", "affected_baseline_ids" })
        {
            if (p[f] is not JArray arr || arr.Items.Any(x => x is not JString s || s.Value.Length == 0)) throw new KeyledgeFormatException($"release_attest.{f} must be string[]");
            var strs = arr.Items.Select(x => ((JString)x).Value).ToArray();
            if ((f == "processing_regions" && strs.Length == 0) || !IsCodePointSorted(strs)) throw new KeyledgeFormatException($"release_attest.{f} empty or unsorted");
        }
    }

    /// <summary>Validate shape and custody invariants of a <c>keyledge-envelope/1</c> object.</summary>
    public static void ValidateEnvelope(JObject env)
    {
        if (env.GetString("$schema") != WireConstants.EnvelopeSchemaUrl || env.GetString("schema") != WireConstants.EnvelopeSchemaV1) throw new KeyledgeFormatException("invalid envelope schema");
        string? tier = env.GetString("scope_tier"), nsId = env.GetString("ns_id"), kind = env.GetString("kind");
        if (string.IsNullOrEmpty(env.GetString("tenant_id")) || string.IsNullOrEmpty(env.GetString("stream_id")) || tier is not ("seat" or "project" or "division" or "org") || !IsValidNsId(nsId, tier)) throw new KeyledgeFormatException("invalid tenant/stream/M-1 ns_id");
        if (env.GetInt64("seq") is not long seq || seq < 0 || !IsCanonicalTime(env.GetString("tx_time")) || !IsCanonicalTime(env.GetString("valid_time")) || kind is null || !WireConstants.EventKinds.Contains(kind) || env["payload"] is not JObject p) throw new KeyledgeFormatException("invalid header/kind/payload");
        if (p["worm_ref"] is JObject wr) ValidateWormRef(wr); else if (p.ContainsKey("worm_ref") && p["worm_ref"] is not JNull) throw new KeyledgeFormatException("worm_ref must be object");
        if (kind is "assert" or "supersede") { if (string.IsNullOrEmpty(p.GetString("belief_id")) || string.IsNullOrEmpty(p.GetString("source_id")) || string.IsNullOrEmpty(p.GetString("attribute_tag")) || (kind == "supersede" && string.IsNullOrEmpty(p.GetString("supersedes"))) || !IsPrefixedHex(p.GetString("subject_commit"), "hmac256:") || !IsPrefixedHex(p.GetString("value_commit"), "hmac256:") || !IsPrefixedHex(p.GetString("field_merkle_root"), "sha256:")) throw new KeyledgeFormatException($"invalid {kind} payload"); }
        else if (kind == "derive") { if (string.IsNullOrEmpty(p.GetString("belief_id")) || string.IsNullOrEmpty(p.GetString("rule_id")) || string.IsNullOrEmpty(p.GetString("attribute_tag")) || p["premises"] is not JArray pr || pr.Items.Count == 0 || pr.Items.Any(x => x is not JString) || !IsPrefixedHex(p.GetString("subject_commit"), "hmac256:") || !IsPrefixedHex(p.GetString("value_commit"), "hmac256:") || !IsPrefixedHex(p.GetString("field_merkle_root"), "sha256:")) throw new KeyledgeFormatException("invalid derive payload"); }
        else if (kind == "retract") { if (string.IsNullOrEmpty(p.GetString("source_id")) || string.IsNullOrEmpty(p.GetString("reason_code")) || (p["effective_from"] is not JNull && !IsCanonicalTime(p.GetString("effective_from"))) || p.GetInt64("epoch_increment") is not long inc || inc < 1) throw new KeyledgeFormatException("invalid retract payload"); }
        else if (kind == "crypto_shred") { if (!IsPrefixedHex(p.GetString("subject_commit"), "hmac256:") || string.IsNullOrEmpty(p.GetString("dek_key_id")) || !IsPrefixedHex(p.GetString("kms_destruction_attestation_sha256"), "sha256:") || string.IsNullOrEmpty(p.GetString("reason_code")) || p["affected_worm_refs"] is not JArray aw || aw.Items.Any(x => x is not JString)) throw new KeyledgeFormatException("invalid crypto_shred payload"); }
        else if (kind == "release_attest") ValidateReleaseAttestPayload(p);
        else if (kind == "action") { if (string.IsNullOrEmpty(p.GetString("action_id")) || !IsPrefixedHex(p.GetString("actor_commit"), "hmac256:") || string.IsNullOrEmpty(p.GetString("action_class")) || p.GetString("impact_tier") is not ("low" or "medium" or "high" or "critical") || p["relied_on"] is not JArray ro || ro.Items.Any(x => x is not JString) || p["epoch_fence"] is not JObject ef || ef.GetInt64("required_epoch") is null || ef.GetInt64("observed_epoch") is null || ef.GetString("fence_mode") is not ("shadow" or "enforce") || ef.GetString("verdict") is not ("allow" or "would_block" or "block")) throw new KeyledgeFormatException("invalid action payload"); }
    }

    /// <summary>Validate shape of a <c>keyledge-epoch-fence/1</c> token.</summary>
    public static void ValidateEpochFence(JObject t)
    {
        if (t.GetString("schema") != WireConstants.EpochFenceSchemaV1 || string.IsNullOrEmpty(t.GetString("tenant_id")) || string.IsNullOrEmpty(t.GetString("scope_id")) || !IsValidNsId(t.GetString("ns_id"))) throw new KeyledgeFormatException("invalid epoch fence header");
        if (t.GetInt64("epoch") is not long ep || ep < 0 || !IsCanonicalTime(t.GetString("issued_at")) || !IsCanonicalTime(t.GetString("expires_at")) || string.CompareOrdinal(t.GetString("issued_at"), t.GetString("expires_at")) > 0) throw new KeyledgeFormatException("invalid epoch or timestamps");
        if (t.GetString("fail_mode") is not ("open_with_alert" or "closed") || string.IsNullOrEmpty(t.GetString("reason_code")) || string.IsNullOrEmpty(t.GetString("key_id")) || string.IsNullOrEmpty(t.GetString("sig_ed25519_b64")) || t.GetString("revoked_belief_bloom_b64") is null) throw new KeyledgeFormatException("invalid epoch fence metadata");
        foreach (string f in new[] { "revoked_sources", "revoked_releases", "revoked_action_classes" }) if (t[f] is not JArray a || a.Items.Any(x => x is not JString)) throw new KeyledgeFormatException($"epoch fence {f} invalid");
    }

    /// <summary>Validate <c>keyledge-receipt/1</c> invariants (including <c>ledger_tree_mutated == false</c> for crypto_shred).</summary>
    public static void ValidateReceiptShape(JObject r)
    {
        if (r.GetString("schema") != WireConstants.ReceiptSchemaV1) throw new KeyledgeFormatException("invalid receipt schema");
        string? kind = r.GetString("kind");
        if (kind == "crypto_shred") { if (r["ledger_tree_mutated"] is not JBool ltm || ltm.Value || r.GetInt64("affected_worm_refs_count") is null || !IsPrefixedHex(r.GetString("subject_commit"), "hmac256:") || !IsPrefixedHex(r.GetString("kms_destruction_attestation_sha256"), "sha256:") || string.IsNullOrEmpty(r.GetString("dek_key_id")) || string.IsNullOrEmpty(r.GetString("reason_code")) || !IsCanonicalTime(r.GetString("recorded_at"))) throw new KeyledgeFormatException("invalid crypto_shred receipt or ledger_tree_mutated != false"); }
        else if (kind != "retract") throw new KeyledgeFormatException($"unknown receipt kind '{kind}'");
    }

    /// <summary>Injective <c>receipts/&lt;readable&gt;-&lt;h16&gt;.json</c> naming rule (ASCII lowercase A-Z only).</summary>
    public static string ReceiptFileName(string key)
    {
        var sb = new StringBuilder();
        foreach (Rune r in key.EnumerateRunes()) { int c = r.Value is >= 'A' and <= 'Z' ? r.Value + 32 : r.Value; sb.Append(c is (>= 'a' and <= 'z') or (>= '0' and <= '9') or '.' or '_' or '-' ? (char)c : '_'); }
        return $"receipts/{(sb.Length > 48 ? sb.ToString(0, 48) : sb.ToString())}-{CanonicalJson.Sha256Hex(Encoding.UTF8.GetBytes(key))[..16]}.json";
    }

    [GeneratedRegex(@"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\z", RegexOptions.CultureInvariant)] private static partial Regex TimeRx();
    [GeneratedRegex(@"\A[0-9a-f]{64}\z", RegexOptions.CultureInvariant)] private static partial Regex Hex64Rx();
    [GeneratedRegex(@"\Ans:seat\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z", RegexOptions.CultureInvariant)] private static partial Regex SeatNsRx();
    [GeneratedRegex(@"\Ans:(?:project|division|org)\.[a-z0-9][a-z0-9._-]{0,63}\z", RegexOptions.CultureInvariant)] private static partial Regex SlugNsRx();
}
