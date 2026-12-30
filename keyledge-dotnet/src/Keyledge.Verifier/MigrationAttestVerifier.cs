using System.Text;
using Keyledge.Wire;

namespace Keyledge.Verifier;

/// <summary>
/// Strictly offline zero-dependency Ed25519 verifier and canonical signer for
/// <c>migration_attest.json</c> (<c>schema: "memantics-migration-attest/1"</c>, <c>M-UPG-4</c>).
/// </summary>
public static class MigrationAttestVerifier
{
    /// <summary>Public wire schema literal for lossless migration attestation receipts.</summary>
    public const string MigrationAttestSchemaV1 = "memantics-migration-attest/1";

    private static readonly string[] RequiredFields =
    [
        "schema",
        "source_manifest_sha256",
        "target_manifest_sha256",
        "source_final_state_digest",
        "target_final_state_digest",
        "head_tx_seq",
        "w2_cuts_checked",
        "w2_divergences",
        "canary_resurrections",
        "org_comms_checkpoints_matched",
        "sig_ed25519_b64",
    ];

    /// <summary>Sign an unsigned migration attestation body over canonical RFC 8785 JCS bytes.</summary>
    public static JObject Sign(JObject unsignedBody, ReadOnlySpan<byte> ed25519Seed32)
    {
        var clean = unsignedBody.Without("sig_ed25519_b64");
        byte[] payload = CanonicalJson.Serialize(clean);
        byte[] sig = Ed25519.Sign(ed25519Seed32, payload);
        return new JObject(clean.Members.Append(new("sig_ed25519_b64", new JString(Convert.ToBase64String(sig)))));
    }

    /// <summary>Verify a <c>migration_attest.json</c> file on disk against <paramref name="ed25519PublicKey"/>.</summary>
    public static VerificationReport VerifyFile(string path, byte[]? ed25519PublicKey) =>
        Verify(File.ReadAllBytes(path), ed25519PublicKey);

    /// <summary>Verify raw <c>migration_attest.json</c> bytes offline; fails closed on any schema, invariant, or signature divergence.</summary>
    public static VerificationReport Verify(byte[] jsonBytes, byte[]? ed25519PublicKey)
    {
        var v = new VerificationReport { Schema = MigrationAttestSchemaV1 };
        if (jsonBytes.Length >= 3 && jsonBytes[0] == 0xEF && jsonBytes[1] == 0xBB && jsonBytes[2] == 0xBF)
        { v.Add("migration_attest format", false, "UTF-8 BOM is forbidden", DivergenceKind.Malformed); return v; }
        if (Array.IndexOf(jsonBytes, (byte)'\r') >= 0)
        { v.Add("migration_attest format", false, "CR line endings are forbidden", DivergenceKind.Malformed); return v; }
        JValue parsed;
        try { parsed = JsonText.Parse(jsonBytes); }
        catch (Exception ex) when (ex is KeyledgeFormatException or DecoderFallbackException)
        { v.Add("migration_attest parse", false, $"invalid JSON: {ex.Message}", DivergenceKind.Malformed); return v; }
        if (parsed is not JObject obj)
        { v.Add("migration_attest parse", false, "root must be a JSON object", DivergenceKind.Malformed); return v; }

        v.Schema = obj.GetString("schema");
        v.Manifest = obj;
        var missing = RequiredFields.Where(f => !obj.ContainsKey(f)).ToArray();
        if (missing.Length > 0)
        { v.Add("migration_attest fields", false, $"missing required field(s): [{string.Join(", ", missing)}]", DivergenceKind.Malformed); return v; }
        if (obj.GetString("schema") != MigrationAttestSchemaV1)
        { v.Add("migration_attest schema", false, $"expected schema '{MigrationAttestSchemaV1}', found '{obj.GetString("schema") ?? "(non-string)"}'", DivergenceKind.ManifestMismatch); return v; }
        v.Add("migration_attest schema", true, MigrationAttestSchemaV1, DivergenceKind.None);

        string? srcMan = obj.GetString("source_manifest_sha256");
        string? tgtMan = obj.GetString("target_manifest_sha256");
        string? srcDig = obj.GetString("source_final_state_digest");
        string? tgtDig = obj.GetString("target_final_state_digest");
        long? headSeq = obj.GetInt64("head_tx_seq");
        long? w2Cuts = obj.GetInt64("w2_cuts_checked");
        long? w2Div = obj.GetInt64("w2_divergences");
        long? canaryRes = obj.GetInt64("canary_resurrections");
        bool? ckptMatch = obj.GetBool("org_comms_checkpoints_matched");
        string? sigB64 = obj.GetString("sig_ed25519_b64");
        if (obj.ContainsKey("key_id") && string.IsNullOrEmpty(obj.GetString("key_id")))
        { v.Add("migration_attest types", false, "optional 'key_id' must be a non-empty string", DivergenceKind.Malformed); return v; }

        bool typesOk = IsSha256HexOrPrefixed(srcMan) && IsSha256HexOrPrefixed(tgtMan)
            && IsSha256HexOrPrefixed(srcDig) && IsSha256HexOrPrefixed(tgtDig)
            && headSeq is >= 0 && w2Cuts is >= 0 && w2Div is not null && canaryRes is not null
            && ckptMatch is not null && !string.IsNullOrEmpty(sigB64);
        v.Add("migration_attest types", typesOk, typesOk ? "all 11 required fields valid" : "malformed digest, integer, boolean, or signature field", DivergenceKind.Malformed);
        if (!typesOk) return v;

        if (ed25519PublicKey is null || ed25519PublicKey.Length != 32)
        { v.Add("migration_attest signature", false, "32-byte Ed25519 public key is required (fail-closed)", DivergenceKind.SignatureInvalid); return v; }
        byte[] sigBytes;
        try { sigBytes = Convert.FromBase64String(sigB64!); }
        catch (FormatException)
        { v.Add("migration_attest signature", false, "sig_ed25519_b64 is not valid base64", DivergenceKind.SignatureInvalid); return v; }
        byte[] canonicalPayload = CanonicalJson.Serialize(obj.Without("sig_ed25519_b64"));
        bool sigOk = sigBytes.Length == 64 && Ed25519.Verify(ed25519PublicKey, canonicalPayload, sigBytes);
        v.Add("migration_attest signature", sigOk, sigOk ? "Ed25519 signature valid over RFC 8785 JCS payload" : "Ed25519 signature INVALID", DivergenceKind.SignatureInvalid);

        bool digEq = string.Equals(srcDig, tgtDig, StringComparison.Ordinal);
        v.Add("migration_attest final_state_digest", digEq, digEq ? "source_final_state_digest == target_final_state_digest" : $"digest mismatch: {srcDig} != {tgtDig}", DivergenceKind.ReplayMismatch);
        v.Add("migration_attest w2_divergences", w2Div == 0, $"w2_divergences={w2Div} (cuts_checked={w2Cuts})", DivergenceKind.ReplayMismatch);
        v.Add("migration_attest canary_resurrections", canaryRes == 0, $"canary_resurrections={canaryRes}", DivergenceKind.ReplayMismatch);
        v.Add("migration_attest org_comms_checkpoints", ckptMatch == true, $"org_comms_checkpoints_matched={ckptMatch}", DivergenceKind.ManifestMismatch);
        return v;
    }

    private static bool IsSha256HexOrPrefixed(string? s) =>
        s is not null && (WireValidators.IsRawHex64(s) || WireValidators.IsPrefixedHex(s, "sha256:"));
}
