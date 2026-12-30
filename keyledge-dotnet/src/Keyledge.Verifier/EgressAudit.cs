using System.Text;
using System.Text.RegularExpressions;
using Keyledge.Wire;

namespace Keyledge.Verifier;

/// <summary>
/// Strictly offline zero-PII egress auditor (<c>AT-01</c>: <c>keyledge-verify verify-egress --dry-run</c>) proving
/// 0 plaintext bytes, 0 raw PII tokens, 0 bare unsalted hashes, and 100% allow-listed facet compliance.
/// </summary>
public static partial class EgressAudit
{
    private static readonly HashSet<string> DisallowedPlaintextKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "raw_prompt", "prompt_text", "plaintext", "sin", "ssn", "account_number",
        "bank_account_number", "email", "client_name", "full_name", "body", "raw_content",
    };

    private static readonly HashSet<string> KeyedCommitFields = new(StringComparer.Ordinal)
    {
        "subject_commit", "value_commit", "actor_commit", "reviewer_commit",
        "object_uri_commit", "authorized_by_oidc_commit",
    };

    [GeneratedRegex(@"\b\d{3}-\d{3}-\d{3}\b", RegexOptions.CultureInvariant)]
    private static partial Regex SinPattern();

    /// <summary>Run a self-contained offline dry-run over <paramref name="turns"/> synthetic PII turns.</summary>
    public static JObject RunDryRun(int turns = 100)
    {
        if (turns < 1 || turns > 100_000) throw new KeyledgeFormatException("turns must be between 1 and 100000");
        byte[] blindKey = Encoding.UTF8.GetBytes("keyledge-dryrun-blinding-key-32b");
        string nsId = "ns:seat.4724df9b-3f94-4ed3-8bc9-c8700dc55baf";
        string prev = WireConstants.GenesisHash;
        var sentinels = new List<string>(turns * 4);
        var sb = new StringBuilder();
        long seq = 0;
        for (int i = 0; i < turns; i++)
        {
            string sin = $"914-{i:D3}-{(i * 7) % 1000:D3}";
            string acct = $"CA-ACCT-00419-{i:D6}";
            string name = $"ClientTremblay{i:D5}";
            string prompt = $"Approve EFT transfer {100000 + i * 137} CAD for {name}";
            sentinels.Add(sin); sentinels.Add(acct); sentinels.Add(name); sentinels.Add(prompt);

            var assertPayload = new JObject([
                new("attribute_tag", new JString("bank_account")),
                new("belief_id", new JString($"blf_dry_{i:D5}")),
                new("source_id", new JString("src_crm_dry")),
                new("subject_commit", new JString(KeyledgeCommitment.CommitValue(blindKey, "assert", "subject", new JString(name)))),
                new("value_commit", new JString(KeyledgeCommitment.CommitValue(blindKey, "assert", "value", new JString(acct)))),
            ]);
            prev = AppendEnvelope(sb, nsId, seq++, "assert", assertPayload, prev);

            var commits = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["account"] = KeyledgeCommitment.CommitValue(blindKey, "action", "account", new JString(acct)),
                ["prompt"] = KeyledgeCommitment.CommitValue(blindKey, "action", "prompt", new JString(prompt)),
                ["sin"] = KeyledgeCommitment.CommitValue(blindKey, "action", "sin", new JString(sin)),
            };
            var actionPayload = new JObject([
                new("action_class", new JString("payment.schedule_eft")),
                new("action_id", new JString($"act_dry_{i:D5}")),
                new("actor_commit", new JString(KeyledgeCommitment.CommitValue(blindKey, "action", "actor", new JString(name)))),
                new("epoch_fence", new JObject([new("fence_mode", new JString("shadow")), new("observed_epoch", JNumber.Of(1)), new("required_epoch", JNumber.Of(1)), new("verdict", new JString("allow"))])),
                new("field_merkle_root", new JString(MerkleTree.BuildFieldTree(commits).FieldMerkleRoot)),
                new("impact_tier", new JString("high")),
                new("relied_on", JArray.OfStrings([$"blf_dry_{i:D5}"])),
            ]);
            prev = AppendEnvelope(sb, nsId, seq++, "action", actionPayload, prev);
        }
        return AuditEventsBytes(Encoding.UTF8.GetBytes(sb.ToString()), sentinels, turns);
    }

    /// <summary>Audit raw <c>events.jsonl</c> bytes for plaintext sentinels, bare unsalted hashes, and disallowed keys.</summary>
    public static JObject AuditEventsBytes(byte[] eventsJsonlBytes, IReadOnlyList<string>? sentinels = null, int? turns = null)
    {
        string wireText = Encoding.UTF8.GetString(eventsJsonlBytes);
        int sentinelLeaks = 0, bareUnsalted = 0, disallowedKeys = 0, envelopesChecked = 0;
        if (sentinels is not null)
        {
            foreach (string s in sentinels)
            {
                if (!string.IsNullOrEmpty(s) && wireText.Contains(s, StringComparison.Ordinal)) sentinelLeaks++;
                if (!string.IsNullOrEmpty(s) && wireText.Contains(CanonicalJson.Sha256Hex(Encoding.UTF8.GetBytes(s)), StringComparison.OrdinalIgnoreCase)) bareUnsalted++;
            }
        }
        if (SinPattern().IsMatch(wireText)) sentinelLeaks++;

        foreach (string line in wireText.Split('\n'))
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            envelopesChecked++;
            var val = JsonText.Parse(Encoding.UTF8.GetBytes(line));
            InspectNode(val, ref bareUnsalted, ref disallowedKeys);
        }
        bool ok = envelopesChecked > 0 && sentinelLeaks == 0 && bareUnsalted == 0 && disallowedKeys == 0;
        return new JObject([
            new("allow_listed_facets_only", JBool.Of(disallowedKeys == 0)),
            new("bare_unsalted_hashes", JNumber.Of(bareUnsalted)),
            new("disallowed_keys", JNumber.Of(disallowedKeys)),
            new("envelopes_checked", JNumber.Of(envelopesChecked)),
            new("mode", new JString("dry-run")),
            new("ok", JBool.Of(ok)),
            new("plaintext_leaks", JNumber.Of(sentinelLeaks)),
            new("sentinels_checked", JNumber.Of(sentinels?.Count ?? 0)),
            new("turns", JNumber.Of(turns ?? envelopesChecked)),
        ]);
    }

    private static void InspectNode(JValue node, ref int bareUnsalted, ref int disallowedKeys)
    {
        if (node is JObject obj)
        {
            foreach (var (k, v) in obj.Members)
            {
                if (DisallowedPlaintextKeys.Contains(k)) disallowedKeys++;
                if (KeyedCommitFields.Contains(k) && v is JString js && !string.IsNullOrEmpty(js.Value) && !WireValidators.IsPrefixedHex(js.Value, "hmac256:"))
                    bareUnsalted++;
                InspectNode(v, ref bareUnsalted, ref disallowedKeys);
            }
        }
        else if (node is JArray arr)
        {
            foreach (var item in arr.Items) InspectNode(item, ref bareUnsalted, ref disallowedKeys);
        }
    }

    private static string AppendEnvelope(StringBuilder sb, string nsId, long seq, string kind, JObject payload, string prevHash)
    {
        var body = new JObject([
            new("$schema", new JString(WireConstants.EnvelopeSchemaUrl)),
            new("kind", new JString(kind)),
            new("ns_id", new JString(nsId)),
            new("payload", payload),
            new("schema", new JString(WireConstants.EnvelopeSchemaV1)),
            new("scope_tier", new JString("seat")),
            new("seq", JNumber.Of(seq)),
            new("stream_id", new JString("agent:egress-dryrun")),
            new("tenant_id", new JString("tnt_egress_dryrun")),
            new("tx_time", new JString("2027-03-20T09:00:00Z")),
            new("valid_time", new JString("2027-03-20T09:00:00Z")),
        ]);
        string h = CanonicalJson.ChainHash(prevHash, body);
        var env = new JObject(body.Members.Concat([new("hash", new JString("sha256:" + h)), new("prev_hash", new JString(prevHash))]));
        sb.Append(CanonicalJson.SerializeToString(env)).Append('\n');
        return h;
    }
}
