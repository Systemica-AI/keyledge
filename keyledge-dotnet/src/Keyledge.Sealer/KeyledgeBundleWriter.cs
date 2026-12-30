using System.Text;
using Keyledge.Wire;

namespace Keyledge.Sealer;

/// <summary>Optional RFC 3161 TSA anchor metadata attached to <c>manifest.json</c> <c>signatures[]</c>.</summary>
public sealed record TsaAnchorMetadata(string TsaUrl, string TstTokenB64, string GenTime);

/// <summary>Writes deterministic, Ed25519-signed <c>keyledge-bundle/1</c> directories and in-memory file maps.</summary>
public static class KeyledgeBundleWriter
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private static readonly byte[] BundleSignDomain = "keyledge:bundle:v1:"u8.ToArray();

    /// <summary>Build all canonical files for a <c>keyledge-bundle/1</c> bundle from sealed envelopes.</summary>
    public static Dictionary<string, byte[]> BuildBundle(IReadOnlyList<JObject> envelopes, ReadOnlySpan<byte> ed25519Seed32, string keyId, IReadOnlyDictionary<string, (IReadOnlyDictionary<string, string> Commits, IReadOnlyList<string> DisclosedPaths)>? selectiveDisclosures = null, TsaAnchorMetadata? tsaAnchor = null)
    {
        if (envelopes.Count == 0) throw new KeyledgeFormatException("bundle must contain at least one envelope");
        var files = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        var eventsSb = new StringBuilder();
        var rawHashes = new List<string>(envelopes.Count);
        foreach (var e in envelopes) { WireValidators.ValidateEnvelope(e); eventsSb.Append(CanonicalJson.SerializeToString(e)).Append('\n'); rawHashes.Add(e.GetString("hash")![7..]); }
        files["events.jsonl"] = StrictUtf8.GetBytes(eventsSb.ToString());
        string tenantId = envelopes[0].GetString("tenant_id")!, headHash = rawHashes[^1], merkleRoot = MerkleTree.Root(rawHashes);
        var (finalValid, finalTx) = FinalPoint(envelopes);
        string finalDigest = ReplayDigest(envelopes, finalValid, finalTx);

        List<(string Kind, string Target, string File, string Hash)> receipts = [];
        HashSet<string> seenRetracts = new(StringComparer.Ordinal);
        foreach (var e in envelopes)
        {
            string kind = e.GetString("kind")!;
            if (kind == "retract")
            {
                string src = ((JObject)e["payload"]!).GetString("source_id")!;
                if (seenRetracts.Add(src)) { var rec = BuildRetractReceipt(envelopes, src, headHash, finalValid); string f = WireValidators.ReceiptFileName(src); files[f] = StrictUtf8.GetBytes(CanonicalJson.SerializeToString(rec) + "\n"); receipts.Add(("retract", src, f, rec.GetString("receipt_hash")!)); }
            }
            else if (kind == "crypto_shred")
            {
                var rec = BuildCryptoShredReceipt(e); string dek = ((JObject)e["payload"]!).GetString("dek_key_id")!; string f = WireValidators.ReceiptFileName("shred-" + dek);
                files[f] = StrictUtf8.GetBytes(CanonicalJson.SerializeToString(rec) + "\n"); receipts.Add(("crypto_shred", dek, f, rec.GetString("receipt_hash")!));
            }
        }
        receipts.Sort((a, b) => { int c = CodePointComparer.Instance.Compare(a.Kind, b.Kind); return c != 0 ? c : CodePointComparer.Instance.Compare(a.Target, b.Target); });

        List<(string EventId, string File, string Sha)> fps = [];
        if (selectiveDisclosures is not null)
        {
            var evById = new Dictionary<string, JObject>(StringComparer.Ordinal);
            foreach (var e in envelopes) { var p = (JObject)e["payload"]!; if ((p.GetString("belief_id") ?? p.GetString("action_id")) is string id) evById[id] = e; }
            foreach (string eid in selectiveDisclosures.Keys.Order(CodePointComparer.Instance))
            {
                if (!evById.TryGetValue(eid, out var ev)) throw new KeyledgeFormatException($"unknown event_id '{eid}'");
                var (commits, disclosed) = selectiveDisclosures[eid];
                byte[] bytes = StrictUtf8.GetBytes(CanonicalJson.SerializeToString(MerkleTree.BuildFieldProof(commits, disclosed, eid, ev.GetInt64("seq")!.Value, ev.GetString("hash")!)) + "\n");
                string f = $"field-proofs/{eid}.json"; files[f] = bytes; fps.Add((eid, f, CanonicalJson.Sha256Hex(bytes)));
            }
        }

        var manifestBody = new JObject([
            new("event_count", JNumber.Of(envelopes.Count)),
            new("field_proofs", new JArray(fps.Select(fp => (JValue)new JObject([new("event_id", new JString(fp.EventId)), new("file", new JString(fp.File)), new("sha256", new JString(fp.Sha))])).ToArray())),
            new("files", new JObject(files.OrderBy(kv => kv.Key, CodePointComparer.Instance).Select(kv => new KeyValuePair<string, JValue>(kv.Key, new JString(CanonicalJson.Sha256Hex(kv.Value)))))),
            new("final_state", new JObject([new("digest", new JString(finalDigest)), new("tx", new JString(finalTx)), new("valid", new JString(finalValid))])),
            new("final_state_digest", new JString(finalDigest)),
            new("first_tx_time", new JString(envelopes[0].GetString("tx_time")!)), new("head_hash", new JString(headHash)),
            new("last_tx_time", new JString(envelopes[^1].GetString("tx_time")!)), new("merkle_root", new JString(merkleRoot)),
            new("receipts", new JArray(receipts.Select(r => (JValue)new JObject([new("file", new JString(r.File)), new("kind", new JString(r.Kind)), new("receipt_hash", new JString(r.Hash)), new("target", new JString(r.Target))])).ToArray())),
            new("schema", new JString(WireConstants.BundleSchemaV1)), new("tenant_id", new JString(tenantId)),
        ]);
        byte[] canon = CanonicalJson.Serialize(manifestBody), msg = new byte[BundleSignDomain.Length + canon.Length];
        BundleSignDomain.CopyTo(msg, 0); canon.CopyTo(msg, BundleSignDomain.Length);
        List<JValue> sigs = [new JObject([new("cert_chain_pem", new JArray([])), new("key_id", new JString(keyId)), new("public_key_b64", new JString(Convert.ToBase64String(Ed25519.PublicKeyFromSeed(ed25519Seed32)))), new("scheme", new JString("Ed25519")), new("signature_b64", new JString(Convert.ToBase64String(Ed25519.Sign(ed25519Seed32, msg))))])];
        if (tsaAnchor is not null) sigs.Add(new JObject([new("gen_time", new JString(tsaAnchor.GenTime)), new("merkle_root_imprint", new JString(merkleRoot)), new("scheme", new JString("RFC3161-TSA")), new("tsa_url", new JString(tsaAnchor.TsaUrl)), new("tst_token_b64", new JString(tsaAnchor.TstTokenB64))]));
        files["manifest.json"] = StrictUtf8.GetBytes(CanonicalJson.SerializeToString(new JObject(manifestBody.Members.Append(new("signatures", new JArray(sigs))))) + "\n");
        return files;
    }

    /// <summary>Write a <c>keyledge-bundle/1</c> bundle directory to <paramref name="directory"/>.</summary>
    public static Dictionary<string, byte[]> WriteBundle(string directory, IReadOnlyList<JObject> envelopes, ReadOnlySpan<byte> ed25519Seed32, string keyId, IReadOnlyDictionary<string, (IReadOnlyDictionary<string, string> Commits, IReadOnlyList<string> DisclosedPaths)>? selectiveDisclosures = null, TsaAnchorMetadata? tsaAnchor = null)
    {
        var files = BuildBundle(envelopes, ed25519Seed32, keyId, selectiveDisclosures, tsaAnchor);
        Directory.CreateDirectory(directory);
        foreach (var (rel, bytes) in files) { string full = Path.Combine(directory, rel.Replace('/', Path.DirectorySeparatorChar)); Directory.CreateDirectory(Path.GetDirectoryName(full)!); File.WriteAllBytes(full, bytes); }
        return files;
    }

    internal static JObject BuildRetractReceipt(IReadOnlyList<JObject> chain, string sourceId, string chainHead, string evalValid)
    {
        JObject first = chain.First(e => e.GetString("kind") == "retract" && ((JObject)e["payload"]!).GetString("source_id") == sourceId);
        long retTx = first.GetInt64("seq")!.Value;
        long epochIssued = chain.Where(e => e.GetString("kind") == "retract" && e.GetInt64("seq")!.Value <= retTx).Sum(e => ((JObject)e["payload"]!).GetInt64("epoch_increment")!.Value);
        var direct = chain.Where(e => e.GetString("kind") is "assert" or "supersede" && ((JObject)e["payload"]!).GetString("source_id") == sourceId).Select(e => ((JObject)e["payload"]!).GetString("belief_id")!).ToHashSet(StringComparer.Ordinal);
        var touched = new HashSet<string>(direct, StringComparer.Ordinal);
        var derives = chain.Where(e => e.GetString("kind") == "derive").ToList();
        for (bool ch = true; ch;) { ch = false; foreach (var d in derives) { var p = (JObject)d["payload"]!; string bid = p.GetString("belief_id")!; if (!touched.Contains(bid) && AllBranches(p).Any(g => g.Any(touched.Contains))) { touched.Add(bid); ch = true; } } }
        var holds = ComputeHoldsMap(chain, evalValid);
        var td = touched.Except(direct).ToArray();
        var preserved = td.Where(b => holds.GetValueOrDefault(b)).Order(CodePointComparer.Instance).ToArray();
        var acts = chain.Where(e => e.GetString("kind") == "action" && StrList((JObject)e["payload"]!, "relied_on").Any(touched.Contains))
            .OrderBy(e => ((JObject)e["payload"]!).GetString("action_id")!, CodePointComparer.Instance)
            .Select(e => { var p = (JObject)e["payload"]!; return (JValue)new JObject([new("action_class", new JString(p.GetString("action_class")!)), new("action_id", new JString(p.GetString("action_id")!)), new("still_justified", JBool.Of(StrList(p, "relied_on").All(b => holds.GetValueOrDefault(b)))), new("tx", JNumber.Of(e.GetInt64("seq")!.Value)), new("tx_time", new JString(e.GetString("tx_time")!))]); }).ToArray();
        var body = new JObject([
            new("affected_actions", new JArray(acts)), new("chain_head_at_issue", new JString(chainHead)),
            new("derived_beliefs_preserved_independent_support", JArray.OfStrings(preserved)), new("derived_beliefs_withdrawn_sole_support_count", JNumber.Of(td.Length - preserved.Length)),
            new("direct_beliefs_withdrawn", JArray.OfStrings(direct.Order(CodePointComparer.Instance))), new("effective_from", ((JObject)first["payload"]!)["effective_from"]!),
            new("epoch_fence_issued", JNumber.Of(epochIssued)), new("kind", new JString("retract")), new("reason_code", new JString(((JObject)first["payload"]!).GetString("reason_code")!)),
            new("retraction_tx", JNumber.Of(retTx)), new("retraction_tx_time", new JString(first.GetString("tx_time")!)), new("schema", new JString(WireConstants.ReceiptSchemaV1)), new("source_id", new JString(sourceId)),
        ]);
        return new JObject(body.Members.Append(new("receipt_hash", new JString(CanonicalJson.Digest(body)))));
    }

    internal static JObject BuildCryptoShredReceipt(JObject ev)
    {
        var p = (JObject)ev["payload"]!;
        var body = new JObject([
            new("affected_worm_refs_count", JNumber.Of(((JArray)p["affected_worm_refs"]!).Items.Count)), new("authorized_by_oidc_commit", new JString(p.GetString("authorized_by_oidc_commit") ?? "")),
            new("dek_key_id", new JString(p.GetString("dek_key_id")!)), new("kind", new JString("crypto_shred")),
            new("kms_destruction_attestation_sha256", new JString(p.GetString("kms_destruction_attestation_sha256")!)), new("ledger_tree_mutated", JBool.False),
            new("reason_code", new JString(p.GetString("reason_code")!)), new("recorded_at", new JString(ev.GetString("tx_time")!)),
            new("schema", new JString(WireConstants.ReceiptSchemaV1)), new("subject_commit", new JString(p.GetString("subject_commit")!)),
        ]);
        return new JObject(body.Members.Append(new("receipt_hash", new JString(CanonicalJson.Digest(body)))));
    }

    private static (string Valid, string Tx) FinalPoint(IReadOnlyList<JObject> evs) => (evs.Select(e => e.GetString("valid_time")!).Concat(evs.Where(e => e.GetString("kind") == "retract" && ((JObject)e["payload"]!)["effective_from"] is JString).Select(e => ((JObject)e["payload"]!).GetString("effective_from")!)).Max(StringComparer.Ordinal)!, evs[^1].GetString("tx_time")!);

    private static string ReplayDigest(IReadOnlyList<JObject> evs, string valid, string tx)
    {
        var known = evs.Where(e => string.CompareOrdinal(e.GetString("tx_time"), tx) <= 0).ToList();
        var holds = ComputeHoldsMap(known, valid);
        var retracted = BuildRetractedMap(known);
        bool Withdrawn(string src) => retracted.TryGetValue(src, out var eff) && (eff is null || string.CompareOrdinal(eff, valid) <= 0);
        var beliefs = known.Where(e => e.GetString("kind") is "assert" or "supersede" or "derive" && holds.GetValueOrDefault(((JObject)e["payload"]!).GetString("belief_id")!)).OrderBy(e => ((JObject)e["payload"]!).GetString("belief_id")!, CodePointComparer.Instance)
            .Select(e => { var p = (JObject)e["payload"]!; return (JValue)new JObject([new("attribute_tag", new JString(p.GetString("attribute_tag")!)), new("belief_id", new JString(p.GetString("belief_id")!)), new("kind", new JString(e.GetString("kind")!)), new("subject_commit", new JString(p.GetString("subject_commit")!)), new("value_commit", new JString(p.GetString("value_commit")!))]); }).ToArray();
        var actions = known.Where(e => e.GetString("kind") == "action" && string.CompareOrdinal(e.GetString("valid_time"), valid) <= 0).OrderBy(e => ((JObject)e["payload"]!).GetString("action_id")!, CodePointComparer.Instance)
            .Select(e => { var p = (JObject)e["payload"]!; var rel = StrList(p, "relied_on"); return (JValue)new JObject([new("action_class", new JString(p.GetString("action_class")!)), new("action_id", new JString(p.GetString("action_id")!)), new("relied_on", JArray.OfStrings(rel)), new("still_justified", JBool.Of(rel.All(b => holds.GetValueOrDefault(b))))]); }).ToArray();
        var releases = known.Where(e => e.GetString("kind") == "release_attest" && string.CompareOrdinal(e.GetString("valid_time"), valid) <= 0).OrderBy(e => ((JObject)e["payload"]!).GetString("release_id")!, CodePointComparer.Instance)
            .Select(e => { var p = (JObject)e["payload"]!; string rid = p.GetString("release_id")!; return (JValue)new JObject([new("model_digest", new JString(p.GetString("model_digest")!)), new("product_id", new JString(p.GetString("product_id")!)), new("release_id", new JString(rid)), new("vendor_id", new JString(p.GetString("vendor_id")!)), new("withdrawn", JBool.Of(Withdrawn(rid)))]); }).ToArray();
        var shredded = known.Where(e => e.GetString("kind") == "crypto_shred" && string.CompareOrdinal(e.GetString("valid_time"), valid) <= 0).Select(e => ((JObject)e["payload"]!).GetString("dek_key_id")!).Distinct(StringComparer.Ordinal).Order(CodePointComparer.Instance).ToArray();
        return CanonicalJson.Digest(new JObject([new("actions", new JArray(actions)), new("beliefs", new JArray(beliefs)), new("releases", new JArray(releases)), new("shredded_deks", JArray.OfStrings(shredded)), new("tx", new JString(tx)), new("valid", new JString(valid))]));
    }

    private static Dictionary<string, string?> BuildRetractedMap(IReadOnlyList<JObject> known)
    {
        var r = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var e in known) { if (e.GetString("kind") != "retract") continue; var p = (JObject)e["payload"]!; string s = p.GetString("source_id")!; string? eff = p.GetString("effective_from"); if (!r.TryGetValue(s, out var cur)) r[s] = eff; else if (eff is null || cur is null) r[s] = null; else r[s] = string.CompareOrdinal(eff, cur) < 0 ? eff : cur; }
        return r;
    }

    private static Dictionary<string, bool> ComputeHoldsMap(IReadOnlyList<JObject> known, string valid)
    {
        var beliefs = new Dictionary<string, JObject>(StringComparer.Ordinal);
        var sups = new Dictionary<string, List<JObject>>(StringComparer.Ordinal);
        foreach (var e in known) { string k = e.GetString("kind")!; var p = (JObject)e["payload"]!; if (k is "assert" or "supersede" or "derive") beliefs[p.GetString("belief_id")!] = e; if (k == "supersede") { string t = p.GetString("supersedes")!; if (!sups.TryGetValue(t, out var l)) sups[t] = l = []; l.Add(e); } }
        var retracted = BuildRetractedMap(known);
        bool Withdrawn(string src) => retracted.TryGetValue(src, out var eff) && (eff is null || string.CompareOrdinal(eff, valid) <= 0);
        var memo = new Dictionary<string, bool>(StringComparer.Ordinal);
        bool Holds(string id)
        {
            if (memo.TryGetValue(id, out bool c)) return c;
            if (!beliefs.TryGetValue(id, out var e) || string.CompareOrdinal(e.GetString("valid_time"), valid) > 0) return memo[id] = false;
            var p = (JObject)e["payload"]!;
            if (e.GetString("kind") == "derive") return memo[id] = AllBranches(p).Any(g => g.All(Holds));
            if (Withdrawn(p.GetString("source_id")!)) return memo[id] = false;
            return memo[id] = !sups.TryGetValue(id, out var sl) || !sl.Any(s => string.CompareOrdinal(s.GetString("valid_time"), valid) <= 0 && !Withdrawn(((JObject)s["payload"]!).GetString("source_id")!));
        }
        foreach (string id in beliefs.Keys) Holds(id);
        return memo;
    }

    private static IEnumerable<IReadOnlyList<string>> AllBranches(JObject p) { yield return StrList(p, "premises"); if (p["alt_premises"] is JArray a) foreach (var g in a.Items.OfType<JArray>()) yield return g.Items.OfType<JString>().Select(s => s.Value).ToArray(); }
    private static string[] StrList(JObject p, string k) => p[k] is JArray a ? a.Items.OfType<JString>().Select(s => s.Value).ToArray() : [];
}
