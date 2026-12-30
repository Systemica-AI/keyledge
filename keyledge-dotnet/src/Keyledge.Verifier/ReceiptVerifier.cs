using Keyledge.Wire;

namespace Keyledge.Verifier;

/// <summary>
/// Recomputes and verifies <c>keyledge-receipt/1</c> (<c>retract</c> OR-of-AND closure and
/// <c>crypto_shred</c> enforcing <c>ledger_tree_mutated == false</c>) and legacy <c>notary-receipt/1</c>.
/// </summary>
public static class ReceiptVerifier
{
    /// <summary>Verify a <c>keyledge-receipt/1</c> file against the verified chain.</summary>
    public static VerificationCheck VerifyKeyledgeReceipt(IReadOnlyList<VerifiedEvent> events, ReadOnlySpan<byte> receiptUtf8, string expectedKind, string expectedTarget, string? listedHash, string checkName)
    {
        VerificationCheck Fail(string detail, DivergenceKind kind = DivergenceKind.ForgedReceipt, long? tx = null) => new(checkName, false, detail, kind, tx, null);
        JObject r;
        try { r = JsonText.Parse(receiptUtf8) as JObject ?? throw new KeyledgeFormatException("receipt is not a JSON object"); }
        catch (KeyledgeFormatException ex) { return Fail($"receipt is not valid JSON: {ex.Message}", DivergenceKind.Malformed); }
        try { WireValidators.ValidateReceiptShape(r); }
        catch (KeyledgeFormatException ex) { return Fail(ex.Message); }
        var body = r.Without("receipt_hash");
        string bodyHash;
        try { bodyHash = CanonicalJson.Digest(body); }
        catch (KeyledgeCanonicalizationException ex) { return Fail($"receipt cannot be canonicalized ({ex.Message})"); }
        if (r.GetString("receipt_hash") != bodyHash) return Fail("receipt_hash does not match receipt body");
        if (listedHash is not null && listedHash != bodyHash) return Fail("receipt_hash differs from manifest");
        string kind = r.GetString("kind")!;
        if (kind != expectedKind) return Fail($"manifest expected kind '{expectedKind}' but receipt has '{kind}'");
        if (kind == "crypto_shred")
        {
            if (r["ledger_tree_mutated"] is not JBool ltm || ltm.Value) return Fail("crypto_shred receipt violates ledger_tree_mutated == false", DivergenceKind.CustodyViolation);
            string dekId = r.GetString("dek_key_id")!;
            if (dekId != expectedTarget) return Fail($"dek_key_id '{dekId}' does not match manifest target '{expectedTarget}'");
            var ev = events.FirstOrDefault(e => e.Kind == "crypto_shred" && e.Payload.GetString("dek_key_id") == dekId);
            if (ev is null) return Fail($"chain records no crypto_shred for '{dekId}'");
            var expected = ExpectedCryptoShredBody(ev);
            if (!JValue.DeepEquals(body, expected)) return Fail("crypto_shred receipt fields differ from chain recomputation", tx: ev.Seq);
            return new(checkName, true, $"crypto_shred receipt verified (ledger_tree_mutated=false, dek='{dekId}')", DivergenceKind.None, ev.Seq, null);
        }
        string? source = r.GetString("source_id");
        if (source != expectedTarget) return Fail($"source_id '{source}' does not match manifest target '{expectedTarget}'");
        string? head = r.GetString("chain_head_at_issue");
        int issueIdx = -1;
        for (int i = 0; i < events.Count; i++) if (events[i].RawHash == head) { issueIdx = i; break; }
        if (issueIdx < 0) return Fail("chain_head_at_issue does not match any event hash in chain");
        var prefix = events.Take(issueIdx + 1).ToArray();
        var expBody = ExpectedKeyledgeRetractBody(prefix, source!);
        if (expBody is null) return Fail($"chain prefix records no retraction of '{source}'");
        long retTx = expBody.GetInt64("retraction_tx")!.Value;
        if (!JValue.DeepEquals(body, expBody)) return Fail("retract receipt differs from OR-of-AND chain recomputation", tx: retTx);
        return new(checkName, true, $"keyledge-receipt/1 verified for '{source}' at seq {retTx}", DivergenceKind.None, retTx, null);
    }

    /// <summary>Verify a legacy <c>notary-receipt/1</c> receipt against the verified chain.</summary>
    public static VerificationCheck VerifyLegacyReceipt(IReadOnlyList<VerifiedEvent> events, ReadOnlySpan<byte> receiptUtf8, string? listedHash, string checkName)
    {
        VerificationCheck Fail(string detail, DivergenceKind kind = DivergenceKind.ForgedReceipt, long? tx = null) => new(checkName, false, detail, kind, tx, null);
        JObject r;
        try { r = JsonText.Parse(receiptUtf8) as JObject ?? throw new KeyledgeFormatException("receipt is not a JSON object"); }
        catch (KeyledgeFormatException ex) { return Fail($"receipt is not valid JSON: {ex.Message}", DivergenceKind.Malformed); }
        var body = r.Without("receipt_hash");
        string bodyHash;
        try { bodyHash = CanonicalJson.Digest(body); }
        catch (KeyledgeCanonicalizationException ex) { return Fail($"receipt cannot be canonicalised ({ex.Message}): forged receipt"); }
        if (r.GetString("receipt_hash") != bodyHash) return Fail("receipt_hash does not match the receipt body: the receipt was altered");
        if (r.GetInt64("chain_length_at_issue") is not long len || len <= 0 || len > events.Count || events[(int)len - 1].RawHash != r.GetString("head_hash_at_issue"))
            return Fail($"head_hash_at_issue does not match the chain at length {(r["chain_length_at_issue"] as JNumber)?.Text ?? "?"}: forged receipt");
        string? source = r.GetString("source");
        var expected = source is null ? null : ExpectedLegacyBody(events, source, (int)len);
        if (expected is null) return Fail($"the chain records no retraction of \"{source}\": forged receipt");
        var expRet = (JObject)expected["retraction"]!;
        long expTx = expRet.GetInt64("tx") ?? -1;
        if (!JValue.DeepEquals(r["retraction"], expRet)) return Fail($"retraction position does not match the chain's first retraction at tx {expTx}: forged receipt", tx: expTx);
        if (!JValue.DeepEquals(body, expected)) return Fail("receipt contents differ from chain recomputation (type-strict): forged receipt", tx: expTx);
        if (listedHash is not null && listedHash != bodyHash) return Fail("receipt_hash differs from the one listed in the manifest", tx: expTx);
        return new(checkName, true, $"every field re-derived for legacy retraction of '{source}' at tx {expTx}", DivergenceKind.None, expTx, null);
    }

    internal static JObject? ExpectedKeyledgeRetractBody(IReadOnlyList<VerifiedEvent> chain, string sourceId)
    {
        var first = chain.FirstOrDefault(e => e.Kind == "retract" && e.SourceId == sourceId);
        if (first is null || chain.Count == 0) return null;
        long retTx = first.Seq;
        long epochIssued = chain.Where(e => e.Kind == "retract" && e.Seq <= retTx).Sum(e => e.Payload.GetInt64("epoch_increment")!.Value);
        var (evalValid, _) = Replay.FinalPoint(chain);
        var direct = chain.Where(e => e.Kind is "assert" or "supersede" && e.SourceId == sourceId).Select(e => e.BeliefId!).ToHashSet(StringComparer.Ordinal);
        var touched = new HashSet<string>(direct, StringComparer.Ordinal);
        var derives = chain.Where(e => e.Kind == "derive").ToList();
        bool changed = true;
        while (changed)
        {
            changed = false;
            foreach (var d in derives)
                if (!touched.Contains(d.BeliefId!) && d.PremiseBranches().Any(g => g.Any(touched.Contains))) { touched.Add(d.BeliefId!); changed = true; }
        }
        var holds = Replay.ComputeHolds(chain, evalValid);
        var touchedDerived = touched.Except(direct).ToArray();
        var preserved = touchedDerived.Where(b => holds.GetValueOrDefault(b)).Order(CodePointComparer.Instance).ToArray();
        int withdrawnCount = touchedDerived.Length - preserved.Length;
        var affectedActions = chain.Where(e => e.Kind == "action" && e.Ids("relied_on").Any(touched.Contains))
            .OrderBy(e => e.ActionId!, CodePointComparer.Instance)
            .Select(e => (JValue)new JObject([
                new("action_class", new JString(e.Payload.GetString("action_class")!)),
                new("action_id", new JString(e.ActionId!)),
                new("still_justified", JBool.Of(e.Ids("relied_on").All(b => holds.GetValueOrDefault(b)))),
                new("tx", JNumber.Of(e.Seq)),
                new("tx_time", new JString(e.TxTime)),
            ])).ToArray();
        return new JObject([
            new("affected_actions", new JArray(affectedActions)),
            new("chain_head_at_issue", new JString(chain[^1].RawHash)),
            new("derived_beliefs_preserved_independent_support", JArray.OfStrings(preserved)),
            new("derived_beliefs_withdrawn_sole_support_count", JNumber.Of(withdrawnCount)),
            new("direct_beliefs_withdrawn", JArray.OfStrings(direct.Order(CodePointComparer.Instance))),
            new("effective_from", first.Payload["effective_from"]!),
            new("epoch_fence_issued", JNumber.Of(epochIssued)),
            new("kind", new JString("retract")),
            new("reason_code", new JString(first.Payload.GetString("reason_code")!)),
            new("retraction_tx", JNumber.Of(retTx)),
            new("retraction_tx_time", new JString(first.TxTime)),
            new("schema", new JString(WireConstants.ReceiptSchemaV1)),
            new("source_id", new JString(sourceId)),
        ]);
    }

    internal static JObject ExpectedCryptoShredBody(VerifiedEvent ev) => new([
        new("affected_worm_refs_count", JNumber.Of(((JArray)ev.Payload["affected_worm_refs"]!).Items.Count)),
        new("authorized_by_oidc_commit", new JString(ev.Payload.GetString("authorized_by_oidc_commit") ?? "")),
        new("dek_key_id", new JString(ev.Payload.GetString("dek_key_id")!)),
        new("kind", new JString("crypto_shred")),
        new("kms_destruction_attestation_sha256", new JString(ev.Payload.GetString("kms_destruction_attestation_sha256")!)),
        new("ledger_tree_mutated", JBool.False),
        new("reason_code", new JString(ev.Payload.GetString("reason_code")!)),
        new("recorded_at", new JString(ev.TxTime)),
        new("schema", new JString(WireConstants.ReceiptSchemaV1)),
        new("subject_commit", new JString(ev.Payload.GetString("subject_commit")!)),
    ]);

    internal static JObject? ExpectedLegacyBody(IReadOnlyList<VerifiedEvent> events, string source, int chainLength)
    {
        var chain = events.Take(chainLength).ToList();
        var first = chain.FirstOrDefault(e => e.Kind == "retract" && e.SourceId == source);
        if (first is null || chain.Count == 0) return null;
        var direct = chain.Where(e => e.Kind is "assert" or "supersede" && e.SourceId == source).Select(e => e.BeliefId!).ToHashSet(StringComparer.Ordinal);
        var affected = new HashSet<string>(direct, StringComparer.Ordinal);
        var derives = chain.Where(e => e.Kind == "derive").ToList();
        bool changed = true;
        while (changed)
        {
            changed = false;
            foreach (var d in derives)
                if (!affected.Contains(d.BeliefId!) && d.Ids("premises").Any(affected.Contains)) { affected.Add(d.BeliefId!); changed = true; }
        }
        var actions = chain.Where(e => e.Kind == "action" && e.Ids("relied_on").Any(affected.Contains)).OrderBy(e => e.ActionId!, CodePointComparer.Instance).ToArray();
        return new JObject([
            new("schema", new JString(WireConstants.LegacyReceiptSchemaV1)),
            new("source", new JString(source)),
            new("effective_from", first.Payload["effective_from"]!),
            new("reason", first.Payload["reason"]!),
            new("retraction", new JObject([
                new("tx", JNumber.Of(first.Seq)), new("tx_time", new JString(first.TxTime)),
                new("hash", new JString(first.RawHash)), new("prev_hash", new JString(first.PrevHash)),
            ])),
            new("direct_beliefs", JArray.OfStrings(direct.Order(CodePointComparer.Instance))),
            new("downstream_beliefs", JArray.OfStrings(affected.Except(direct).Order(CodePointComparer.Instance))),
            new("affected_actions", new JArray(actions.Select(a => (JValue)new JObject([
                new("action_id", new JString(a.ActionId!)),
                new("action", a.Payload["action"]!),
                new("tx", JNumber.Of(a.Seq)),
                new("recorded_before_retraction", JBool.Of(a.Seq < first.Seq)),
            ])).ToArray())),
            new("chain_length_at_issue", JNumber.Of(chainLength)),
            new("head_hash_at_issue", new JString(chain[^1].RawHash)),
        ]);
    }
}
