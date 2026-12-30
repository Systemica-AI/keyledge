using System.Security.Cryptography;
using System.Text;
using Keyledge.Wire;

namespace Keyledge.Verifier;

/// <summary>
/// Strictly offline zero-dependency verifier for <c>keyledge-bundle/1</c> (Ed25519 + RFC 6962 field proofs +
/// OR-of-AND retraction &amp; crypto_shred receipts) and backward-compatible <c>notary-bundle/1..2</c>.
/// </summary>
public static class BundleVerifier
{
    private static readonly byte[] BundleSignDomain = "keyledge:bundle:v1:"u8.ToArray();
    private static readonly string[] KeyledgeTopFields = ["$schema", "schema", "tenant_id", "scope_tier", "ns_id", "stream_id", "seq", "tx_time", "valid_time", "kind", "payload", "prev_hash", "hash"];
    private static readonly string[] LegacyTopFields = ["tx", "tx_time", "valid_time", "kind", "payload", "prev_hash", "hash"];
    private static readonly Dictionary<string, string[]> LegacyPayloadFields = new(StringComparer.Ordinal)
    {
        ["assert"] = ["belief_id", "subject", "attribute", "value", "source"],
        ["supersede"] = ["belief_id", "supersedes", "subject", "attribute", "value", "source"],
        ["derive"] = ["belief_id", "subject", "attribute", "value", "premises", "rule"],
        ["retract"] = ["source", "effective_from", "reason"],
        ["action"] = ["action_id", "action", "actor", "relied_on"],
    };

    /// <summary>Read key file bytes stripping trailing CR and LF bytes.</summary>
    public static byte[] ReadKeyFile(string path)
    {
        byte[] b = File.ReadAllBytes(path);
        int n = b.Length;
        while (n > 0 && (b[n - 1] == (byte)'\n' || b[n - 1] == (byte)'\r')) n--;
        return b[..n];
    }

    /// <summary>Verify a bundle directory on disk.</summary>
    public static VerificationReport Verify(string directory, byte[]? ed25519PublicKey = null, byte[]? legacyHmacKey = null) =>
        Verify(BundleFiles.FromDirectory(directory), ed25519PublicKey, legacyHmacKey);

    /// <summary>Verify a bundle supplied via <see cref="BundleFiles"/>.</summary>
    public static VerificationReport Verify(BundleFiles files, byte[]? ed25519PublicKey = null, byte[]? legacyHmacKey = null)
    {
        var v = new VerificationReport();
        byte[]? manifestBytes = files.Read("manifest.json");
        byte[]? eventsBytes = files.Read("events.jsonl");
        if (manifestBytes is null || eventsBytes is null)
        {
            v.Add("bundle", false, $"cannot read bundle: {(manifestBytes is null ? "manifest.json" : "events.jsonl")} is missing", DivergenceKind.Malformed);
            return v;
        }
        JValue manifestVal;
        try { manifestVal = JsonText.Parse(manifestBytes); }
        catch (Exception ex) when (ex is KeyledgeFormatException or DecoderFallbackException)
        {
            v.Add("bundle", false, $"cannot read manifest.json: {ex.Message}", DivergenceKind.Malformed);
            return v;
        }
        if (manifestVal is not JObject manifest) { v.Add("manifest", false, "manifest is not a JSON object", DivergenceKind.Malformed); return v; }
        v.Manifest = manifest;
        v.Schema = manifest.GetString("schema");
        try
        {
            if (v.Schema == WireConstants.BundleSchemaV1) RunKeyledge(files, manifest, eventsBytes, ed25519PublicKey, v);
            else if (v.Schema is WireConstants.LegacyBundleSchemaV1 or WireConstants.LegacyBundleSchemaV2) RunLegacy(files, manifest, eventsBytes, legacyHmacKey, v);
            else v.Add("manifest schema", false, $"unknown schema '{v.Schema ?? "(absent)"}'; expected keyledge-bundle/1 or notary-bundle/1..2", DivergenceKind.ManifestMismatch);
        }
        catch (KeyledgeCustodyViolationException ex) { v.Add("custody", false, ex.Message, DivergenceKind.CustodyViolation); }
        catch (Exception ex) when (ex is KeyledgeFormatException or KeyledgeCanonicalizationException or FormatException or InvalidCastException or ArgumentException or IOException)
        {
            v.Add("bundle", false, $"malformed bundle content: {ex.Message}", DivergenceKind.Malformed);
        }
        return v;
    }

    private static void RunKeyledge(BundleFiles files, JObject manifest, byte[] eventsBytes, byte[]? pinnedPubKey, VerificationReport v)
    {
        if (manifest["files"] is not JObject filesObj || manifest["receipts"] is not JArray receiptsArr || manifest["signatures"] is not JArray sigsArr)
        {
            v.Add("manifest", false, "keyledge-bundle/1 manifest requires 'files', 'receipts', and 'signatures'", DivergenceKind.Malformed);
            return;
        }
        var events = WalkKeyledgeChain(eventsBytes, v);
        v.Add("manifest schema", true, WireConstants.BundleSchemaV1, DivergenceKind.None);
        var receiptObjs = receiptsArr.Items.OfType<JObject>().ToList();
        var fpObjs = manifest["field_proofs"] is JArray fpa ? fpa.Items.OfType<JObject>().ToList() : [];
        var allPaths = filesObj.Members.Select(m => m.Key)
            .Concat(receiptObjs.Select(r => r.GetString("file") ?? ""))
            .Concat(fpObjs.Select(f => f.GetString("file") ?? ""));
        var unsafePaths = allPaths.Where(p => !BundleFiles.IsSafePath(p)).Distinct(StringComparer.Ordinal).Order(CodePointComparer.Instance).ToList();
        if (unsafePaths.Count > 0) v.Add("manifest paths", false, $"unsafe path(s): [{string.Join(", ", unsafePaths)}]", DivergenceKind.UnsafePath);
        foreach (var (name, digest) in filesObj.Members.OrderBy(m => m.Key, CodePointComparer.Instance))
        {
            if (unsafePaths.Contains(name)) continue;
            string listed = (digest as JString)?.Value ?? "(not a string)";
            byte[]? b = files.Read(name);
            string actual = b is null ? "missing" : CanonicalJson.Sha256Hex(b);
            v.Add($"file {name}", actual == listed, actual == listed ? "matches manifest" : $"sha256 {Short(actual, 12)}... differs from {Short(listed, 12)}...", DivergenceKind.FileHashMismatch);
        }
        CheckKeyledgeReceiptNames(receiptObjs, v);
        if (events is null) return;
        v.Events = events;
        bool timesOk = manifest.GetString("first_tx_time") == events[0].TxTime && manifest.GetString("last_tx_time") == events[^1].TxTime;
        v.Add("manifest times", timesOk, $"tx_time {events[0].TxTime} .. {events[^1].TxTime}", DivergenceKind.ManifestMismatch);
        var (pv, pt) = Replay.FinalPoint(events);
        var fs = manifest["final_state"] as JObject;
        string? fsV = fs?.GetString("valid"), fsT = fs?.GetString("tx");
        v.Add("final state point", fsV == pv && fsT == pt, $"final_state ({fsV}, {fsT}) vs expected ({pv}, {pt})", DivergenceKind.ManifestMismatch);
        v.Add("manifest counts", manifest.GetInt64("event_count") == events.Count, $"{events.Count} events", DivergenceKind.ManifestMismatch);
        v.Add("head hash", manifest.GetString("head_hash") == events[^1].RawHash, "head hash re-derived", DivergenceKind.ManifestMismatch, events.Count - 1);
        string root = MerkleTree.Root(events.Select(e => e.RawHash));
        v.Add("merkle root", manifest.GetString("merkle_root") == root, $"recomputed {Short(root, 16)}...", DivergenceKind.MerkleMismatch);
        if (fsV is null || fsT is null || !WireValidators.IsCanonicalTime(fsV) || !WireValidators.IsCanonicalTime(fsT))
            v.Add("replay", false, "manifest.final_state requires canonical valid and tx times", DivergenceKind.ReplayMismatch);
        else
        {
            var state = Replay.AsOf(events, fsV, fsT);
            bool digestOk = state.Digest == fs!.GetString("digest") && (manifest.GetString("final_state_digest") is null || manifest.GetString("final_state_digest") == state.Digest);
            v.Add("replay", digestOk, $"replayed {Short(state.Digest, 16)}...", DivergenceKind.ReplayMismatch);
        }
        var expectedReceipts = events.Where(e => e.Kind == "retract").Select(e => ("retract", e.SourceId!))
            .Concat(events.Where(e => e.Kind == "crypto_shred").Select(e => ("crypto_shred", e.Payload.GetString("dek_key_id")!)))
            .Distinct().OrderBy(x => x.Item1, CodePointComparer.Instance).ThenBy(x => x.Item2, CodePointComparer.Instance).ToList();
        var listedReceipts = receiptObjs.Select(r => (r.GetString("kind") ?? "", r.GetString("target") ?? ""))
            .OrderBy(x => x.Item1, CodePointComparer.Instance).ThenBy(x => x.Item2, CodePointComparer.Instance).ToList();
        v.Add("receipt coverage", expectedReceipts.SequenceEqual(listedReceipts), $"{listedReceipts.Count} of {expectedReceipts.Count} receipts covered", DivergenceKind.ReceiptCoverage);
        foreach (var rec in receiptObjs)
        {
            string file = rec.GetString("file") ?? "", kind = rec.GetString("kind") ?? "", target = rec.GetString("target") ?? "";
            if (unsafePaths.Contains(file)) continue;
            byte[]? b = files.Read(file);
            if (b is null) { v.Add($"receipt {file}", false, "listed in manifest but missing", DivergenceKind.ReceiptCoverage); continue; }
            v.Add(ReceiptVerifier.VerifyKeyledgeReceipt(events, b, kind, target, rec.GetString("receipt_hash"), $"receipt {file}"));
        }
        VerifyFieldProofs(files, events, fpObjs, unsafePaths, v);
        VerifyKeyledgeSignatures(manifest, sigsArr, root, pinnedPubKey, v);
        if (filesObj.ContainsKey("migration_attest.json") && !unsafePaths.Contains("migration_attest.json"))
        {
            byte[]? mab = files.Read("migration_attest.json");
            if (mab is null) v.Add("migration_attest", false, "listed in manifest.files but missing", DivergenceKind.Malformed);
            else
            {
                var maRep = MigrationAttestVerifier.Verify(mab, pinnedPubKey);
                foreach (var c in maRep.Checks) v.Add(c);
            }
        }
    }

    private static void CheckKeyledgeReceiptNames(List<JObject> receipts, VerificationReport v)
    {
        var dup = receipts.GroupBy(r => r.GetString("file") ?? "", StringComparer.Ordinal).Where(g => g.Count() > 1).Select(g => g.Key).ToArray();
        if (dup.Length > 0) { v.Add("receipt names", false, $"duplicate receipt path(s): [{string.Join(", ", dup)}]", DivergenceKind.ReceiptCoverage); return; }
        foreach (var r in receipts)
        {
            string file = r.GetString("file") ?? "", kind = r.GetString("kind") ?? "", target = r.GetString("target") ?? "";
            string expected = WireValidators.ReceiptFileName(kind == "crypto_shred" ? "shred-" + target : target);
            if (file != expected) { v.Add("receipt names", false, $"receipt '{file}' does not match canonical name '{expected}'", DivergenceKind.ReceiptCoverage); return; }
        }
        v.Add("receipt names", true, $"{receipts.Count} receipt name(s) unique and canonical", DivergenceKind.None);
    }

    private static void VerifyFieldProofs(BundleFiles files, List<VerifiedEvent> events, List<JObject> fpObjs, List<string> unsafePaths, VerificationReport v)
    {
        var evById = new Dictionary<string, VerifiedEvent>(StringComparer.Ordinal);
        foreach (var e in events)
        {
            string? id = e.BeliefId ?? e.ActionId;
            if (id is not null) evById[id] = e;
        }
        foreach (var fp in fpObjs)
        {
            string file = fp.GetString("file") ?? "", eventId = fp.GetString("event_id") ?? "";
            if (unsafePaths.Contains(file)) continue;
            byte[]? b = files.Read(file);
            if (b is null) { v.Add($"field-proof {file}", false, "listed in manifest but missing", DivergenceKind.FieldProofInvalid); continue; }
            if (fp.GetString("sha256") is string listedSha && CanonicalJson.Sha256Hex(b) != listedSha) { v.Add($"field-proof {file}", false, "sha256 differs from manifest", DivergenceKind.FileHashMismatch); continue; }
            if (JsonText.Parse(b) is not JObject doc) { v.Add($"field-proof {file}", false, "not a JSON object", DivergenceKind.FieldProofInvalid); continue; }
            if (!evById.TryGetValue(eventId, out var ev)) { v.Add($"field-proof {file}", false, $"unknown event_id '{eventId}'", DivergenceKind.FieldProofInvalid); continue; }
            string? expectedRoot = ev.Payload.GetString("field_merkle_root");
            bool ok = expectedRoot is not null
                && doc.GetString("event_id") == eventId
                && doc.GetInt64("event_seq") == ev.Seq
                && doc.GetString("event_hash") == ev.StoredHash
                && MerkleTree.VerifyFieldProof(doc, expectedRoot);
            v.Add($"field-proof {file}", ok, ok ? $"selective field proof verified for '{eventId}'" : $"field proof invalid for '{eventId}'", DivergenceKind.FieldProofInvalid, ev.Seq);
        }
    }

    private static void VerifyKeyledgeSignatures(JObject manifest, JArray sigsArr, string merkleRoot, byte[]? pinnedPubKey, VerificationReport v)
    {
        byte[] canonBody = CanonicalJson.Serialize(manifest.Without("signatures"));
        byte[] signInput = new byte[BundleSignDomain.Length + canonBody.Length];
        BundleSignDomain.CopyTo(signInput, 0);
        canonBody.CopyTo(signInput, BundleSignDomain.Length);
        int edCount = 0;
        foreach (var item in sigsArr.Items)
        {
            if (item is not JObject s) { v.Add("signature", false, "signature entry must be object", DivergenceKind.SignatureInvalid); return; }
            string? scheme = s.GetString("scheme");
            if (scheme == "Ed25519")
            {
                edCount++;
                byte[] pub, sig;
                try { pub = Convert.FromBase64String(s.GetString("public_key_b64") ?? ""); sig = Convert.FromBase64String(s.GetString("signature_b64") ?? ""); }
                catch (FormatException) { v.Add("signature", false, "invalid base64 in Ed25519 signature", DivergenceKind.SignatureInvalid); return; }
                if (pinnedPubKey is not null && !CryptographicOperations.FixedTimeEquals(pub, pinnedPubKey))
                {
                    v.Add("signature", false, "Ed25519 public key does not match pinned verifier key", DivergenceKind.SignatureInvalid);
                    return;
                }
                if (!Ed25519.Verify(pub, signInput, sig))
                {
                    v.Add("signature", false, $"Ed25519 signature INVALID for key '{s.GetString("key_id")}'", DivergenceKind.SignatureInvalid);
                    return;
                }
            }
            else if (scheme == "RFC3161-TSA")
            {
                bool tsaOk = s.GetString("merkle_root_imprint") == merkleRoot
                    && !string.IsNullOrEmpty(s.GetString("tsa_url"))
                    && WireValidators.IsCanonicalTime(s.GetString("gen_time"))
                    && TryValidBase64(s.GetString("tst_token_b64"));
                v.Add("tsa anchor", tsaOk, tsaOk ? $"RFC3161-TSA anchor bound to merkle_root {Short(merkleRoot, 16)}..." : "invalid RFC3161-TSA anchor metadata", DivergenceKind.SignatureInvalid);
            }
            else { v.Add("signature", false, $"unsupported signature scheme '{scheme}'", DivergenceKind.SignatureInvalid); return; }
        }
        if (edCount == 0) v.Add("signature", false, "keyledge-bundle/1 requires at least one Ed25519 signature", DivergenceKind.SignatureInvalid);
        else v.Add("signature", true, $"Ed25519 signature verified ({edCount} valid{(pinnedPubKey is not null ? ", pinned key matched" : "")})", DivergenceKind.None);
    }

    private static List<VerifiedEvent>? WalkKeyledgeChain(byte[] bytes, VerificationReport v)
    {
        var lines = SplitLfLines(bytes, v);
        if (lines is null) return null;
        var present = new HashSet<long>(lines.Select(l => l.Value is JObject o && o.GetInt64("seq") is long s ? s : -1));
        var events = new List<VerifiedEvent>(lines.Count);
        var beliefs = new HashSet<string>(StringComparer.Ordinal);
        var actions = new HashSet<string>(StringComparer.Ordinal);
        var derived = new HashSet<string>(StringComparer.Ordinal);
        var sources = new HashSet<string>(StringComparer.Ordinal);
        var releases = new HashSet<string>(StringComparer.Ordinal);
        string prev = WireConstants.GenesisHash, lastTime = "";
        for (int pos = 0; pos < lines.Count; pos++)
        {
            var (val, line, raw) = lines[pos];
            bool Fail(string d, DivergenceKind k) => v.Add("chain", false, d, k, pos, line);
            if (val is not JObject obj) { Fail($"line {line}: event must be JSON object", DivergenceKind.Malformed); return null; }
            long? seq = obj.GetInt64("seq");
            if (seq != pos)
            {
                if (seq is not null && seq < pos) Fail($"line {line}: expected seq {pos}, found duplicate seq {seq}", DivergenceKind.DuplicatedEvent);
                else if (present.Contains(pos)) Fail($"line {line}: expected seq {pos}, found seq {seq}; events reordered", DivergenceKind.ReorderedEvent);
                else if (seq is null) Fail($"line {line}: missing integer seq", DivergenceKind.Malformed);
                else Fail($"line {line}: expected seq {pos}, found seq {seq}; event deleted", DivergenceKind.DeletedEvent);
                return null;
            }
            var extra = obj.Members.Select(m => m.Key).Where(k => !KeyledgeTopFields.Contains(k)).ToArray();
            if (extra.Length > 0) { Fail($"seq {pos}: unhashed top-level field(s) [{string.Join(", ", extra)}]", DivergenceKind.UnhashedField); return null; }
            string? prevHash = obj.GetString("prev_hash"), storedHash = obj.GetString("hash");
            if (prevHash != prev) { Fail($"seq {pos}: prev_hash link broken", DivergenceKind.BrokenLink); return null; }
            if (!WireValidators.IsPrefixedHex(storedHash, "sha256:")) { Fail($"seq {pos}: hash must be sha256:<64hex>", DivergenceKind.Malformed); return null; }
            var body = obj.Without("prev_hash").Without("hash");
            string recomputed;
            try { recomputed = CanonicalJson.ChainHash(prev, body); }
            catch (KeyledgeCanonicalizationException ex) { Fail($"seq {pos}: cannot canonicalize ({ex.Message})", DivergenceKind.Malformed); return null; }
            if (recomputed != storedHash![7..]) { Fail($"seq {pos}: stored hash mismatch; event modified", DivergenceKind.ModifiedEvent); return null; }
            if (!raw.AsSpan().SequenceEqual(CanonicalJson.Serialize(obj))) { Fail($"seq {pos}: line {line} is not canonical JSON", DivergenceKind.NonCanonicalLine); return null; }
            try { WireValidators.ValidateEnvelope(obj); }
            catch (KeyledgeCustodyViolationException ex) { Fail($"seq {pos}: {ex.Message}", DivergenceKind.CustodyViolation); return null; }
            catch (KeyledgeFormatException ex) { Fail($"seq {pos}: {ex.Message}", DivergenceKind.Malformed); return null; }
            string txTime = obj.GetString("tx_time")!, validTime = obj.GetString("valid_time")!, kind = obj.GetString("kind")!;
            if (string.CompareOrdinal(txTime, lastTime) < 0) { Fail($"seq {pos}: tx_time regression {txTime} < {lastTime}", DivergenceKind.TimeRegression); return null; }
            var ev = new VerifiedEvent(true, pos, txTime, validTime, kind, (JObject)obj["payload"]!, prevHash!, recomputed, storedHash, line, obj);
            var refs = kind == "supersede" ? [ev.Payload.GetString("supersedes")!]
                : kind == "derive" ? ev.PremiseBranches().SelectMany(g => g).ToArray()
                : ev.Ids("relied_on").ToArray();
            var missing = refs.Where(r => !beliefs.Contains(r)).ToArray();
            string? newId = ev.BeliefId ?? ev.ActionId;
            if (missing.Length > 0 || (newId is not null && (beliefs.Contains(newId) || actions.Contains(newId))))
            {
                Fail($"seq {pos}: unknown references [{string.Join(", ", missing)}] or reused id '{newId}'", DivergenceKind.BadReference);
                return null;
            }
            if (kind == "supersede" && derived.Contains(refs[0])) { Fail($"seq {pos}: supersede targets derived belief '{refs[0]}'", DivergenceKind.BadReference); return null; }
            if (kind == "retract" && !sources.Contains(ev.SourceId!) && !releases.Contains(ev.SourceId!)) { Fail($"seq {pos}: retract of unknown source/release '{ev.SourceId}'", DivergenceKind.BadReference); return null; }
            if (kind == "release_attest" && !releases.Add(ev.ReleaseId!)) { Fail($"seq {pos}: duplicate release_id '{ev.ReleaseId}'", DivergenceKind.BadReference); return null; }
            if (kind == "action") actions.Add(newId!);
            else if (newId is not null) { beliefs.Add(newId); if (kind == "derive") derived.Add(newId); }
            if (kind is "assert" or "supersede") sources.Add(ev.SourceId!);
            prev = recomputed;
            lastTime = txTime;
            events.Add(ev);
        }
        v.Add("chain", true, $"{events.Count} events; every hash, custody invariant, and reference re-derived", DivergenceKind.None);
        return events;
    }

    private static void RunLegacy(BundleFiles files, JObject manifest, byte[] eventsBytes, byte[]? hmacKey, VerificationReport v)
    {
        if (manifest["files"] is not JObject filesObj || manifest["receipts"] is not JArray receiptsArr || !receiptsArr.Items.All(r => r is JObject ro && ro["source"] is JString && ro["file"] is JString && ro["receipt_hash"] is JString))
        {
            v.Add("manifest", false, "legacy manifest requires 'files' object and valid 'receipts' array", DivergenceKind.Malformed);
            return;
        }
        if (manifest["signature"] is JValue sv && !(sv is JObject so && so["scheme"] is JString && so["key_id"] is JString && so["tag"] is JString))
        {
            v.Add("manifest", false, "legacy manifest signature needs scheme, key_id and tag", DivergenceKind.Malformed);
            return;
        }
        string schema = manifest.GetString("schema")!;
        var events = WalkLegacyChain(eventsBytes, v);
        v.Add("manifest schema", true, schema, DivergenceKind.None);
        var receiptObjs = receiptsArr.Items.Cast<JObject>().ToList();
        var fileEntries = filesObj.Members.OrderBy(m => m.Key, CodePointComparer.Instance).ToList();
        var unsafePaths = fileEntries.Select(f => f.Key).Concat(receiptObjs.Select(r => r.GetString("file")!))
            .Where(p => !BundleFiles.IsSafePath(p)).Distinct(StringComparer.Ordinal).Order(CodePointComparer.Instance).ToList();
        if (unsafePaths.Count > 0) v.Add("manifest paths", false, $"paths that could leave the bundle: [{string.Join(", ", unsafePaths)}]; not read", DivergenceKind.UnsafePath);
        foreach (var (name, digest) in fileEntries)
        {
            if (unsafePaths.Contains(name)) continue;
            string listed = (digest as JString)?.Value ?? "(not a string)";
            byte[]? b = files.Read(name);
            string actual = b is null ? "missing" : CanonicalJson.Sha256Hex(b);
            v.Add($"file {name}", actual == listed, actual == listed ? "matches manifest" : $"sha256 {Short(actual, 12)}... differs from manifest {Short(listed, 12)}...", DivergenceKind.FileHashMismatch);
        }
        if (schema == WireConstants.LegacyBundleSchemaV2) CheckLegacyReceiptNames(receiptObjs, schema, v);
        if (events is null) return;
        v.Events = events;
        var fs = manifest["final_state"] as JObject;
        string? fsV = fs?.GetString("valid"), fsT = fs?.GetString("tx");
        v.Add("manifest times", manifest.GetString("first_tx_time") == events[0].TxTime && manifest.GetString("last_tx_time") == events[^1].TxTime, $"chain {events[0].TxTime} .. {events[^1].TxTime}", DivergenceKind.ManifestMismatch);
        var (pv, pt) = Replay.FinalPoint(events);
        v.Add("final state point", fsV == pv && fsT == pt, $"manifest ({fsV}, {fsT}) vs rule ({pv}, {pt})", DivergenceKind.ManifestMismatch);
        v.Add("manifest counts", manifest.GetInt64("event_count") == events.Count, $"{events.Count} events", DivergenceKind.ManifestMismatch);
        v.Add("head hash", manifest.GetString("head_hash") == events[^1].RawHash, "head hash re-derived", DivergenceKind.ManifestMismatch, events.Count - 1);
        string root = MerkleTree.Root(events.Select(e => e.RawHash));
        v.Add("merkle root", manifest.GetString("merkle_root") == root, $"recomputed {Short(root, 16)}...", DivergenceKind.MerkleMismatch);
        if (fsV is null || fsT is null || !WireValidators.IsCanonicalTime(fsV) || !WireValidators.IsCanonicalTime(fsT))
            v.Add("replay", false, "cannot replay final state", DivergenceKind.ReplayMismatch);
        else
        {
            var state = Replay.AsOf(events, fsV, fsT);
            v.Add("replay", state.Digest == fs!.GetString("digest"), $"replays to {Short(state.Digest, 16)}...", DivergenceKind.ReplayMismatch);
        }
        var retracted = events.Where(e => e.Kind == "retract").Select(e => e.SourceId!).Distinct(StringComparer.Ordinal).Order(CodePointComparer.Instance).ToList();
        var listedSources = receiptObjs.Select(r => r.GetString("source")!).Order(CodePointComparer.Instance).ToList();
        v.Add("receipt coverage", retracted.SequenceEqual(listedSources, StringComparer.Ordinal), $"retracted [{string.Join(", ", retracted)}]", DivergenceKind.ReceiptCoverage);
        foreach (var rec in receiptObjs)
        {
            string file = rec.GetString("file")!;
            if (unsafePaths.Contains(file)) continue;
            byte[]? b = files.Read(file);
            if (b is null) { v.Add($"receipt {file}", false, "listed in manifest but missing", DivergenceKind.ReceiptCoverage); continue; }
            v.Add(ReceiptVerifier.VerifyLegacyReceipt(events, b, rec.GetString("receipt_hash"), $"receipt {file}"));
        }
        if (manifest["signature"] is not JObject sig) v.Add("signature", true, "unsigned legacy bundle", DivergenceKind.None);
        else if (hmacKey is not null && hmacKey.Length < 16) v.Add("signature", false, "HMAC key must be at least 16 bytes", DivergenceKind.SignatureInvalid);
        else if (hmacKey is null) v.Add("signature", true, $"{sig.GetString("scheme")} tag present (not checked: no key supplied)", DivergenceKind.None);
        else
        {
            byte[] body = CanonicalJson.Serialize(manifest.Without("signature"));
            byte[] tag = Encoding.ASCII.GetBytes(Convert.ToHexStringLower(HMACSHA256.HashData(hmacKey, body)));
            byte[] claimed = Encoding.UTF8.GetBytes(sig.GetString("tag")!);
            bool ok = sig.GetString("scheme") == "HMAC-SHA256" && CryptographicOperations.FixedTimeEquals(tag, claimed);
            v.Add("signature", ok, ok ? "HMAC-SHA256 tag valid" : "HMAC-SHA256 tag INVALID", DivergenceKind.SignatureInvalid);
        }
        if (schema == WireConstants.LegacyBundleSchemaV1) CheckLegacyReceiptNames(receiptObjs, schema, v);
    }

    private static void CheckLegacyReceiptNames(List<JObject> entries, string schema, VerificationReport v)
    {
        var shared = entries.GroupBy(e => e.GetString("file")!, StringComparer.Ordinal).Where(g => g.Count() > 1).Select(g => g.Key).ToArray();
        if (shared.Length > 0) { v.Add("receipt names", false, $"shared receipt path(s): [{string.Join(", ", shared)}]", DivergenceKind.ReceiptCoverage); return; }
        if (schema == WireConstants.LegacyBundleSchemaV2)
        {
            foreach (var e in entries)
            {
                string file = e.GetString("file")!, src = e.GetString("source")!, expected = WireValidators.ReceiptFileName(src);
                if (file != expected) { v.Add("receipt names", false, $"{file} != {expected}", DivergenceKind.ReceiptCoverage); return; }
            }
        }
        v.Add("receipt names", true, $"{entries.Count} receipt name(s) valid", DivergenceKind.None);
    }

    private static List<VerifiedEvent>? WalkLegacyChain(byte[] bytes, VerificationReport v)
    {
        var lines = SplitLfLines(bytes, v);
        if (lines is null) return null;
        var present = new HashSet<long>(lines.Select(l => l.Value is JObject o && o.GetInt64("tx") is long t ? t : -1));
        var events = new List<VerifiedEvent>(lines.Count);
        var beliefs = new HashSet<string>(StringComparer.Ordinal);
        var actions = new HashSet<string>(StringComparer.Ordinal);
        var derived = new HashSet<string>(StringComparer.Ordinal);
        var sources = new HashSet<string>(StringComparer.Ordinal);
        string prev = WireConstants.GenesisHash, lastTime = "";
        for (int pos = 0; pos < lines.Count; pos++)
        {
            var (val, line, raw) = lines[pos];
            bool Fail(string d, DivergenceKind k) => v.Add("chain", false, d, k, pos, line);
            if (val is not JObject obj) { Fail($"line {line}: event must be object", DivergenceKind.Malformed); return null; }
            long? tx = obj.GetInt64("tx");
            if (tx != pos)
            {
                if (tx is not null && tx < pos) Fail($"line {line}: duplicate tx {tx}", DivergenceKind.DuplicatedEvent);
                else if (present.Contains(pos)) Fail($"line {line}: expected tx {pos}, found tx {tx}; reordered", DivergenceKind.ReorderedEvent);
                else if (tx is null) Fail($"line {line}: missing integer tx", DivergenceKind.Malformed);
                else Fail($"line {line}: expected tx {pos}, found tx {tx}; deleted", DivergenceKind.DeletedEvent);
                return null;
            }
            if (LegacyTopFields.Any(f => !obj.ContainsKey(f)) || obj["payload"] is not JObject payload) { Fail($"tx {pos}: missing required top-level fields", DivergenceKind.Malformed); return null; }
            string? txTime = obj.GetString("tx_time"), validTime = obj.GetString("valid_time"), kind = obj.GetString("kind"), prevHash = obj.GetString("prev_hash"), hash = obj.GetString("hash");
            if (txTime is null || validTime is null || kind is null || prevHash is null || hash is null) { Fail($"tx {pos}: non-string header field", DivergenceKind.Malformed); return null; }
            if (prevHash != prev) { Fail($"tx {pos}: prev_hash mismatch", DivergenceKind.BrokenLink); return null; }
            var body = new JObject([new("tx", JNumber.Of(pos)), new("tx_time", new JString(txTime)), new("valid_time", new JString(validTime)), new("kind", new JString(kind)), new("payload", payload)]);
            string recomputed;
            try { recomputed = CanonicalJson.ChainHash(prev, body); }
            catch (KeyledgeCanonicalizationException ex) { Fail($"tx {pos}: cannot canonicalize ({ex.Message})", DivergenceKind.Malformed); return null; }
            if (recomputed != hash) { Fail($"tx {pos}: stored hash mismatch; modified", DivergenceKind.ModifiedEvent); return null; }
            var extra = obj.Members.Select(m => m.Key).Where(k => !LegacyTopFields.Contains(k)).ToArray();
            if (extra.Length > 0) { Fail($"tx {pos}: unhashed field(s) [{string.Join(", ", extra)}]", DivergenceKind.UnhashedField); return null; }
            if (!raw.AsSpan().SequenceEqual(CanonicalJson.Serialize(obj))) { Fail($"tx {pos}: non-canonical line", DivergenceKind.NonCanonicalLine); return null; }
            if (!WireValidators.IsCanonicalTime(txTime) || !WireValidators.IsCanonicalTime(validTime) || !LegacyPayloadFields.TryGetValue(kind, out var reqFields) || reqFields.Any(f => !payload.ContainsKey(f)) || payload.Members.Any(m => !reqFields.Contains(m.Key)))
            { Fail($"tx {pos}: malformed times or payload shape", DivergenceKind.Malformed); return null; }
            if (kind == "retract" && payload["effective_from"] is not JNull && !WireValidators.IsCanonicalTime(payload.GetString("effective_from"))) { Fail($"tx {pos}: invalid effective_from", DivergenceKind.Malformed); return null; }
            if (string.CompareOrdinal(txTime, lastTime) < 0) { Fail($"tx {pos}: tx_time regression", DivergenceKind.TimeRegression); return null; }
            var ev = new VerifiedEvent(false, pos, txTime, validTime, kind, payload, prevHash, recomputed, hash, line, obj);
            var refs = kind == "supersede" ? [payload.GetString("supersedes")!] : ev.Ids("premises").Concat(ev.Ids("relied_on")).ToArray();
            string? newId = ev.BeliefId ?? ev.ActionId;
            if (refs.Any(r => !beliefs.Contains(r)) || (newId is not null && (beliefs.Contains(newId) || actions.Contains(newId)))) { Fail($"tx {pos}: bad reference or reused id", DivergenceKind.BadReference); return null; }
            if (kind == "supersede" && derived.Contains(refs[0])) { Fail($"tx {pos}: supersede targets derived belief", DivergenceKind.BadReference); return null; }
            if (kind == "retract" && !sources.Contains(ev.SourceId!)) { Fail($"tx {pos}: retract of unknown source", DivergenceKind.BadReference); return null; }
            if (kind == "action") actions.Add(newId!);
            else if (newId is not null) { beliefs.Add(newId); if (kind == "derive") derived.Add(newId); }
            if (kind is "assert" or "supersede") sources.Add(ev.SourceId!);
            prev = recomputed;
            lastTime = txTime;
            events.Add(ev);
        }
        v.Add("chain", true, $"{events.Count} legacy events; every hash, link, position and reference re-derived", DivergenceKind.None);
        return events;
    }

    private static List<(JValue Value, int Line, byte[] Raw)>? SplitLfLines(byte[] bytes, VerificationReport v)
    {
        var lines = new List<(JValue, int, byte[])>();
        int start = 0, physical = 0;
        for (int i = 0; i <= bytes.Length; i++)
        {
            if (i < bytes.Length && bytes[i] != (byte)'\n') continue;
            physical++;
            var span = bytes.AsSpan(start, i - start);
            start = i + 1;
            if (span.TrimStart(" \t\r"u8).IsEmpty) continue;
            try { lines.Add((JsonText.Parse(span), physical, span.ToArray())); }
            catch (KeyledgeFormatException ex) { v.Add("chain", false, $"events.jsonl line {physical}: {ex.Message}", DivergenceKind.Malformed, null, physical); return null; }
        }
        if (lines.Count == 0) { v.Add("chain", false, "events.jsonl holds no events", DivergenceKind.Malformed); return null; }
        return lines;
    }

    private static bool TryValidBase64(string? s) { if (string.IsNullOrEmpty(s)) return false; try { _ = Convert.FromBase64String(s); return true; } catch (FormatException) { return false; } }
    private static string Short(string s, int n) => s.Length <= n ? s : s[..n];
}
