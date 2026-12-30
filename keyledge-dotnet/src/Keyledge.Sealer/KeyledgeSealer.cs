using System.Buffers;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Keyledge.Wire;

namespace Keyledge.Sealer;

/// <summary>
/// Thin in-process content-blind sealer with bounded memory ring-buffer, asynchronous out-of-band sink flush,
/// customer WORM AES-256-GCM dual-write with DEK zeroization, and strict v1.0 custody lock.
/// </summary>
public sealed class KeyledgeSealer : IAsyncDisposable
{
    private readonly KeyledgeSealerOptions _opt;
    private readonly byte[] _blindingKey;
    private readonly JString _jSchemaUrl = new(WireConstants.EnvelopeSchemaUrl), _jSchemaV1 = new(WireConstants.EnvelopeSchemaV1);
    private readonly JString _jNsId, _jScopeTier, _jStreamId, _jTenantId;
    private readonly byte[] _bPrefix, _bMidNsPayload, _bMidSchemaSeq, _bMidStreamTenantTx;
    private readonly ArrayBufferWriter<byte> _hashBuf = new(1024);
    private readonly Lock _lock = new();
    private readonly Queue<byte[]> _ring = new();
    private readonly List<JObject> _envelopes = [];
    private readonly Dictionary<string, IReadOnlyDictionary<string, string>> _fieldCommits = new(StringComparer.Ordinal);
    private readonly CancellationTokenSource _cts = new();
    private readonly Task? _drainTask;
    private long _queuedBytes, _droppedCount, _seq;
    private string _prevHash = WireConstants.GenesisHash;

    /// <summary>Initialize a new <see cref="KeyledgeSealer"/> after validating M-1 namespace and v1.0 custody rules.</summary>
    public KeyledgeSealer(KeyledgeSealerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.BlindingKey.Length < 32) throw new ArgumentException("BlindingKey must be >= 32 bytes", nameof(options));
        if (!WireValidators.IsValidNsId(options.NsId, options.ScopeTier)) throw new KeyledgeFormatException($"invalid M-1 ns_id '{options.NsId}' for scope_tier '{options.ScopeTier}'");
        if (options.WormWriter is not null) WireValidators.ValidateWormScheme(options.WormWriter.StorageScheme);
        if (options.MaxQueueBytes < 1024) throw new ArgumentOutOfRangeException(nameof(options), "MaxQueueBytes must be >= 1024");
        _opt = options;
        _blindingKey = options.BlindingKey.ToArray();
        _jNsId = new(options.NsId); _jScopeTier = new(options.ScopeTier); _jStreamId = new(options.StreamId); _jTenantId = new(options.TenantId);
        _bPrefix = Encoding.UTF8.GetBytes("{\"$schema\":" + CanonicalJson.SerializeToString(_jSchemaUrl));
        _bMidNsPayload = Encoding.UTF8.GetBytes(",\"ns_id\":" + CanonicalJson.SerializeToString(_jNsId) + ",\"payload\":");
        _bMidSchemaSeq = Encoding.UTF8.GetBytes(",\"schema\":" + CanonicalJson.SerializeToString(_jSchemaV1) + ",\"scope_tier\":" + CanonicalJson.SerializeToString(_jScopeTier) + ",\"seq\":");
        _bMidStreamTenantTx = Encoding.UTF8.GetBytes(",\"stream_id\":" + CanonicalJson.SerializeToString(_jStreamId) + ",\"tenant_id\":" + CanonicalJson.SerializeToString(_jTenantId) + ",\"tx_time\":\"");
        if (!options.DryRun && options.Sink is not null) _drainTask = Task.Run(() => DrainLoopAsync(_cts.Token));
    }

    /// <summary>Currently buffered bytes awaiting async flush.</summary>
    public long QueuedBytes { get { lock (_lock) return _queuedBytes; } }
    /// <summary>Count of envelopes evicted from the bounded ring-buffer under backpressure.</summary>
    public long DroppedEnvelopes { get { lock (_lock) return _droppedCount; } }
    /// <summary>Snapshot of all locally sealed canonical envelopes in chain order.</summary>
    public IReadOnlyList<JObject> SealedEnvelopes { get { lock (_lock) return [.. _envelopes]; } }
    /// <summary>Field commitment map recorded for <paramref name="eventId"/>.</summary>
    public IReadOnlyDictionary<string, string>? GetFieldCommitments(string eventId) { lock (_lock) return _fieldCommits.GetValueOrDefault(eventId); }
    /// <summary>Compute a domain-separated keyed commitment using the customer blinding key.</summary>
    public string CommitField(string domain, string fieldPath, JValue value) => KeyledgeCommitment.CommitValue(_blindingKey, domain, fieldPath, value);

    /// <summary>Seal plaintext into customer WORM with AES-256-GCM and zeroize the ephemeral DEK immediately.</summary>
    public JObject SealToCustomerWorm(string objectKey, string scopeKey, ReadOnlySpan<byte> plaintextUtf8, IWormBlobWriter? wormOverride = null, IKmsDekProvider? kmsOverride = null)
    {
        var worm = wormOverride ?? _opt.WormWriter ?? throw new InvalidOperationException("No IWormBlobWriter configured");
        var kms = kmsOverride ?? _opt.KmsProvider ?? throw new InvalidOperationException("No IKmsDekProvider configured");
        WireValidators.ValidateWormScheme(worm.StorageScheme);
        var dek = kms.GenerateDataKey(scopeKey);
        byte[] nonce = RandomNumberGenerator.GetBytes(12), ciphertext = new byte[plaintextUtf8.Length], tag = new byte[16];
        try { using var aes = new AesGcm(dek.PlaintextDek, 16); aes.Encrypt(nonce, plaintextUtf8, ciphertext, tag); }
        finally { CryptographicOperations.ZeroMemory(dek.PlaintextDek); }
        string uri = worm.PutImmutableObject(objectKey, ciphertext, nonce, tag, dek.WrappedDek, dek.DekKeyId);
        byte[] combined = new byte[nonce.Length + ciphertext.Length + tag.Length];
        nonce.CopyTo(combined, 0); ciphertext.CopyTo(combined, nonce.Length); tag.CopyTo(combined, nonce.Length + ciphertext.Length);
        return new JObject([
            new("ciphertext_sha256", new JString("sha256:" + CanonicalJson.Sha256Hex(combined))),
            new("dek_key_id", new JString(dek.DekKeyId)),
            new("object_uri_commit", new JString(CommitField("worm", "object_uri", new JString(uri)))),
            new("storage_scheme", new JString(worm.StorageScheme)),
        ]);
    }

    /// <summary>Seal an <c>assert</c> belief envelope (zero plaintext on wire).</summary>
    public (JObject Envelope, BeliefHandle Handle) SealAssert(string beliefId, JValue subject, string attributeTag, JValue value, string sourceId, string? validTime = null, string? txTime = null, IReadOnlyDictionary<string, JValue>? extraFields = null, JObject? wormRef = null)
    {
        var (subC, valC, root, commits) = CommitBeliefFields(subject, attributeTag, value, extraFields);
        List<KeyValuePair<string, JValue>> m = [new("attribute_tag", new JString(attributeTag)), new("belief_id", new JString(beliefId)), new("field_merkle_root", new JString(root)), new("source_id", new JString(sourceId)), new("subject_commit", new JString(subC)), new("value_commit", new JString(valC))];
        if (wormRef is not null) { WireValidators.ValidateWormRef(wormRef); m.Add(new("worm_ref", wormRef)); }
        var env = AppendEnvelope("assert", new JObject(m), validTime, txTime, beliefId, commits);
        return (env, MakeHandle(beliefId, subC, attributeTag, valC, root, env));
    }

    /// <summary>Seal a <c>supersede</c> belief envelope replacing <paramref name="supersedesBeliefId"/>.</summary>
    public (JObject Envelope, BeliefHandle Handle) SealSupersede(string beliefId, string supersedesBeliefId, JValue subject, string attributeTag, JValue value, string sourceId, string? validTime = null, string? txTime = null, IReadOnlyDictionary<string, JValue>? extraFields = null, JObject? wormRef = null)
    {
        var (subC, valC, root, commits) = CommitBeliefFields(subject, attributeTag, value, extraFields);
        List<KeyValuePair<string, JValue>> m = [new("attribute_tag", new JString(attributeTag)), new("belief_id", new JString(beliefId)), new("field_merkle_root", new JString(root)), new("source_id", new JString(sourceId)), new("subject_commit", new JString(subC)), new("supersedes", new JString(supersedesBeliefId)), new("value_commit", new JString(valC))];
        if (wormRef is not null) { WireValidators.ValidateWormRef(wormRef); m.Add(new("worm_ref", wormRef)); }
        var env = AppendEnvelope("supersede", new JObject(m), validTime, txTime, beliefId, commits);
        return (env, MakeHandle(beliefId, subC, attributeTag, valC, root, env));
    }

    /// <summary>Seal a <c>derive</c> belief envelope with primary AND <paramref name="premises"/> and optional OR <paramref name="altPremises"/>.</summary>
    public (JObject Envelope, BeliefHandle Handle) SealDerive(string beliefId, JValue subject, string attributeTag, JValue value, IReadOnlyList<string> premises, string ruleId, string? validTime = null, string? txTime = null, IReadOnlyList<IReadOnlyList<string>>? altPremises = null, IReadOnlyDictionary<string, JValue>? extraFields = null)
    {
        var (subC, valC, root, commits) = CommitBeliefFields(subject, attributeTag, value, extraFields);
        List<KeyValuePair<string, JValue>> m = [new("attribute_tag", new JString(attributeTag)), new("belief_id", new JString(beliefId)), new("field_merkle_root", new JString(root)), new("premises", JArray.OfStrings(premises)), new("rule_id", new JString(ruleId)), new("subject_commit", new JString(subC)), new("value_commit", new JString(valC))];
        if (altPremises is { Count: > 0 }) m.Add(new("alt_premises", new JArray(altPremises.Select(g => (JValue)JArray.OfStrings(g)).ToArray())));
        var env = AppendEnvelope("derive", new JObject(m), validTime, txTime, beliefId, commits);
        return (env, MakeHandle(beliefId, subC, attributeTag, valC, root, env));
    }

    /// <summary>Seal a <c>retract</c> envelope withdrawing a data source or Side-A supplier release.</summary>
    public JObject SealRetract(string sourceId, string? effectiveFrom, string reasonCode, long epochIncrement = 1, string? validTime = null, string? txTime = null) =>
        AppendEnvelope("retract", new JObject([new("effective_from", effectiveFrom is null ? JNull.Instance : new JString(effectiveFrom)), new("epoch_increment", JNumber.Of(epochIncrement)), new("reason_code", new JString(reasonCode)), new("source_id", new JString(sourceId))]), validTime, txTime);

    /// <summary>Seal a <c>crypto_shred</c> KMS DEK destruction envelope (immutable append, zero tree mutation).</summary>
    public JObject SealCryptoShred(JValue subject, string dekKeyId, string kmsAttestationSha256, IReadOnlyList<string> affectedWormRefs, string reasonCode, JValue? authorizedByOidc = null, string? validTime = null, string? txTime = null)
    {
        List<KeyValuePair<string, JValue>> m = [new("affected_worm_refs", JArray.OfStrings(affectedWormRefs)), new("dek_key_id", new JString(dekKeyId)), new("kms_destruction_attestation_sha256", new JString(kmsAttestationSha256)), new("reason_code", new JString(reasonCode)), new("subject_commit", new JString(CommitField("subject", "id", subject)))];
        if (authorizedByOidc is not null) m.Add(new("authorized_by_oidc_commit", new JString(CommitField("oidc", "actor", authorizedByOidc))));
        return AppendEnvelope("crypto_shred", new JObject(m), validTime, txTime);
    }

    /// <summary>Seal a Side-A <c>release_attest</c> envelope with all 12 normative fields (arrays code-point sorted).</summary>
    public JObject SealReleaseAttest(string releaseId, string vendorId, string productId, string modelDigest, string promptDigest, string toolManifestSha256, string evalReportSha256, string sbomCyclonedxSha256, IEnumerable<string> processingRegions, string subprocessorManifestSha256, IEnumerable<string> invalidatesPassports, IEnumerable<string> affectedBaselineIds, string? validTime = null, string? txTime = null) =>
        AppendEnvelope("release_attest", new JObject([
            new("affected_baseline_ids", JArray.OfStrings(affectedBaselineIds.Order(CodePointComparer.Instance))), new("eval_report_sha256", new JString(evalReportSha256)),
            new("invalidates_passports", JArray.OfStrings(invalidatesPassports.Order(CodePointComparer.Instance))), new("model_digest", new JString(modelDigest)),
            new("processing_regions", JArray.OfStrings(processingRegions.Order(CodePointComparer.Instance))), new("product_id", new JString(productId)),
            new("prompt_digest", new JString(promptDigest)), new("release_id", new JString(releaseId)), new("sbom_cyclonedx_sha256", new JString(sbomCyclonedxSha256)),
            new("subprocessor_manifest_sha256", new JString(subprocessorManifestSha256)), new("tool_manifest_sha256", new JString(toolManifestSha256)), new("vendor_id", new JString(vendorId)),
        ]), validTime, txTime);

    /// <summary>Seal an <c>action</c> envelope with EpochFence telemetry, optional human approval, and selective field Merkle root.</summary>
    public JObject SealAction(string actionId, JValue actor, string actionClass, string impactTier, IReadOnlyList<string> reliedOn, EpochFenceDecision decision, IReadOnlyDictionary<string, JValue>? sensitiveFields = null, JObject? humanApproval = null, JObject? wormRef = null, bool prohibitedBoundaryHit = false, string? modelDigest = null, string? promptDigest = null, string? policyBundleSha256 = null, string? validTime = null, string? txTime = null)
    {
        var commits = new Dictionary<string, string>(StringComparer.Ordinal);
        if (sensitiveFields is not null) foreach (var kv in sensitiveFields) commits[kv.Key] = CommitField("action", kv.Key, kv.Value);
        List<KeyValuePair<string, JValue>> m = [
            new("action_class", new JString(actionClass)), new("action_id", new JString(actionId)), new("actor_commit", new JString(CommitField("actor", "id", actor))),
            new("epoch_fence", new JObject([new("fence_mode", new JString(decision.FenceModeName)), new("observed_epoch", JNumber.Of(decision.ObservedEpoch)), new("required_epoch", JNumber.Of(decision.RequiredEpoch)), new("verdict", new JString(decision.Verdict))])),
            new("impact_tier", new JString(impactTier)), new("prohibited_boundary_hit", JBool.Of(prohibitedBoundaryHit)), new("relied_on", JArray.OfStrings(reliedOn)),
        ];
        if (commits.Count > 0) m.Add(new("field_merkle_root", new JString(MerkleTree.BuildFieldTree(commits).FieldMerkleRoot)));
        if (modelDigest is not null) m.Add(new("model_digest", new JString(modelDigest)));
        if (promptDigest is not null) m.Add(new("prompt_digest", new JString(promptDigest)));
        if (policyBundleSha256 is not null) m.Add(new("policy_bundle_sha256", new JString(policyBundleSha256)));
        if (humanApproval is not null) m.Add(new("human_approval", humanApproval));
        if (wormRef is not null) { WireValidators.ValidateWormRef(wormRef); m.Add(new("worm_ref", wormRef)); }
        return AppendEnvelope("action", new JObject(m), validTime, txTime, commits.Count > 0 ? actionId : null, commits.Count > 0 ? commits : null);
    }

    /// <summary>Serialize all sealed envelopes in dry-run JSONL form for zero-PII egress inspection.</summary>
    public string DryRunInspect() { lock (_lock) return string.Concat(_envelopes.Select(e => CanonicalJson.SerializeToString(e) + "\n")); }

    /// <summary>Flush all currently buffered envelopes to the configured <see cref="ICommitmentSink"/>.</summary>
    public async ValueTask FlushAsync(CancellationToken cancellationToken = default)
    {
        if (_opt.DryRun || _opt.Sink is null) return;
        while (true) { var batch = DequeueBatch(_opt.BatchSize); if (batch.Count == 0) break; await _opt.Sink.WriteBatchAsync(batch, cancellationToken).ConfigureAwait(false); }
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        if (_drainTask is not null) { try { await _drainTask.ConfigureAwait(false); } catch (OperationCanceledException) { } }
        await FlushAsync().ConfigureAwait(false);
        CryptographicOperations.ZeroMemory(_blindingKey);
        _cts.Dispose();
    }

    private (string SubC, string ValC, string Root, Dictionary<string, string> Commits) CommitBeliefFields(JValue subject, string attr, JValue value, IReadOnlyDictionary<string, JValue>? extra)
    {
        string subC = CommitField("subject", "id", subject), valC = CommitField("value", attr, value);
        var commits = new Dictionary<string, string>(StringComparer.Ordinal) { ["subject"] = subC, ["value"] = valC };
        if (extra is not null) foreach (var kv in extra) commits[kv.Key] = CommitField("field", kv.Key, kv.Value);
        return (subC, valC, MerkleTree.BuildFieldTree(commits).FieldMerkleRoot, commits);
    }

    private BeliefHandle MakeHandle(string id, string subC, string attr, string valC, string root, JObject env) =>
        new(_opt.TenantId, _opt.ScopeTier, _opt.NsId, id, subC, attr, valC, root, env.GetInt64("seq")!.Value, env.GetString("hash")!);

    private JObject AppendEnvelope(string kind, JObject payload, string? validTime, string? txTime, string? eventId = null, IReadOnlyDictionary<string, string>? commits = null)
    {
        string vt = validTime ?? _opt.TimeProvider.GetUtcNow().ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
        string tt = txTime ?? (validTime is null ? vt : _opt.TimeProvider.GetUtcNow().ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture));
        if ((validTime is not null && !WireValidators.IsCanonicalTime(vt)) || (txTime is not null && !WireValidators.IsCanonicalTime(tt)))
            throw new KeyledgeFormatException("invalid canonical UTC timestamp");
        if (kind == "release_attest") WireValidators.ValidateReleaseAttestPayload(payload);
        byte[] payloadBytes = CanonicalJson.Serialize(payload);
        lock (_lock)
        {
            // Single-pass canonical body serialization + chain hash + spliced canonical envelope bytes (zero double-serialization)
            _hashBuf.ResetWrittenCount();
            WriteAscii(_hashBuf, _prevHash);
            int p1Start = _hashBuf.WrittenCount;
            _hashBuf.Write(_bPrefix);
            int p2Start = _hashBuf.WrittenCount;
            _hashBuf.Write(",\"kind\":\""u8); WriteAscii(_hashBuf, kind); _hashBuf.Write("\""u8);
            _hashBuf.Write(_bMidNsPayload); _hashBuf.Write(payloadBytes);
            int p3Start = _hashBuf.WrittenCount;
            _hashBuf.Write(_bMidSchemaSeq); WriteAscii(_hashBuf, _seq.ToString(CultureInfo.InvariantCulture));
            _hashBuf.Write(_bMidStreamTenantTx); WriteAscii(_hashBuf, tt);
            _hashBuf.Write("\",\"valid_time\":\""u8); WriteAscii(_hashBuf, vt); _hashBuf.Write("\"}"u8);
            int p3End = _hashBuf.WrittenCount;

            string rawHash = CanonicalJson.Sha256Hex(_hashBuf.WrittenSpan);
            string hashPrefixed = "sha256:" + rawHash;
            var env = new JObject([
                new("$schema", _jSchemaUrl), new("hash", new JString(hashPrefixed)), new("kind", new JString(kind)),
                new("ns_id", _jNsId), new("payload", payload), new("prev_hash", new JString(_prevHash)),
                new("schema", _jSchemaV1), new("scope_tier", _jScopeTier), new("seq", JNumber.Of(_seq)),
                new("stream_id", _jStreamId), new("tenant_id", _jTenantId), new("tx_time", new JString(tt)), new("valid_time", new JString(vt)),
            ]);
            if (kind is "retract" or "crypto_shred") WireValidators.ValidateEnvelope(env);
            if (!_opt.DryRun && _opt.Sink is not null)
            {
                var written = _hashBuf.WrittenSpan;
                int p1Len = p2Start - p1Start, p2Len = p3Start - p2Start, p3Len = p3End - p3Start;
                int total = p1Len + 10 + hashPrefixed.Length + p2Len + 15 + _prevHash.Length + p3Len;
                byte[] bytes = new byte[total];
                int off = 0;
                written.Slice(p1Start, p1Len).CopyTo(bytes.AsSpan(off)); off += p1Len;
                ",\"hash\":\""u8.CopyTo(bytes.AsSpan(off)); off += 9;
                Encoding.ASCII.GetBytes(hashPrefixed, bytes.AsSpan(off)); off += hashPrefixed.Length;
                bytes[off++] = (byte)'"';
                written.Slice(p2Start, p2Len).CopyTo(bytes.AsSpan(off)); off += p2Len;
                ",\"prev_hash\":\""u8.CopyTo(bytes.AsSpan(off)); off += 14;
                Encoding.ASCII.GetBytes(_prevHash, bytes.AsSpan(off)); off += _prevHash.Length;
                bytes[off++] = (byte)'"';
                written.Slice(p3Start, p3Len).CopyTo(bytes.AsSpan(off));
                while (_ring.Count > 0 && _queuedBytes + bytes.Length > _opt.MaxQueueBytes) { _queuedBytes -= _ring.Dequeue().Length; _droppedCount++; }
                if (bytes.Length <= _opt.MaxQueueBytes) { _ring.Enqueue(bytes); _queuedBytes += bytes.Length; } else _droppedCount++;
            }
            _prevHash = rawHash; _seq++; _envelopes.Add(env);
            if (eventId is not null && commits is not null) _fieldCommits[eventId] = commits;
            return env;
        }
    }
    private static void WriteAscii(ArrayBufferWriter<byte> w, string s) { var sp = w.GetSpan(s.Length); for (int i = 0; i < s.Length; i++) sp[i] = (byte)s[i]; w.Advance(s.Length); }

    private List<byte[]> DequeueBatch(int max) { lock (_lock) { var l = new List<byte[]>(Math.Min(max, _ring.Count)); while (l.Count < max && _ring.Count > 0) { byte[] b = _ring.Dequeue(); _queuedBytes -= b.Length; l.Add(b); } return l; } }
    private async Task DrainLoopAsync(CancellationToken ct) { while (!ct.IsCancellationRequested) { try { await Task.Delay(_opt.FlushInterval, ct).ConfigureAwait(false); } catch (OperationCanceledException) { break; } var b = DequeueBatch(_opt.BatchSize); if (b.Count > 0) await _opt.Sink!.WriteBatchAsync(b, CancellationToken.None).ConfigureAwait(false); } }
}
