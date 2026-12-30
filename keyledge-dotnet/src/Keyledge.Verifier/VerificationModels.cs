using Keyledge.Wire;

namespace Keyledge.Verifier;

/// <summary>Classification of a bundle verification divergence.</summary>
public enum DivergenceKind
{
    /// <summary>Check passed.</summary>
    None,
    /// <summary>Malformed JSON, missing required files, or invalid schema shape.</summary>
    Malformed,
    /// <summary>Event content hash mismatch.</summary>
    ModifiedEvent,
    /// <summary>Expected event sequence position missing.</summary>
    DeletedEvent,
    /// <summary>Events reordered out of sequence.</summary>
    ReorderedEvent,
    /// <summary>Duplicate event sequence position.</summary>
    DuplicatedEvent,
    /// <summary>Broken prev_hash chain link.</summary>
    BrokenLink,
    /// <summary>Transaction time moved backwards.</summary>
    TimeRegression,
    /// <summary>Reference to unknown belief/source or reused identifier.</summary>
    BadReference,
    /// <summary>Unhashed extra top-level field on an event line.</summary>
    UnhashedField,
    /// <summary>Event line bytes are not canonical JSON.</summary>
    NonCanonicalLine,
    /// <summary>File SHA-256 differs from manifest.</summary>
    FileHashMismatch,
    /// <summary>Unsafe path leaving the bundle directory.</summary>
    UnsafePath,
    /// <summary>Manifest field mismatches chain state.</summary>
    ManifestMismatch,
    /// <summary>Recomputed Merkle root differs from manifest.</summary>
    MerkleMismatch,
    /// <summary>Replayed state digest differs from manifest.</summary>
    ReplayMismatch,
    /// <summary>Receipt coverage or naming error.</summary>
    ReceiptCoverage,
    /// <summary>Receipt fails recomputation or custody invariant.</summary>
    ForgedReceipt,
    /// <summary>Field inclusion proof fails RFC 6962 verification.</summary>
    FieldProofInvalid,
    /// <summary>Ed25519 signature, TSA metadata, or legacy HMAC-SHA256 verification failed.</summary>
    SignatureInvalid,
    /// <summary>Strict v1.0 custody lock violation (e.g. deferred keyledge-cmk-vault).</summary>
    CustodyViolation,
}

/// <summary>Single verification check result.</summary>
public sealed record VerificationCheck(string Name, bool Ok, string Detail, DivergenceKind Kind, long? Tx, int? Line);

/// <summary>Unified parsed event supporting both <c>keyledge-envelope/1</c> and legacy <c>notary-bundle/1..2</c>.</summary>
public sealed class VerifiedEvent
{
    internal VerifiedEvent(bool isKeyledge, long seq, string txTime, string validTime, string kind, JObject payload, string prevHash, string rawHash, string storedHash, int line, JObject rawObject)
    {
        IsKeyledge = isKeyledge;
        Seq = seq;
        TxTime = txTime;
        ValidTime = validTime;
        Kind = kind;
        Payload = payload;
        PrevHash = prevHash;
        RawHash = rawHash;
        StoredHash = storedHash;
        Line = line;
        RawObject = rawObject;
    }

    /// <summary>True for <c>keyledge-envelope/1</c>; false for legacy <c>notary-bundle/1..2</c>.</summary>
    public bool IsKeyledge { get; }
    /// <summary>Event position (<c>seq</c> or legacy <c>tx</c>).</summary>
    public long Seq { get; }
    /// <summary>Canonical transaction time.</summary>
    public string TxTime { get; }
    /// <summary>Canonical valid time.</summary>
    public string ValidTime { get; }
    /// <summary>Event kind.</summary>
    public string Kind { get; }
    /// <summary>Event payload object.</summary>
    public JObject Payload { get; }
    /// <summary>Previous event 64-hex hash.</summary>
    public string PrevHash { get; }
    /// <summary>This event's raw 64-hex SHA-256 hash.</summary>
    public string RawHash { get; }
    /// <summary>Stored hash string (prefixed <c>sha256:</c> on keyledge-envelope/1; raw hex on legacy).</summary>
    public string StoredHash { get; }
    /// <summary>1-based physical line in <c>events.jsonl</c>.</summary>
    public int Line { get; }
    /// <summary>Original parsed JSON object.</summary>
    public JObject RawObject { get; }

    /// <summary>True for assert, supersede, or derive.</summary>
    public bool IsBelief => Kind is "assert" or "supersede" or "derive";
    /// <summary>Belief id for belief events.</summary>
    public string? BeliefId => IsBelief ? Payload.GetString("belief_id") : null;
    /// <summary>Action id for action events.</summary>
    public string? ActionId => Kind == "action" ? Payload.GetString("action_id") : null;
    /// <summary>Source id (<c>source_id</c> on keyledge; <c>source</c> on legacy).</summary>
    public string? SourceId => IsKeyledge ? Payload.GetString("source_id") : Payload.GetString("source");
    /// <summary>Release id for <c>release_attest</c> events.</summary>
    public string? ReleaseId => Kind == "release_attest" ? Payload.GetString("release_id") : null;

    /// <summary>Extract string array payload field.</summary>
    public IReadOnlyList<string> Ids(string field) =>
        Payload[field] is JArray a ? a.Items.OfType<JString>().Select(s => s.Value).ToArray() : [];

    /// <summary>All OR-of-AND premise groups for a <c>derive</c> event.</summary>
    public IEnumerable<IReadOnlyList<string>> PremiseBranches()
    {
        yield return Ids("premises");
        if (Payload["alt_premises"] is JArray alts)
            foreach (var g in alts.Items.OfType<JArray>())
                yield return g.Items.OfType<JString>().Select(s => s.Value).ToArray();
    }
}

/// <summary>Full bundle verification report.</summary>
public sealed class VerificationReport
{
    private readonly List<VerificationCheck> _checks = [];
    /// <summary>All executed checks in order.</summary>
    public IReadOnlyList<VerificationCheck> Checks => _checks;
    /// <summary>True when at least one check ran and all passed.</summary>
    public bool Ok => _checks.Count > 0 && _checks.All(c => c.Ok);
    /// <summary>First failing check, or null when <see cref="Ok"/> is true.</summary>
    public VerificationCheck? FirstDivergence => _checks.FirstOrDefault(c => !c.Ok);
    /// <summary>Bundle schema string from <c>manifest.json</c>.</summary>
    public string? Schema { get; internal set; }
    /// <summary>Parsed manifest object.</summary>
    public JObject? Manifest { get; internal set; }
    /// <summary>Verified events when the chain walk succeeded.</summary>
    public IReadOnlyList<VerifiedEvent>? Events { get; internal set; }

    internal bool Add(VerificationCheck check) { _checks.Add(check); return check.Ok; }
    internal bool Add(string name, bool ok, string detail, DivergenceKind failKind, long? tx = null, int? line = null) =>
        Add(new VerificationCheck(name, ok, detail, ok ? DivergenceKind.None : failKind, tx, line));
}
