using Keyledge.Wire;

namespace Keyledge.Verifier;

/// <summary>Deterministic bitemporal replay state (supports both <c>keyledge-bundle/1</c> and <c>notary-bundle/1..2</c>).</summary>
public sealed class ReplayState
{
    internal ReplayState(string valid, string tx, JObject stateJson, int holdingBeliefs, int totalActions, int unjustifiedActions)
    {
        Valid = valid;
        Tx = tx;
        StateJson = stateJson;
        HoldingBeliefCount = holdingBeliefs;
        ActionCount = totalActions;
        UnjustifiedActionCount = unjustifiedActions;
        Digest = CanonicalJson.Digest(stateJson);
    }

    /// <summary>Requested valid time.</summary>
    public string Valid { get; }
    /// <summary>Requested transaction time.</summary>
    public string Tx { get; }
    /// <summary>Canonical JSON state object over which <see cref="Digest"/> is computed.</summary>
    public JObject StateJson { get; }
    /// <summary>SHA-256 digest of <see cref="StateJson"/>.</summary>
    public string Digest { get; }
    /// <summary>Number of beliefs holding at <c>(Valid, Tx)</c>.</summary>
    public int HoldingBeliefCount { get; }
    /// <summary>Number of actions recorded by <c>(Valid, Tx)</c>.</summary>
    public int ActionCount { get; }
    /// <summary>Number of actions whose relied-on beliefs no longer hold.</summary>
    public int UnjustifiedActionCount { get; }
    /// <summary>Return <see cref="StateJson"/> with <c>digest</c> appended for CLI output.</summary>
    public JObject ToJsonWithDigest() => new(StateJson.Members.Append(new("digest", new JString(Digest))));
}

/// <summary>Deterministic bitemporal replay engine for Keyledge and legacy Notary bundles.</summary>
public static class Replay
{
    /// <summary>Replay holding beliefs and action justifications as of (<paramref name="valid"/>, <paramref name="tx"/>).</summary>
    public static ReplayState AsOf(IReadOnlyList<VerifiedEvent> events, string valid, string tx)
    {
        if (!WireValidators.IsCanonicalTime(valid)) throw new ArgumentException($"invalid valid time '{valid}'", nameof(valid));
        if (!WireValidators.IsCanonicalTime(tx)) throw new ArgumentException($"invalid tx time '{tx}'", nameof(tx));
        var known = events.Where(e => string.CompareOrdinal(e.TxTime, tx) <= 0).ToList();
        bool isKeyledge = events.Count > 0 && events[0].IsKeyledge;
        var snap = new Snapshot(known, valid);
        if (!isKeyledge)
        {
            var beliefs = snap.Beliefs.Values.OrderBy(e => e.BeliefId, CodePointComparer.Instance)
                .Where(e => snap.Holds(e.BeliefId!))
                .Select(e => (JValue)new JObject([
                    new("belief_id", new JString(e.BeliefId!)),
                    new("subject", e.Payload["subject"]!),
                    new("attribute", e.Payload["attribute"]!),
                    new("value", e.Payload["value"]!),
                    new("kind", new JString(e.Kind)),
                ])).ToArray();
            var actions = known.Where(e => e.Kind == "action" && string.CompareOrdinal(e.ValidTime, valid) <= 0)
                .OrderBy(e => e.ActionId, CodePointComparer.Instance)
                .Select(e =>
                {
                    var rel = e.Ids("relied_on");
                    bool ok = rel.All(snap.Holds);
                    return (Ok: ok, Json: (JValue)new JObject([
                        new("action_id", new JString(e.ActionId!)),
                        new("action", e.Payload["action"]!),
                        new("relied_on", JArray.OfStrings(rel)),
                        new("still_justified", JBool.Of(ok)),
                    ]));
                }).ToArray();
            var obj = new JObject([
                new("valid", new JString(valid)), new("tx", new JString(tx)),
                new("beliefs", new JArray(beliefs)),
                new("actions", new JArray(actions.Select(a => a.Json).ToArray())),
            ]);
            return new ReplayState(valid, tx, obj, beliefs.Length, actions.Length, actions.Count(a => !a.Ok));
        }
        else
        {
            var beliefs = snap.Beliefs.Values.OrderBy(e => e.BeliefId, CodePointComparer.Instance)
                .Where(e => snap.Holds(e.BeliefId!))
                .Select(e => (JValue)new JObject([
                    new("attribute_tag", new JString(e.Payload.GetString("attribute_tag")!)),
                    new("belief_id", new JString(e.BeliefId!)),
                    new("kind", new JString(e.Kind)),
                    new("subject_commit", new JString(e.Payload.GetString("subject_commit")!)),
                    new("value_commit", new JString(e.Payload.GetString("value_commit")!)),
                ])).ToArray();
            var actions = known.Where(e => e.Kind == "action" && string.CompareOrdinal(e.ValidTime, valid) <= 0)
                .OrderBy(e => e.ActionId, CodePointComparer.Instance)
                .Select(e =>
                {
                    var rel = e.Ids("relied_on");
                    bool ok = rel.All(snap.Holds);
                    return (Ok: ok, Json: (JValue)new JObject([
                        new("action_class", new JString(e.Payload.GetString("action_class")!)),
                        new("action_id", new JString(e.ActionId!)),
                        new("relied_on", JArray.OfStrings(rel)),
                        new("still_justified", JBool.Of(ok)),
                    ]));
                }).ToArray();
            var releases = known.Where(e => e.Kind == "release_attest" && string.CompareOrdinal(e.ValidTime, valid) <= 0)
                .OrderBy(e => e.ReleaseId, CodePointComparer.Instance)
                .Select(e => (JValue)new JObject([
                    new("model_digest", new JString(e.Payload.GetString("model_digest")!)),
                    new("product_id", new JString(e.Payload.GetString("product_id")!)),
                    new("release_id", new JString(e.ReleaseId!)),
                    new("vendor_id", new JString(e.Payload.GetString("vendor_id")!)),
                    new("withdrawn", JBool.Of(snap.Withdrawn(e.ReleaseId!))),
                ])).ToArray();
            var shredded = known.Where(e => e.Kind == "crypto_shred" && string.CompareOrdinal(e.ValidTime, valid) <= 0)
                .Select(e => e.Payload.GetString("dek_key_id")!).Distinct(StringComparer.Ordinal).Order(CodePointComparer.Instance).ToArray();
            var obj = new JObject([
                new("actions", new JArray(actions.Select(a => a.Json).ToArray())),
                new("beliefs", new JArray(beliefs)),
                new("releases", new JArray(releases)),
                new("shredded_deks", JArray.OfStrings(shredded)),
                new("tx", new JString(tx)), new("valid", new JString(valid)),
            ]);
            return new ReplayState(valid, tx, obj, beliefs.Length, actions.Length, actions.Count(a => !a.Ok));
        }
    }

    /// <summary>Compute the canonical exporter <c>final_state</c> replay point.</summary>
    public static (string Valid, string Tx) FinalPoint(IReadOnlyList<VerifiedEvent> events)
    {
        string valid = events.Select(e => e.ValidTime)
            .Concat(events.Where(e => e.Kind == "retract" && e.Payload["effective_from"] is JString)
                .Select(e => e.Payload.GetString("effective_from")!))
            .Max(StringComparer.Ordinal)!;
        return (valid, events[^1].TxTime);
    }

    internal static Dictionary<string, bool> ComputeHolds(IReadOnlyList<VerifiedEvent> events, string valid)
    {
        var snap = new Snapshot(events, valid);
        var res = new Dictionary<string, bool>(StringComparer.Ordinal);
        foreach (string id in snap.Beliefs.Keys) res[id] = snap.Holds(id);
        return res;
    }

    private sealed class Snapshot
    {
        private readonly string _valid;
        private readonly Dictionary<string, string?> _retracted = new(StringComparer.Ordinal);
        private readonly Dictionary<string, List<VerifiedEvent>> _superseders = new(StringComparer.Ordinal);
        private readonly Dictionary<string, bool> _memo = new(StringComparer.Ordinal);
        public Dictionary<string, VerifiedEvent> Beliefs { get; } = new(StringComparer.Ordinal);

        public Snapshot(IReadOnlyList<VerifiedEvent> known, string valid)
        {
            _valid = valid;
            foreach (var e in known)
            {
                if (e.IsBelief) Beliefs[e.BeliefId!] = e;
                if (e.Kind == "retract")
                {
                    string src = e.SourceId!;
                    string? eff = e.Payload.GetString("effective_from");
                    if (!_retracted.TryGetValue(src, out var cur)) _retracted[src] = eff;
                    else if (eff is null || cur is null) _retracted[src] = null;
                    else _retracted[src] = string.CompareOrdinal(eff, cur) < 0 ? eff : cur;
                }
                if (e.Kind == "supersede")
                {
                    string tgt = e.Payload.GetString("supersedes")!;
                    if (!_superseders.TryGetValue(tgt, out var list)) _superseders[tgt] = list = [];
                    list.Add(e);
                }
            }
        }

        public bool Withdrawn(string source) =>
            _retracted.TryGetValue(source, out var eff) && (eff is null || string.CompareOrdinal(eff, _valid) <= 0);

        public bool Holds(string beliefId)
        {
            if (!_memo.TryGetValue(beliefId, out bool h)) _memo[beliefId] = h = Compute(beliefId);
            return h;
        }

        private bool Compute(string beliefId)
        {
            if (!Beliefs.TryGetValue(beliefId, out var e) || string.CompareOrdinal(e.ValidTime, _valid) > 0) return false;
            if (e.Kind == "derive") return e.PremiseBranches().Any(g => g.All(Holds));
            if (Withdrawn(e.SourceId!)) return false;
            return !_superseders.TryGetValue(beliefId, out var sups)
                || !sups.Any(s => string.CompareOrdinal(s.ValidTime, _valid) <= 0 && !Withdrawn(s.SourceId!));
        }
    }
}
