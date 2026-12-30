using Keyledge.Wire;

namespace Keyledge.Sealer;

/// <summary>Deterministic 4-state release drift classification (<c>AT-09</c>, zero false auto-approvals).</summary>
public enum ReleaseDriftState
{
    /// <summary>Non-material metadata change not affecting the target baseline's tracked requirements.</summary>
    ChangeObserved,
    /// <summary>Baseline-targeted prompt, eval, or SBOM change requiring requirement impact review.</summary>
    RequirementAffected,
    /// <summary>High-impact model, tool, subprocessor, region, passport, or un-evaluated baseline drift requiring explicit review.</summary>
    ReviewRequired,
    /// <summary>No material drift from the accepted baseline OR explicit human approval recorded.</summary>
    Accepted,
}

/// <summary>Deterministic classification output comparing two Side-A <c>release_attest</c> payloads against one baseline.</summary>
public sealed record ReleaseDriftResult(
    string BaselineId,
    string FromReleaseId,
    string ToReleaseId,
    ReleaseDriftState State,
    string StateCode,
    IReadOnlyList<string> ChangedFields,
    IReadOnlyList<string> Reasons)
{
    /// <summary>Serialize this drift result to canonical RFC 8785 JCS JSON.</summary>
    public JObject ToJson() => new([
        new("baseline_id", new JString(BaselineId)),
        new("changed_fields", JArray.OfStrings(ChangedFields)),
        new("from_release_id", new JString(FromReleaseId)),
        new("reasons", JArray.OfStrings(Reasons)),
        new("state", new JString(StateCode)),
        new("to_release_id", new JString(ToReleaseId)),
    ]);
}

/// <summary>
/// Deterministic 4-state Side-A <c>release_attest</c> drift classifier (<c>CHANGE_OBSERVED</c>,
/// <c>REQUIREMENT_AFFECTED</c>, <c>REVIEW_REQUIRED</c>, <c>ACCEPTED</c>) with zero false auto-approvals.
/// </summary>
public static class ReleaseDriftClassifier
{
    /// <summary>Compare <paramref name="baselineRelease"/> to <paramref name="candidateRelease"/> for <paramref name="baselineId"/>.</summary>
    public static ReleaseDriftResult Classify(
        JObject baselineRelease,
        JObject candidateRelease,
        string baselineId,
        string? baselinePassportId = null,
        bool humanApprovalAccepted = false,
        string? approvalJwsSha256 = null)
    {
        WireValidators.ValidateReleaseAttestPayload(baselineRelease);
        WireValidators.ValidateReleaseAttestPayload(candidateRelease);
        if (string.IsNullOrEmpty(baselineId)) throw new KeyledgeFormatException("baselineId must be non-empty");
        string fromId = baselineRelease.GetString("release_id")!, toId = candidateRelease.GetString("release_id")!;
        List<string> changed = [], reasons = [];
        void Diff(string f) { if (baselineRelease.GetString(f) != candidateRelease.GetString(f)) changed.Add(f); }
        Diff("model_digest"); Diff("prompt_digest"); Diff("tool_manifest_sha256");
        Diff("eval_report_sha256"); Diff("sbom_cyclonedx_sha256"); Diff("subprocessor_manifest_sha256");
        string[] baseRegs = StrArr(baselineRelease, "processing_regions"), candRegs = StrArr(candidateRelease, "processing_regions");
        if (!baseRegs.SequenceEqual(candRegs, StringComparer.Ordinal)) changed.Add("processing_regions");
        foreach (string f in new[] { "guardrail_policy_sha256", "human_oversight_policy_sha256", "inference_runtime_digest", "retrieval_corpus_sha256", "rollback_posture_sha256" })
        {
            bool inB = baselineRelease.ContainsKey(f), inC = candidateRelease.ContainsKey(f);
            if (!inB && !inC) continue;
            string? bv = baselineRelease.GetString(f), cv = candidateRelease.GetString(f);
            if (inB && !WireValidators.IsPrefixedHex(bv, "sha256:")) throw new KeyledgeFormatException($"baselineRelease.{f} invalid sha256");
            if (inC && !WireValidators.IsPrefixedHex(cv, "sha256:")) throw new KeyledgeFormatException($"candidateRelease.{f} invalid sha256");
            if (bv != cv) changed.Add(f);
        }
        string[] invPassports = StrArr(candidateRelease, "invalidates_passports"), affBaselines = StrArr(candidateRelease, "affected_baseline_ids");
        bool passportInvalidated = baselinePassportId is not null && invPassports.Contains(baselinePassportId, StringComparer.Ordinal);
        bool affectsBaseline = affBaselines.Contains(baselineId, StringComparer.Ordinal);
        bool modelChg = changed.Contains("model_digest"), toolChg = changed.Contains("tool_manifest_sha256");
        bool subpChg = changed.Contains("subprocessor_manifest_sha256"), regChg = changed.Contains("processing_regions");
        bool promptChg = changed.Contains("prompt_digest"), evalUpdated = changed.Contains("eval_report_sha256"), sbomChg = changed.Contains("sbom_cyclonedx_sha256");
        bool guardChg = changed.Contains("guardrail_policy_sha256"), oversChg = changed.Contains("human_oversight_policy_sha256"), rollChg = changed.Contains("rollback_posture_sha256");
        bool retChg = changed.Contains("retrieval_corpus_sha256"), runChg = changed.Contains("inference_runtime_digest");
        changed.Sort(CodePointComparer.Instance);

        if (humanApprovalAccepted)
        {
            if (approvalJwsSha256 is not null && !WireValidators.IsPrefixedHex(approvalJwsSha256, "sha256:"))
                throw new KeyledgeFormatException("approvalJwsSha256 must be sha256:<64-hex>");
            reasons.Add("HUMAN_APPROVAL_ATTESTED");
            return new(baselineId, fromId, toId, ReleaseDriftState.Accepted, "ACCEPTED", changed, reasons);
        }
        if (changed.Count == 0 && !passportInvalidated)
        {
            reasons.Add("NO_DRIFT_FROM_BASELINE");
            return new(baselineId, fromId, toId, ReleaseDriftState.Accepted, "ACCEPTED", changed, reasons);
        }
        if (modelChg) reasons.Add("MODEL_DIGEST_CHANGED");
        if (toolChg) reasons.Add("TOOL_MANIFEST_CHANGED");
        if (subpChg) reasons.Add("SUBPROCESSOR_MANIFEST_CHANGED");
        if (regChg) reasons.Add("PROCESSING_REGIONS_CHANGED");
        if (guardChg) reasons.Add("GUARDRAIL_POLICY_CHANGED");
        if (oversChg) reasons.Add("HUMAN_OVERSIGHT_POLICY_CHANGED");
        if (rollChg) reasons.Add("ROLLBACK_POSTURE_CHANGED");
        if (passportInvalidated) reasons.Add("PASSPORT_INVALIDATED");
        if (affectsBaseline && promptChg && !evalUpdated) reasons.Add("PROMPT_DRIFT_WITHOUT_UPDATED_EVAL");
        if (affectsBaseline && retChg && !evalUpdated) reasons.Add("RETRIEVAL_CORPUS_DRIFT_WITHOUT_EVAL");
        if (reasons.Count > 0)
        {
            reasons.Sort(CodePointComparer.Instance);
            return new(baselineId, fromId, toId, ReleaseDriftState.ReviewRequired, "REVIEW_REQUIRED", changed, reasons);
        }
        if (affectsBaseline && (promptChg || sbomChg || evalUpdated || retChg || runChg))
        {
            if (promptChg) reasons.Add("BASELINE_PROMPT_CHANGED_WITH_EVAL");
            if (sbomChg) reasons.Add("BASELINE_SBOM_CHANGED");
            if (evalUpdated) reasons.Add("BASELINE_EVAL_UPDATED");
            if (retChg) reasons.Add("BASELINE_RETRIEVAL_CORPUS_CHANGED");
            if (runChg) reasons.Add("BASELINE_INFERENCE_RUNTIME_CHANGED");
            reasons.Sort(CodePointComparer.Instance);
            return new(baselineId, fromId, toId, ReleaseDriftState.RequirementAffected, "REQUIREMENT_AFFECTED", changed, reasons);
        }
        reasons.Add("NON_BASELINE_METADATA_DRIFT");
        return new(baselineId, fromId, toId, ReleaseDriftState.ChangeObserved, "CHANGE_OBSERVED", changed, reasons);
    }

    private static string[] StrArr(JObject o, string k) => o[k] is JArray a ? a.Items.OfType<JString>().Select(s => s.Value).ToArray() : [];
}
