using Keyledge.Sealer;
using Keyledge.Wire;
using Microsoft.Agents.AI;
using Microsoft.Extensions.AI;

namespace Keyledge.AgentFramework;

/// <summary>Options governing <see cref="KeyledgeFunctionMiddleware"/> enforcement and refusal safety.</summary>
public sealed class KeyledgeFunctionMiddlewareOptions
{
    /// <summary>Shadow (default: log <c>WOULD_BLOCK</c> and allow) or Enforce (refuse with deterministic JSON).</summary>
    public FenceMode Mode { get; init; } = FenceMode.Shadow;
    /// <summary>Default impact tier recorded on sealed tool actions.</summary>
    public string DefaultImpactTier { get; init; } = "high";
    /// <summary>
    /// Explicit opt-in for setting <c>Terminate = true</c> on refusal. MUST remain <c>false</c> by default so
    /// chat history stays balanced with a deterministic refusal tool result.
    /// </summary>
    public bool AllowTerminateOnRefusal { get; init; }
}

/// <summary>Structured history-safe refusal payload returned on enforce blocks without setting <c>Terminate = true</c>.</summary>
public sealed record ToolRefusalResult(
    string Verdict,
    string ActionClass,
    string ActionId,
    string ReasonCode,
    long RequiredEpoch,
    long ObservedEpoch,
    string? TokenKeyId,
    bool Terminate)
{
    /// <summary>Create a <see cref="ToolRefusalResult"/> from an <see cref="EpochFenceDecision"/>.</summary>
    public static ToolRefusalResult FromDecision(EpochFenceDecision decision, string actionClass, string actionId, bool terminate) =>
        new(decision.Verdict, actionClass, actionId, decision.ReasonCode ?? "EPOCH_FENCE_REFUSED", decision.RequiredEpoch, decision.ObservedEpoch, decision.TokenKeyId, terminate);

    /// <summary>Serialize this refusal result to deterministic canonical JSON for balanced tool-result chat history.</summary>
    public string ToJson() => CanonicalJson.SerializeToString(new JObject([
        new("action_class", new JString(ActionClass)),
        new("action_id", new JString(ActionId)),
        new("allowed", JBool.False),
        new("fence_mode", new JString("enforce")),
        new("observed_epoch", JNumber.Of(ObservedEpoch)),
        new("reason_code", new JString(ReasonCode)),
        new("required_epoch", JNumber.Of(RequiredEpoch)),
        new("schema", new JString("keyledge-tool-refusal/1")),
        new("verdict", new JString(Verdict)),
    ]));
}

/// <summary>Tool-call invocation context carrying balanced-history <see cref="Terminate"/> control.</summary>
public sealed class KeyledgeFunctionInvocationContext
{
    /// <summary>Logical tool function name.</summary>
    public required string FunctionName { get; init; }
    /// <summary>Policy action class checked against <c>revoked_action_classes[]</c>.</summary>
    public required string ActionClass { get; init; }
    /// <summary>Actor identifier (committed via HMAC-SHA256; never sent in plaintext).</summary>
    public string ActorId { get; init; } = "agent:default";
    /// <summary>Impact tier (<c>low</c>, <c>medium</c>, <c>high</c>, <c>critical</c>).</summary>
    public string ImpactTier { get; init; } = "high";
    /// <summary>Required minimum fence epoch for this call.</summary>
    public long RequiredEpoch { get; init; }
    /// <summary>Explicit belief handles relied upon by this call.</summary>
    public IReadOnlyList<string> ReliedOnBeliefs { get; init; } = [];
    /// <summary>Optional session carrying isolated <see cref="KeyledgeSessionState"/>.</summary>
    public AgentSession? Session { get; init; }
    /// <summary>Optional tool arguments (committed locally if provided; never forwarded in plaintext).</summary>
    public AIFunctionArguments? Arguments { get; init; }
    /// <summary>Mirrors <c>FunctionInvocationContext.Terminate</c>; left <c>false</c> on refusal unless opted in.</summary>
    public bool Terminate { get; set; }
    /// <summary>Most recent EpochFence decision produced by middleware.</summary>
    public EpochFenceDecision? LastDecision { get; internal set; }
    /// <summary>Structured refusal result populated when the call was blocked in enforce mode.</summary>
    public ToolRefusalResult? LastRefusal { get; internal set; }
    /// <summary>Action identifier sealed for this invocation.</summary>
    public string? SealedActionId { get; internal set; }
}

/// <summary>
/// In-process function-calling middleware checking <see cref="EpochFenceEvaluator"/> before invoking <c>next</c>.
/// On enforce refusal, returns a deterministic JSON refusal payload and seals the refused action without
/// setting <c>Terminate = true</c> unless explicitly opted in.
/// </summary>
public sealed class KeyledgeFunctionMiddleware
{
    private readonly KeyledgeSealer _sealer;
    private readonly EpochFenceEvaluator _fence;
    private readonly KeyledgeContextProvider? _contextProvider;
    private readonly KeyledgeFunctionMiddlewareOptions _options;

    /// <summary>Create a new <see cref="KeyledgeFunctionMiddleware"/>.</summary>
    public KeyledgeFunctionMiddleware(
        KeyledgeSealer sealer,
        EpochFenceEvaluator fence,
        KeyledgeContextProvider? contextProvider = null,
        KeyledgeFunctionMiddlewareOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(sealer);
        ArgumentNullException.ThrowIfNull(fence);
        _sealer = sealer;
        _fence = fence;
        _contextProvider = contextProvider;
        _options = options ?? new KeyledgeFunctionMiddlewareOptions();
    }

    /// <summary>Evaluate EpochFence in-process, seal the action, and either invoke <paramref name="next"/> or return deterministic refusal JSON.</summary>
    public async ValueTask<object?> InvokeAsync(
        KeyledgeFunctionInvocationContext context,
        Func<KeyledgeFunctionInvocationContext, CancellationToken, ValueTask<object?>> next,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(next);
        var relied = new HashSet<string>(context.ReliedOnBeliefs, StringComparer.Ordinal);
        long reqEpoch = context.RequiredEpoch;
        if (_contextProvider is not null && context.Session is not null)
        {
            var st = _contextProvider.GetSessionState(context.Session);
            foreach (var b in st.ActiveBeliefs) relied.Add(b.BeliefId);
            reqEpoch = Math.Max(reqEpoch, st.ObservedEpoch);
        }
        var sortedRelied = relied.Order(CodePointComparer.Instance).ToArray();
        var decision = _fence.Evaluate(reqEpoch, context.ActionClass, sortedRelied, _options.Mode);
        string actionId = "act_" + Guid.NewGuid().ToString("N")[..16];
        context.LastDecision = decision;
        context.SealedActionId = actionId;
        _sealer.SealAction(actionId, new JString(context.ActorId), context.ActionClass,
            string.IsNullOrEmpty(context.ImpactTier) ? _options.DefaultImpactTier : context.ImpactTier,
            sortedRelied, decision);
        if (!decision.Allowed)
        {
            if (_options.AllowTerminateOnRefusal) context.Terminate = true;
            var refusal = ToolRefusalResult.FromDecision(decision, context.ActionClass, actionId, context.Terminate);
            context.LastRefusal = refusal;
            return refusal.ToJson();
        }
        return await next(context, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Wrap an <see cref="AIFunction"/> directly as a fenced <see cref="DelegatingAIFunction"/>.</summary>
    public AIFunction WrapFunction(AIFunction inner, string actionClass, Func<AgentSession?>? sessionAccessor = null, string actorId = "agent:default", string impactTier = "high") =>
        new KeyledgeFencedAIFunction(inner, this, actionClass, sessionAccessor, actorId, impactTier);

    private sealed class KeyledgeFencedAIFunction(
        AIFunction inner,
        KeyledgeFunctionMiddleware middleware,
        string actionClass,
        Func<AgentSession?>? sessionAccessor,
        string actorId,
        string impactTier) : DelegatingAIFunction(inner)
    {
        protected override ValueTask<object?> InvokeCoreAsync(AIFunctionArguments arguments, CancellationToken cancellationToken)
        {
            var ctx = new KeyledgeFunctionInvocationContext
            {
                FunctionName = InnerFunction.Name,
                ActionClass = actionClass,
                ActorId = actorId,
                ImpactTier = impactTier,
                Session = sessionAccessor?.Invoke(),
                Arguments = arguments,
            };
            return middleware.InvokeAsync(ctx, (_, ct) => InnerFunction.InvokeAsync(arguments, ct), cancellationToken);
        }
    }
}
