using Keyledge.Sealer;
using Keyledge.Wire;
using Microsoft.Agents.AI;

namespace Keyledge.AgentFramework;

/// <summary>
/// Stateless <see cref="AIContextProvider"/> storing active <see cref="BeliefHandle"/> items and
/// <c>observed_epoch</c> strictly inside <see cref="ProviderSessionState{T}"/> (zero cross-session mutable fields).
/// </summary>
public sealed class KeyledgeContextProvider : AIContextProvider
{
    private readonly KeyledgeSealer _sealer;
    private readonly EpochFenceEvaluator _fence;
    private readonly ProviderSessionState<KeyledgeSessionState> _sessionState;
    private readonly string _actorId;
    private readonly string _responseActionClass;
    private readonly FenceMode _fenceMode;
    private readonly IReadOnlyList<string> _stateKeys;

    /// <summary>Create a per-session isolated Keyledge context provider.</summary>
    public KeyledgeContextProvider(
        KeyledgeSealer sealer,
        EpochFenceEvaluator fence,
        string actorId = "agent:default",
        string responseActionClass = "agent.respond",
        FenceMode fenceMode = FenceMode.Shadow,
        string stateKey = "KeyledgeSessionState")
    {
        ArgumentNullException.ThrowIfNull(sealer);
        ArgumentNullException.ThrowIfNull(fence);
        _sealer = sealer;
        _fence = fence;
        _actorId = actorId;
        _responseActionClass = responseActionClass;
        _fenceMode = fenceMode;
        _sessionState = new ProviderSessionState<KeyledgeSessionState>(_ => new KeyledgeSessionState(), stateKey, KeyledgeAgentJsonOptions.Default);
        _stateKeys = [_sessionState.StateKey];
    }

    /// <inheritdoc />
    public override IReadOnlyList<string> StateKeys => _stateKeys;

    /// <summary>Read or initialize the isolated <see cref="KeyledgeSessionState"/> for <paramref name="session"/>.</summary>
    public KeyledgeSessionState GetSessionState(AgentSession? session) => _sessionState.GetOrInitializeState(session);

    /// <summary>Attach a sealed <see cref="BeliefHandle"/> to a single <paramref name="session"/>.</summary>
    public void RecordSessionBelief(AgentSession session, BeliefHandle handle)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(handle);
        var state = _sessionState.GetOrInitializeState(session);
        if (!state.ActiveBeliefs.Any(b => b.BeliefId == handle.BeliefId)) state.ActiveBeliefs.Add(handle);
        state.ObservedEpoch = Math.Max(state.ObservedEpoch, _fence.CurrentEpoch);
        _sessionState.SaveState(session, state);
    }

    /// <inheritdoc />
    protected override ValueTask<AIContext> ProvideAIContextAsync(InvokingContext context, CancellationToken cancellationToken = default)
    {
        var state = _sessionState.GetOrInitializeState(context.Session);
        state.ObservedEpoch = Math.Max(state.ObservedEpoch, _fence.CurrentEpoch);
        if (context.Session is not null) _sessionState.SaveState(context.Session, state);
        if (state.ActiveBeliefs.Count == 0) return new ValueTask<AIContext>(new AIContext());
        string ids = string.Join(", ", state.ActiveBeliefs.Select(b => b.BeliefId).Order(CodePointComparer.Instance));
        return new ValueTask<AIContext>(new AIContext
        {
            Instructions = $"Keyledge content-blind context: epoch={state.ObservedEpoch}; active_beliefs=[{ids}]",
        });
    }

    /// <inheritdoc />
    protected override ValueTask StoreAIContextAsync(InvokedContext context, CancellationToken cancellationToken = default)
    {
        var state = _sessionState.GetOrInitializeState(context.Session);
        var relied = state.ActiveBeliefs.Select(b => b.BeliefId).Order(CodePointComparer.Instance).ToArray();
        var decision = _fence.Evaluate(state.ObservedEpoch, _responseActionClass, relied, _fenceMode);
        string actionId = "act_" + Guid.NewGuid().ToString("N")[..16];
        _sealer.SealAction(actionId, new JString(_actorId), _responseActionClass, "low", relied, decision);
        state.ObservedEpoch = Math.Max(state.ObservedEpoch, decision.ObservedEpoch);
        if (context.Session is not null) _sessionState.SaveState(context.Session, state);
        return ValueTask.CompletedTask;
    }
}
