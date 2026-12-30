using System.Text.Json;
using System.Text.Json.Serialization;
using Keyledge.Sealer;

namespace Keyledge.AgentFramework;

/// <summary>
/// Per-session Keyledge state stored exclusively inside <c>ProviderSessionState&lt;KeyledgeSessionState&gt;</c>
/// so a single shared <see cref="KeyledgeContextProvider"/> instance never leaks beliefs or epochs across sessions.
/// </summary>
public sealed class KeyledgeSessionState
{
    /// <summary>Content-blind belief handles observed in this session only.</summary>
    public List<BeliefHandle> ActiveBeliefs { get; set; } = [];

    /// <summary>Latest EpochFence generation observed during this session.</summary>
    public long ObservedEpoch { get; set; }

    /// <summary>Optional logical session label.</summary>
    public string? SessionLabel { get; set; }
}

[JsonSerializable(typeof(KeyledgeSessionState))]
[JsonSerializable(typeof(List<BeliefHandle>))]
[JsonSerializable(typeof(BeliefHandle))]
internal sealed partial class KeyledgeAgentJsonContext : JsonSerializerContext;

internal static class KeyledgeAgentJsonOptions
{
    public static readonly JsonSerializerOptions Default = new()
    {
        TypeInfoResolver = KeyledgeAgentJsonContext.Default,
    };
}
