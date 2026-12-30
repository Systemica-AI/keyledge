using System.Text;
using Keyledge.Verifier;
using Keyledge.Wire;

namespace Keyledge.Verify.Cli;

/// <summary>
/// Offline CLI <c>keyledge-verify</c>: verify, replay, and explain <c>keyledge-bundle/1</c> and
/// legacy <c>notary-bundle/1..2</c> audit bundles. Exit codes: 0 pass, 1 fail, 2 usage error.
/// </summary>
public static class Program
{
    private const string Usage = """
        keyledge-verify: strictly offline verifier & bitemporal replayer (keyledge-bundle/1 + notary-bundle/1..2 + memantics-migration-attest/1).

          keyledge-verify verify                 BUNDLE [--ed25519-pubkey-file P] [--hmac-key-file K]
          keyledge-verify replay                 BUNDLE --valid-at VALID_TIME [--tx-at TX_TIME] [--ed25519-pubkey-file P] [--hmac-key-file K]
          keyledge-verify explain                BUNDLE [--ed25519-pubkey-file P] [--hmac-key-file K]
          keyledge-verify verify-migration-attest FILE --ed25519-pubkey-file P
          keyledge-verify verify-egress          --dry-run [--turns N] [--input EVENTS_JSONL] [--sentinel S]

        Exit codes: 0 ok, 1 verification failed, 2 usage or input error.
        """;

    /// <summary>CLI entry point.</summary>
    public static int Main(string[] args)
    {
        Console.OutputEncoding = new UTF8Encoding(false);
        return Run(args, Console.Out, Console.Error);
    }

    /// <summary>Execute a CLI invocation against the supplied output streams and return the exit code.</summary>
    public static int Run(string[] args, TextWriter stdout, TextWriter stderr)
    {
        try { return RunCore(args, stdout, stderr); }
        catch (UsageException ex)
        {
            stderr.WriteLine($"keyledge-verify: error: {ex.Message}");
            stderr.WriteLine("run 'keyledge-verify --help' for usage");
            return 2;
        }
    }

    private static int RunCore(string[] args, TextWriter stdout, TextWriter stderr)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            stdout.WriteLine(Usage);
            return args.Length == 0 ? 2 : 0;
        }
        var (positional, options, flags) = Parse(args.Skip(1).ToArray());
        if (args[0] == "verify-egress")
        {
            if (positional.Count != 0) throw new UsageException("verify-egress does not take positional arguments");
            Allow(options, "--turns", "--input", "--sentinel");
            if (!flags.Contains("--dry-run")) throw new UsageException("verify-egress requires --dry-run");
            JObject audit;
            if (options.TryGetValue("--input", out string? inputPath))
            {
                if (!File.Exists(inputPath)) throw new UsageException($"events file not found: {inputPath}");
                string[] sentinels = options.TryGetValue("--sentinel", out string? s) ? [s] : [];
                audit = EgressAudit.AuditEventsBytes(File.ReadAllBytes(inputPath), sentinels);
            }
            else
            {
                int turns = options.TryGetValue("--turns", out string? tStr) ? (int.TryParse(tStr, out int tVal) ? tVal : throw new UsageException("--turns must be an integer")) : 100;
                audit = EgressAudit.RunDryRun(turns);
            }
            stdout.WriteLine(DisplayJson.Indented(audit));
            return audit.GetBool("ok") == true ? 0 : 1;
        }
        if (args[0] == "verify-migration-attest")
        {
            if (flags.Count > 0) throw new UsageException("verify-migration-attest does not accept boolean flags");
            if (positional.Count != 1) throw new UsageException("verify-migration-attest requires exactly one FILE path");
            Allow(options, "--ed25519-pubkey-file");
            if (!File.Exists(positional[0])) throw new UsageException($"migration_attest file not found: {positional[0]}");
            byte[]? maPub = options.TryGetValue("--ed25519-pubkey-file", out string? mp)
                ? (File.Exists(mp) ? LoadEd25519PublicKey(mp) : throw new UsageException($"Ed25519 public key file not found: {mp}"))
                : null;
            var rep = MigrationAttestVerifier.VerifyFile(positional[0], maPub);
            stdout.WriteLine(DisplayJson.Indented(ReportJson(rep)));
            return rep.Ok ? 0 : 1;
        }
        if (flags.Count > 0) throw new UsageException($"unknown flag '{flags.First()}'");
        if (positional.Count != 1) throw new UsageException($"{args[0]} requires exactly one BUNDLE directory");
        string bundle = positional[0];
        if (!Directory.Exists(bundle)) throw new UsageException($"bundle directory not found: {bundle}");

        byte[]? pubKey = null;
        if (options.TryGetValue("--ed25519-pubkey-file", out string? pubFile))
        {
            if (!File.Exists(pubFile)) throw new UsageException($"Ed25519 public key file not found: {pubFile}");
            pubKey = LoadEd25519PublicKey(pubFile);
        }
        byte[]? hmacKey = null;
        if (options.TryGetValue("--hmac-key-file", out string? keyFile))
        {
            if (!File.Exists(keyFile)) throw new UsageException($"HMAC key file not found: {keyFile}");
            hmacKey = BundleVerifier.ReadKeyFile(keyFile);
        }

        switch (args[0])
        {
            case "verify":
                Allow(options, "--ed25519-pubkey-file", "--hmac-key-file");
                {
                    var report = BundleVerifier.Verify(bundle, pubKey, hmacKey);
                    stdout.WriteLine(DisplayJson.Indented(ReportJson(report)));
                    return report.Ok ? 0 : 1;
                }
            case "replay":
                Allow(options, "--ed25519-pubkey-file", "--hmac-key-file", "--valid-at", "--tx-at");
                {
                    if (!options.TryGetValue("--valid-at", out string? valid)) throw new UsageException("replay requires --valid-at VALID_TIME");
                    var report = BundleVerifier.Verify(bundle, pubKey, hmacKey);
                    if (!report.Ok || report.Events is null)
                    {
                        var fd = report.FirstDivergence;
                        stderr.WriteLine($"keyledge-verify: refusing to replay failing bundle: {fd?.Name}: {fd?.Detail}");
                        return 1;
                    }
                    string tx = options.GetValueOrDefault("--tx-at") ?? report.Events[^1].TxTime;
                    if (!WireValidators.IsCanonicalTime(valid) || !WireValidators.IsCanonicalTime(tx))
                        throw new UsageException("times must be canonical UTC YYYY-MM-DDTHH:MM:SSZ");
                    var state = Replay.AsOf(report.Events, valid, tx);
                    stdout.WriteLine(DisplayJson.Indented(state.ToJsonWithDigest()));
                    return 0;
                }
            case "explain":
                Allow(options, "--ed25519-pubkey-file", "--hmac-key-file");
                {
                    var report = BundleVerifier.Verify(bundle, pubKey, hmacKey);
                    Explain(report, bundle, stdout);
                    return report.Ok ? 0 : 1;
                }
            default:
                throw new UsageException($"unknown command '{args[0]}' (expected verify, replay, or explain)");
        }
    }

    /// <summary>Serialize <paramref name="report"/> to JSON.</summary>
    public static JObject ReportJson(VerificationReport report)
    {
        static JValue Check(VerificationCheck c) => new JObject([
            new("name", new JString(c.Name)),
            new("ok", JBool.Of(c.Ok)),
            new("detail", new JString(c.Detail)),
            new("kind", new JString(c.Kind.ToString())),
            new("tx", c.Tx is long t ? JNumber.Of(t) : JNull.Instance),
            new("line", c.Line is int l ? JNumber.Of(l) : JNull.Instance),
        ]);
        return new JObject([
            new("verifier", new JString("keyledge-verify (C#, Keyledge.Verifier)")),
            new("schema", report.Schema is string s ? new JString(s) : JNull.Instance),
            new("ok", JBool.Of(report.Ok)),
            new("first_divergence", report.FirstDivergence is { } fd ? Check(fd) : JNull.Instance),
            new("checks", new JArray(report.Checks.Select(Check).ToArray())),
        ]);
    }

    private static void Explain(VerificationReport report, string bundle, TextWriter o)
    {
        o.WriteLine($"Bundle      {Path.GetFullPath(bundle)}");
        if (report.Schema is not null) o.WriteLine($"Schema      {report.Schema}");
        if (report.Events is { } ev)
        {
            var kinds = ev.GroupBy(e => e.Kind).OrderBy(g => g.Key, StringComparer.Ordinal).Select(g => $"{g.Count()} {g.Key}");
            o.WriteLine($"Events      {ev.Count} ({string.Join(", ", kinds)})");
            o.WriteLine($"Tx time     {ev[0].TxTime} .. {ev[^1].TxTime}");
            o.WriteLine($"Head hash   {ev[^1].RawHash}");
            o.WriteLine($"Merkle root {MerkleTree.Root(ev.Select(e => e.RawHash))}");
            var (pv, pt) = Replay.FinalPoint(ev);
            var final = Replay.AsOf(ev, pv, pt);
            o.WriteLine($"Final state valid {pv}, tx {pt}: {final.HoldingBeliefCount} beliefs hold, {final.UnjustifiedActionCount} of {final.ActionCount} actions no longer justified; digest {final.Digest}");
        }
        o.WriteLine();
        foreach (var c in report.Checks) o.WriteLine($"  [{(c.Ok ? "ok" : "FAIL")}] {c.Name}: {c.Detail}");
        o.WriteLine();
        var fd = report.FirstDivergence;
        o.WriteLine(fd is null
            ? $"VERDICT PASS: {report.Checks.Count} checks"
            : $"VERDICT FAIL: first divergence in '{fd.Name}' ({fd.Kind}): {fd.Detail}");
    }

    private static byte[] LoadEd25519PublicKey(string path)
    {
        byte[] raw = BundleVerifier.ReadKeyFile(path);
        if (raw.Length == 32) return raw;
        string text = Encoding.UTF8.GetString(raw).Trim();
        if (text.Length == 64 && WireValidators.IsRawHex64(text.ToLowerInvariant())) return Convert.FromHexString(text);
        try { byte[] decoded = Convert.FromBase64String(text); if (decoded.Length == 32) return decoded; } catch (FormatException) { }
        throw new UsageException($"Ed25519 public key file '{path}' must be 32 raw bytes, 64 hex chars, or 32-byte base64");
    }

    private static (List<string> Positional, Dictionary<string, string> Options, HashSet<string> Flags) Parse(string[] args)
    {
        var pos = new List<string>();
        var opts = new Dictionary<string, string>(StringComparer.Ordinal);
        var flags = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == "--dry-run") { flags.Add("--dry-run"); continue; }
            if (args[i].StartsWith("--", StringComparison.Ordinal))
            {
                string name = args[i], value;
                int eq = name.IndexOf('=', StringComparison.Ordinal);
                if (eq > 0) { value = name[(eq + 1)..]; name = name[..eq]; }
                else if (i + 1 < args.Length) value = args[++i];
                else throw new UsageException($"option '{name}' requires a value");
                if (!opts.TryAdd(name, value)) throw new UsageException($"option '{name}' supplied more than once");
            }
            else if (args[i].StartsWith('-') && args[i].Length > 1) throw new UsageException($"unknown option '{args[i]}'");
            else pos.Add(args[i]);
        }
        return (pos, opts, flags);
    }

    private static void Allow(Dictionary<string, string> options, params string[] allowed)
    {
        foreach (string k in options.Keys) if (!allowed.Contains(k, StringComparer.Ordinal)) throw new UsageException($"unknown option '{k}'");
    }

    private sealed class UsageException(string message) : Exception(message);
}
