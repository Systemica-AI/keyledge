using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Keyledge.Wire;

/// <summary>Thrown when wire JSON or schema input is malformed.</summary>
public sealed class KeyledgeFormatException(string message) : Exception(message);
/// <summary>Thrown when a value cannot be serialized to canonical JSON.</summary>
public sealed class KeyledgeCanonicalizationException(string message) : Exception(message);
/// <summary>Thrown when a strict v1.0 custody invariant is violated.</summary>
public sealed class KeyledgeCustodyViolationException(string message) : Exception(message);

/// <summary>Strict JSON document value preserving exact integer text and member uniqueness.</summary>
public abstract class JValue
{
    private protected JValue() { }
    /// <summary>Short JSON type name.</summary>
    public abstract string TypeName { get; }
    /// <summary>Type-strict structural equality.</summary>
    public static bool DeepEquals(JValue? a, JValue? b) => (a, b) switch
    {
        (null, null) => true,
        (JNull, JNull) => true,
        (JBool x, JBool y) => x.Value == y.Value,
        (JString x, JString y) => string.Equals(x.Value, y.Value, StringComparison.Ordinal),
        (JNumber x, JNumber y) => x.IsInteger == y.IsInteger && string.Equals(x.CanonicalText, y.CanonicalText, StringComparison.Ordinal),
        (JArray x, JArray y) => x.Items.Count == y.Items.Count && !x.Items.Where((t, i) => !DeepEquals(t, y.Items[i])).Any(),
        (JObject x, JObject y) => x.Count == y.Count && x.Members.All(m => y.TryGet(m.Key, out var o) && DeepEquals(m.Value, o)),
        _ => false,
    };
}

/// <summary>JSON null.</summary>
public sealed class JNull : JValue
{
    /// <summary>Singleton null.</summary>
    public static readonly JNull Instance = new();
    private JNull() { }
    /// <inheritdoc />
    public override string TypeName => "null";
}

/// <summary>JSON boolean.</summary>
public sealed class JBool : JValue
{
    /// <summary>Singleton true.</summary>
    public static readonly JBool True = new(true);
    /// <summary>Singleton false.</summary>
    public static readonly JBool False = new(false);
    private JBool(bool value) => Value = value;
    /// <summary>Boolean value.</summary>
    public bool Value { get; }
    /// <summary>Singleton for <paramref name="v"/>.</summary>
    public static JBool Of(bool v) => v ? True : False;
    /// <inheritdoc />
    public override string TypeName => "boolean";
}

/// <summary>JSON string (valid UTF-8 without lone surrogates).</summary>
public sealed class JString(string value) : JValue
{
    /// <summary>String value.</summary>
    public string Value { get; } = value;
    /// <inheritdoc />
    public override string TypeName => "string";
}

/// <summary>JSON number preserved as exact decimal text.</summary>
public sealed class JNumber(string text) : JValue
{
    /// <summary>Original JSON number text.</summary>
    public string Text { get; } = text;
    /// <summary>True when integer (no fraction or exponent).</summary>
    public bool IsInteger { get; } = text.AsSpan().IndexOfAny(".eE") < 0;
    /// <summary>Canonical integer text (-0 normalized to 0).</summary>
    public string CanonicalText { get; } = text.AsSpan().IndexOfAny(".eE") < 0 && text == "-0" ? "0" : text;
    /// <summary>Create from 64-bit integer.</summary>
    public static JNumber Of(long v) => new(v.ToString(CultureInfo.InvariantCulture));
    /// <summary>Parse as 64-bit signed integer if in range.</summary>
    public bool TryGetInt64(out long v) { v = 0; return IsInteger && long.TryParse(CanonicalText, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out v); }
    /// <inheritdoc />
    public override string TypeName => IsInteger ? "integer" : "non-integer number";
}

/// <summary>JSON array.</summary>
public sealed class JArray(IReadOnlyList<JValue> items) : JValue
{
    /// <summary>Elements in order.</summary>
    public IReadOnlyList<JValue> Items { get; } = items;
    /// <summary>Create array of JSON strings.</summary>
    public static JArray OfStrings(IEnumerable<string> items) => new(items.Select(s => (JValue)new JString(s)).ToArray());
    /// <inheritdoc />
    public override string TypeName => "array";
}

/// <summary>JSON object with unique keys.</summary>
public sealed class JObject : JValue
{
    private readonly List<KeyValuePair<string, JValue>> _m;
    private readonly Dictionary<string, JValue> _idx;
    /// <summary>Create object; rejects duplicate keys.</summary>
    public JObject(IEnumerable<KeyValuePair<string, JValue>> members)
    {
        int cap = members is ICollection<KeyValuePair<string, JValue>> c ? c.Count : 4;
        _m = new(cap); _idx = new(cap, StringComparer.Ordinal);
        foreach (var m in members) { if (!_idx.TryAdd(m.Key, m.Value)) throw new ArgumentException($"duplicate key \"{m.Key}\"", nameof(members)); _m.Add(m); }
    }
    /// <summary>Members in insertion order.</summary>
    public IReadOnlyList<KeyValuePair<string, JValue>> Members => _m;
    /// <summary>Member count.</summary>
    public int Count => _m.Count;
    /// <summary>Try look up member.</summary>
    public bool TryGet(string k, [NotNullWhen(true)] out JValue? v) => _idx.TryGetValue(k, out v);
    /// <summary>Member or null.</summary>
    public JValue? this[string k] => _idx.GetValueOrDefault(k);
    /// <summary>True when key exists.</summary>
    public bool ContainsKey(string k) => _idx.ContainsKey(k);
    /// <summary>Copy without <paramref name="k"/>.</summary>
    public JObject Without(string k) => new(_m.Where(m => m.Key != k));
    /// <summary>String member or null.</summary>
    public string? GetString(string k) => this[k] is JString s ? s.Value : null;
    /// <summary>Bool member or null.</summary>
    public bool? GetBool(string k) => this[k] is JBool b ? b.Value : null;
    /// <summary>Int64 member or null.</summary>
    public long? GetInt64(string k) => this[k] is JNumber n && n.TryGetInt64(out long v) ? v : null;
    /// <inheritdoc />
    public override string TypeName => "object";
}

/// <summary>Compares strings ascending by Unicode code point (not UTF-16 code unit).</summary>
public sealed class CodePointComparer : IComparer<string?>
{
    /// <summary>Singleton instance.</summary>
    public static readonly CodePointComparer Instance = new();
    /// <inheritdoc />
    public int Compare(string? x, string? y)
    {
        if (ReferenceEquals(x, y)) return 0;
        if (x is null) return -1;
        if (y is null) return 1;
        int i = 0, j = 0;
        while (i < x.Length && j < y.Length)
        {
            int a = NextCp(x, ref i), b = NextCp(y, ref j);
            if (a != b) return a < b ? -1 : 1;
        }
        return (i < x.Length ? 1 : 0) - (j < y.Length ? 1 : 0);
    }
    private static int NextCp(string s, ref int i) { char c = s[i++]; return char.IsHighSurrogate(c) && i < s.Length && char.IsLowSurrogate(s[i]) ? char.ConvertToUtf32(c, s[i++]) : c; }
}

/// <summary>Strict Utf8JsonReader parser rejecting BOM, duplicate keys, comments, trailing commas, and lone surrogates.</summary>
public static class JsonText
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    /// <summary>Parse one JSON value from UTF-8 bytes.</summary>
    public static JValue Parse(ReadOnlySpan<byte> utf8)
    {
        if (utf8.Length >= 3 && utf8[0] == 0xEF && utf8[1] == 0xBB && utf8[2] == 0xBF) throw new KeyledgeFormatException("UTF-8 BOM is forbidden");
        var r = new Utf8JsonReader(utf8, new JsonReaderOptions { AllowTrailingCommas = false, CommentHandling = JsonCommentHandling.Disallow, MaxDepth = 512 });
        try
        {
            if (!r.Read()) throw new KeyledgeFormatException("empty input");
            var val = Read(ref r);
            if (r.Read()) throw new KeyledgeFormatException($"unexpected trailing data at byte {r.TokenStartIndex}");
            return val;
        }
        catch (JsonException ex) { throw new KeyledgeFormatException($"invalid JSON: {ex.Message}"); }
    }
    /// <summary>Parse one JSON value from text.</summary>
    public static JValue Parse(string text) => Parse(StrictUtf8.GetBytes(text));
    private static JValue Read(ref Utf8JsonReader r) => r.TokenType switch
    {
        JsonTokenType.StartObject => ReadObj(ref r),
        JsonTokenType.StartArray => ReadArr(ref r),
        JsonTokenType.String => new JString(DecodeStr(ref r)),
        JsonTokenType.Number => new JNumber(Encoding.ASCII.GetString(r.HasValueSequence ? r.ValueSequence.ToArray() : r.ValueSpan)),
        JsonTokenType.True => JBool.True,
        JsonTokenType.False => JBool.False,
        JsonTokenType.Null => JNull.Instance,
        _ => throw new KeyledgeFormatException($"unexpected token {r.TokenType}"),
    };
    private static JObject ReadObj(ref Utf8JsonReader r)
    {
        List<KeyValuePair<string, JValue>> m = []; HashSet<string> seen = new(StringComparer.Ordinal);
        while (r.Read() && r.TokenType != JsonTokenType.EndObject) { string k = DecodeStr(ref r); if (!seen.Add(k)) throw new KeyledgeFormatException($"duplicate key \"{k}\""); r.Read(); m.Add(new(k, Read(ref r))); }
        return new JObject(m);
    }
    private static JArray ReadArr(ref Utf8JsonReader r) { List<JValue> items = []; while (r.Read() && r.TokenType != JsonTokenType.EndArray) items.Add(Read(ref r)); return new JArray(items); }
    private static string DecodeStr(ref Utf8JsonReader r)
    {
        ReadOnlySpan<byte> raw = r.HasValueSequence ? r.ValueSequence.ToArray() : r.ValueSpan;
        try { return r.ValueIsEscaped ? Unescape(raw) : StrictUtf8.GetString(raw); }
        catch (DecoderFallbackException) { throw new KeyledgeFormatException("invalid UTF-8 in string"); }
    }
    private static string Unescape(ReadOnlySpan<byte> raw)
    {
        var sb = new StringBuilder(raw.Length); int i = 0;
        while (i < raw.Length)
        {
            int next = raw[i..].IndexOf((byte)'\\');
            if (next < 0) { sb.Append(StrictUtf8.GetString(raw[i..])); break; }
            sb.Append(StrictUtf8.GetString(raw.Slice(i, next))); i += next + 1;
            switch (raw[i++])
            {
                case (byte)'"': sb.Append('"'); break; case (byte)'\\': sb.Append('\\'); break; case (byte)'/': sb.Append('/'); break;
                case (byte)'b': sb.Append('\b'); break; case (byte)'f': sb.Append('\f'); break; case (byte)'n': sb.Append('\n'); break;
                case (byte)'r': sb.Append('\r'); break; case (byte)'t': sb.Append('\t'); break;
                case (byte)'u': sb.Append((char)Hex4(raw.Slice(i, 4))); i += 4; break;
                default: throw new KeyledgeFormatException("invalid escape");
            }
        }
        string s = sb.ToString();
        for (int k = 0; k < s.Length; k++) { if (char.IsHighSurrogate(s[k]) && k + 1 < s.Length && char.IsLowSurrogate(s[k + 1])) k++; else if (char.IsSurrogate(s[k])) throw new KeyledgeFormatException($"lone surrogate \\u{(int)s[k]:x4}"); }
        return s;
    }
    private static int Hex4(ReadOnlySpan<byte> h)
    {
        int v = 0;
        foreach (byte c in h) v = (v << 4) | (c is >= (byte)'0' and <= (byte)'9' ? c - '0' : c is >= (byte)'a' and <= (byte)'f' ? c - 'a' + 10 : c is >= (byte)'A' and <= (byte)'F' ? c - 'A' + 10 : throw new KeyledgeFormatException("invalid \\u hex"));
        return v;
    }
}

/// <summary>Byte-identical RFC 8785 integer-only canonical JSON serializer and hash helpers.</summary>
public static class CanonicalJson
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    [ThreadStatic] private static ArrayBufferWriter<byte>? _tlsBuf;
    internal static ArrayBufferWriter<byte> RentBuf() { var b = _tlsBuf ??= new(1024); b.ResetWrittenCount(); return b; }
    /// <summary>Serialize <paramref name="v"/> to canonical UTF-8 bytes.</summary>
    public static byte[] Serialize(JValue v) { var buf = RentBuf(); Write(buf, v); return buf.WrittenSpan.ToArray(); }
    /// <summary>Serialize <paramref name="v"/> to canonical UTF-8 string.</summary>
    public static string SerializeToString(JValue v) { var buf = RentBuf(); Write(buf, v); return StrictUtf8.GetString(buf.WrittenSpan); }
    /// <summary>Lowercase hex SHA-256 of bytes.</summary>
    public static string Sha256Hex(ReadOnlySpan<byte> data) { Span<byte> h = stackalloc byte[32]; SHA256.HashData(data, h); return Convert.ToHexStringLower(h); }
    /// <summary>Lowercase hex SHA-256 of canonical JSON.</summary>
    public static string Digest(JValue v) { var buf = RentBuf(); Write(buf, v); return Sha256Hex(buf.WrittenSpan); }
    /// <summary>Chain hash: <c>sha256_hex(utf8(prevHashHex) || canonical(body))</c>.</summary>
    public static string ChainHash(string prevHashHex, JObject body) { var buf = RentBuf(); Ascii(buf, prevHashHex); Write(buf, body); return Sha256Hex(buf.WrittenSpan); }
    internal static void WriteTo(ArrayBufferWriter<byte> w, JValue v) => Write(w, v);
    private static void Write(ArrayBufferWriter<byte> w, JValue v)
    {
        switch (v)
        {
            case JNull: Ascii(w, "null"); break;
            case JBool b: Ascii(w, b.Value ? "true" : "false"); break;
            case JNumber n: if (!n.IsInteger) throw new KeyledgeCanonicalizationException($"non-integer {n.Text}"); Ascii(w, n.CanonicalText); break;
            case JString s: WriteStr(w, s.Value); break;
            case JArray a: Ascii(w, "["); for (int i = 0; i < a.Items.Count; i++) { if (i > 0) Ascii(w, ","); Write(w, a.Items[i]); } Ascii(w, "]"); break;
            case JObject o: WriteObj(w, o); break;
            default: throw new KeyledgeCanonicalizationException("unknown JSON value");
        }
    }
    private static void WriteObj(ArrayBufferWriter<byte> w, JObject o)
    {
        Ascii(w, "{"); var m = o.Members; bool sorted = true;
        for (int i = 1; i < m.Count; i++) if (CodePointComparer.Instance.Compare(m[i - 1].Key, m[i].Key) > 0) { sorted = false; break; }
        if (sorted) { for (int i = 0; i < m.Count; i++) { if (i > 0) Ascii(w, ","); WriteStr(w, m[i].Key); Ascii(w, ":"); Write(w, m[i].Value); } }
        else { bool first = true; foreach (var kv in m.OrderBy(x => x.Key, CodePointComparer.Instance)) { if (!first) Ascii(w, ","); first = false; WriteStr(w, kv.Key); Ascii(w, ":"); Write(w, kv.Value); } }
        Ascii(w, "}");
    }
    private static void Ascii(ArrayBufferWriter<byte> w, string s) { var span = w.GetSpan(s.Length); for (int i = 0; i < s.Length; i++) span[i] = (byte)s[i]; w.Advance(s.Length); }
    private static void WriteStr(ArrayBufferWriter<byte> w, string s)
    {
        bool plain = true;
        for (int i = 0; i < s.Length; i++) { char c = s[i]; if (c < 0x20 || c >= 0x7F || c == '"' || c == '\\') { plain = false; break; } }
        if (plain) { var sp = w.GetSpan(s.Length + 2); sp[0] = (byte)'"'; for (int i = 0; i < s.Length; i++) sp[i + 1] = (byte)s[i]; sp[s.Length + 1] = (byte)'"'; w.Advance(s.Length + 2); return; }
        var sb = new StringBuilder(s.Length + 2).Append('"');
        foreach (char c in s)
        {
            if (c == '"') sb.Append("\\\""); else if (c == '\\') sb.Append("\\\\"); else if (c == '\b') sb.Append("\\b"); else if (c == '\f') sb.Append("\\f");
            else if (c == '\n') sb.Append("\\n"); else if (c == '\r') sb.Append("\\r"); else if (c == '\t') sb.Append("\\t");
            else if (c < 0x20) sb.Append("\\u00").Append(((int)c).ToString("x2", CultureInfo.InvariantCulture)); else sb.Append(c);
        }
        sb.Append('"');
        try { w.Write(StrictUtf8.GetBytes(sb.ToString())); } catch (EncoderFallbackException) { throw new KeyledgeCanonicalizationException("lone surrogate"); }
    }
}

/// <summary>Domain-separated keyed HMAC-SHA256 commitment builder.</summary>
public static class KeyledgeCommitment
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    [ThreadStatic] private static ArrayBufferWriter<byte>? _tlsCommitBuf;
    /// <summary>Compute <c>hmac256:&lt;hex&gt;</c> over <c>utf8("keyledge:v1:" || domain || ":" || fieldPath) || 0x00 || canonicalBytes</c>.</summary>
    public static string Commit(ReadOnlySpan<byte> blindingKey, string domain, string fieldPath, ReadOnlySpan<byte> canonicalBytes)
    {
        if (blindingKey.Length < 32) throw new ArgumentException("blinding key must be >= 32 bytes", nameof(blindingKey));
        if (string.IsNullOrEmpty(domain) || string.IsNullOrEmpty(fieldPath)) throw new ArgumentException("domain and fieldPath required");
        Span<byte> k0 = stackalloc byte[64], outer = stackalloc byte[96], mac = stackalloc byte[32];
        if (blindingKey.Length > 64) SHA256.HashData(blindingKey, k0); else blindingKey.CopyTo(k0);
        var buf = _tlsCommitBuf ??= new(320); buf.ResetWrittenCount();
        var ipad = buf.GetSpan(64);
        for (int i = 0; i < 64; i++) { ipad[i] = (byte)(k0[i] ^ 0x36); outer[i] = (byte)(k0[i] ^ 0x5c); }
        buf.Advance(64); buf.Write("keyledge:v1:"u8); WriteUtf8(buf, domain); buf.GetSpan(1)[0] = (byte)':'; buf.Advance(1); WriteUtf8(buf, fieldPath); buf.GetSpan(1)[0] = 0x00; buf.Advance(1); buf.Write(canonicalBytes);
        SHA256.HashData(buf.WrittenSpan, outer[64..]); SHA256.HashData(outer, mac);
        CryptographicOperations.ZeroMemory(k0); CryptographicOperations.ZeroMemory(outer); buf.ResetWrittenCount(); CryptographicOperations.ZeroMemory(buf.GetSpan(64));
        return "hmac256:" + Convert.ToHexStringLower(mac);
    }
    /// <summary>Compute domain-separated commitment over canonical JSON of <paramref name="value"/>.</summary>
    public static string CommitValue(ReadOnlySpan<byte> blindingKey, string domain, string fieldPath, JValue value) { var cbuf = CanonicalJson.RentBuf(); CanonicalJson.WriteTo(cbuf, value); return Commit(blindingKey, domain, fieldPath, cbuf.WrittenSpan); }
    private static void WriteUtf8(ArrayBufferWriter<byte> w, string s) { int n = StrictUtf8.GetBytes(s.AsSpan(), w.GetSpan(StrictUtf8.GetMaxByteCount(s.Length))); w.Advance(n); }
}
