using System.Globalization;
using System.Text;
using Keyledge.Wire;

namespace Keyledge.Verifier;

/// <summary>Indented ASCII-only JSON display formatter matching Python's <c>json.dumps(indent=2, sort_keys=True)</c>.</summary>
public static class DisplayJson
{
    /// <summary>Format <paramref name="value"/> with 2-space indent, code-point sorted keys, and ASCII escaping.</summary>
    public static string Indented(JValue value)
    {
        var sb = new StringBuilder();
        Write(sb, value, 0);
        return sb.ToString();
    }

    private static void Write(StringBuilder sb, JValue v, int lvl)
    {
        switch (v)
        {
            case JNull: sb.Append("null"); break;
            case JBool b: sb.Append(b.Value ? "true" : "false"); break;
            case JNumber n: sb.Append(n.IsInteger ? n.CanonicalText : n.Text); break;
            case JString s: Esc(sb, s.Value); break;
            case JArray a when a.Items.Count == 0: sb.Append("[]"); break;
            case JArray a:
                sb.Append('[');
                for (int i = 0; i < a.Items.Count; i++) { sb.Append(i == 0 ? "\n" : ",\n").Append(' ', 2 * (lvl + 1)); Write(sb, a.Items[i], lvl + 1); }
                sb.Append('\n').Append(' ', 2 * lvl).Append(']');
                break;
            case JObject o when o.Count == 0: sb.Append("{}"); break;
            case JObject o:
                sb.Append('{');
                bool first = true;
                foreach (var m in o.Members.OrderBy(m => m.Key, CodePointComparer.Instance))
                {
                    sb.Append(first ? "\n" : ",\n").Append(' ', 2 * (lvl + 1));
                    first = false;
                    Esc(sb, m.Key);
                    sb.Append(": ");
                    Write(sb, m.Value, lvl + 1);
                }
                sb.Append('\n').Append(' ', 2 * lvl).Append('}');
                break;
        }
    }

    private static void Esc(StringBuilder sb, string s)
    {
        sb.Append('"');
        foreach (char c in s)
        {
            switch (c)
            {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\b': sb.Append("\\b"); break;
                case '\f': sb.Append("\\f"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (c < 0x20 || c > 0x7E) sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                    else sb.Append(c);
                    break;
            }
        }
        sb.Append('"');
    }
}
