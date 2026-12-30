using System.Security.Cryptography;
using System.Text;

namespace Keyledge.Wire;

/// <summary>RFC 6962 Merkle tree root and selective-disclosure inclusion proof primitives.</summary>
public static class MerkleTree
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>Compute lowercase hex RFC 6962 Merkle root over 32-byte hex-encoded leaves.</summary>
    public static string Root(IEnumerable<string> hexLeaves) { var l = hexLeaves.Select(Convert.FromHexString).ToArray(); return l.Length == 0 ? Convert.ToHexStringLower(SHA256.HashData([])) : Convert.ToHexStringLower(Node(l)); }

    /// <summary>Generate the RFC 6962 audit inclusion path for leaf <paramref name="index"/>.</summary>
    public static string[] BuildProof(IReadOnlyList<string> hexLeaves, int index)
    {
        if (index < 0 || index >= hexLeaves.Count) throw new ArgumentOutOfRangeException(nameof(index));
        List<string> path = [];
        BuildRec(hexLeaves.Select(Convert.FromHexString).ToArray(), index, path);
        return [.. path];
    }

    /// <summary>Verify an RFC 6962 audit inclusion proof against <paramref name="expectedRootHex"/>.</summary>
    public static bool VerifyProof(string leafHex, int index, int treeSize, IReadOnlyList<string> auditPathHex, string expectedRootHex)
    {
        if (treeSize <= 0 || index < 0 || index >= treeSize) return false;
        try { return VerifyRec(LeafHash(Convert.FromHexString(leafHex)), index, treeSize, auditPathHex.Select(Convert.FromHexString).ToArray(), out var c) && string.Equals(Convert.ToHexStringLower(c), expectedRootHex, StringComparison.Ordinal); }
        catch (FormatException) { return false; }
    }

    /// <summary>Compute the 32-byte hex leaf digest binding <paramref name="fieldPath"/> and <paramref name="commitment"/>.</summary>
    public static string FieldLeafSha256(string fieldPath, string commitment) => Convert.ToHexStringLower(FieldLeafBytes(fieldPath, commitment));

    /// <summary>Compute <c>sha256:&lt;root&gt;</c> over field commitments ordered by Unicode code point of field path.</summary>
    public static (string FieldMerkleRoot, IReadOnlyList<(string FieldPath, string Commitment, string LeafSha256)> Leaves) BuildFieldTree(IReadOnlyDictionary<string, string> fieldCommitments)
    {
        int n = fieldCommitments.Count;
        if (n == 0) return ("sha256:" + Convert.ToHexStringLower(SHA256.HashData([])), []);
        var keys = new string[n]; int idx = 0; foreach (string k in fieldCommitments.Keys) keys[idx++] = k;
        Array.Sort(keys, CodePointComparer.Instance);
        var raw = new byte[n][]; var leaves = new (string, string, string)[n];
        for (int i = 0; i < n; i++) { string k = keys[i], c = fieldCommitments[k]; byte[] b = FieldLeafBytes(k, c); raw[i] = b; leaves[i] = (k, c, Convert.ToHexStringLower(b)); }
        return ("sha256:" + Convert.ToHexStringLower(Node(raw)), leaves);
    }
    private static byte[] FieldLeafBytes(string fieldPath, string commitment) { int max = StrictUtf8.GetMaxByteCount(fieldPath.Length) + 1 + StrictUtf8.GetMaxByteCount(commitment.Length); Span<byte> buf = max <= 256 ? stackalloc byte[max] : new byte[max]; int n = StrictUtf8.GetBytes(fieldPath.AsSpan(), buf); buf[n++] = 0x00; n += StrictUtf8.GetBytes(commitment.AsSpan(), buf[n..]); return SHA256.HashData(buf[..n]); }

    /// <summary>Build a selective-disclosure <c>keyledge-field-proof/1</c> document exposing only <paramref name="disclosedPaths"/>.</summary>
    public static JObject BuildFieldProof(IReadOnlyDictionary<string, string> fieldCommitments, IEnumerable<string> disclosedPaths, string eventId, long eventSeq, string eventHash)
    {
        var (root, leaves) = BuildFieldTree(fieldCommitments);
        var hexLeaves = leaves.Select(l => l.LeafSha256).ToArray();
        var idxMap = new Dictionary<string, int>(StringComparer.Ordinal);
        for (int i = 0; i < leaves.Count; i++) idxMap[leaves[i].FieldPath] = i;
        List<JValue> proofs = [];
        foreach (string path in disclosedPaths.Distinct(StringComparer.Ordinal).Order(CodePointComparer.Instance))
        {
            if (!idxMap.TryGetValue(path, out int idx)) throw new KeyledgeFormatException($"unknown field path \"{path}\"");
            var leaf = leaves[idx];
            proofs.Add(new JObject([new("audit_path", JArray.OfStrings(BuildProof(hexLeaves, idx))), new("commitment", new JString(leaf.Commitment)), new("field_path", new JString(leaf.FieldPath)), new("leaf_index", JNumber.Of(idx)), new("leaf_sha256", new JString(leaf.LeafSha256))]));
        }
        return new JObject([new("event_hash", new JString(eventHash)), new("event_id", new JString(eventId)), new("event_seq", JNumber.Of(eventSeq)), new("field_merkle_root", new JString(root)), new("proofs", new JArray(proofs)), new("schema", new JString(WireConstants.FieldProofSchemaV1)), new("tree_size", JNumber.Of(leaves.Count))]);
    }

    /// <summary>Verify every inclusion proof inside a <c>keyledge-field-proof/1</c> document.</summary>
    public static bool VerifyFieldProof(JObject doc, string expectedFieldMerkleRoot)
    {
        string? root = doc.GetString("field_merkle_root");
        if (doc.GetString("schema") != WireConstants.FieldProofSchemaV1 || root != expectedFieldMerkleRoot || !WireValidators.IsPrefixedHex(root, "sha256:")) return false;
        if (doc.GetInt64("tree_size") is not long ts || ts <= 0 || ts > int.MaxValue || doc["proofs"] is not JArray arr || arr.Items.Count == 0) return false;
        foreach (var item in arr.Items)
        {
            if (item is not JObject p || p.GetString("field_path") is not string fp || p.GetString("commitment") is not string cm || p.GetString("leaf_sha256") is not string leaf) return false;
            if (p.GetInt64("leaf_index") is not long idx || idx < 0 || idx >= ts || p["audit_path"] is not JArray ap || ap.Items.Any(x => x is not JString)) return false;
            if (FieldLeafSha256(fp, cm) != leaf || !VerifyProof(leaf, (int)idx, (int)ts, ap.Items.Select(x => ((JString)x).Value).ToArray(), root[7..])) return false;
        }
        return true;
    }

    private static byte[] LeafHash(byte[] d) { Span<byte> b = stackalloc byte[1 + d.Length]; b[0] = 0x00; d.CopyTo(b[1..]); return SHA256.HashData(b); }
    private static byte[] NodeHash(byte[] l, byte[] r) { Span<byte> b = stackalloc byte[1 + l.Length + r.Length]; b[0] = 0x01; l.CopyTo(b[1..]); r.CopyTo(b[(1 + l.Length)..]); return SHA256.HashData(b); }
    private static int Split(int n) { int k = 1; while (k * 2 < n) k *= 2; return k; }
    private static byte[] Node(ReadOnlySpan<byte[]> l) => l.Length == 1 ? LeafHash(l[0]) : NodeHash(Node(l[..Split(l.Length)]), Node(l[Split(l.Length)..]));
    private static void BuildRec(ReadOnlySpan<byte[]> l, int idx, List<string> path) { if (l.Length == 1) return; int k = Split(l.Length); if (idx < k) { BuildRec(l[..k], idx, path); path.Add(Convert.ToHexStringLower(Node(l[k..]))); } else { BuildRec(l[k..], idx - k, path); path.Add(Convert.ToHexStringLower(Node(l[..k]))); } }
    private static bool VerifyRec(byte[] lh, int idx, int sz, ReadOnlySpan<byte[]> sibs, out byte[] h)
    {
        if (sz == 1) { h = lh; return sibs.Length == 0; }
        if (sibs.Length == 0) { h = []; return false; }
        int k = Split(sz); byte[] s = sibs[^1];
        if (idx < k) { if (!VerifyRec(lh, idx, k, sibs[..^1], out var l)) { h = []; return false; } h = NodeHash(l, s); return true; }
        if (!VerifyRec(lh, idx - k, sz - k, sibs[..^1], out var r)) { h = []; return false; }
        h = NodeHash(s, r); return true;
    }
}
