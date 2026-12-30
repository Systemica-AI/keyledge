using System.Numerics;
using System.Security.Cryptography;

namespace Keyledge.Wire;

/// <summary>Pure zero-dependency RFC 8032 Ed25519 signature generation and verification.</summary>
public static class Ed25519
{
    private static readonly BigInteger P = (BigInteger.One << 255) - 19;
    private static readonly BigInteger L = (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493", System.Globalization.CultureInfo.InvariantCulture);
    private static readonly BigInteger D = Mod(-121665 * Inv(121666)), D2 = Mod(2 * D), SqrtM1 = BigInteger.ModPow(2, (P - 1) >> 2, P);
    private static readonly Pt Neutral = new(0, 1, 1, 0), BasePt = MakeBase();
    private readonly record struct Pt(BigInteger X, BigInteger Y, BigInteger Z, BigInteger T);

    /// <summary>Derive the 32-byte RFC 8032 public key from a 32-byte private seed.</summary>
    public static byte[] PublicKeyFromSeed(ReadOnlySpan<byte> seed32)
    {
        if (seed32.Length != 32) throw new ArgumentException("Ed25519 seed must be 32 bytes", nameof(seed32));
        return Encode(Mul(Clamp(SHA512.HashData(seed32).AsSpan(0, 32)), BasePt));
    }

    /// <summary>Produce a deterministic 64-byte RFC 8032 Ed25519 signature.</summary>
    public static byte[] Sign(ReadOnlySpan<byte> seed32, ReadOnlySpan<byte> message)
    {
        if (seed32.Length != 32) throw new ArgumentException("Ed25519 seed must be 32 bytes", nameof(seed32));
        byte[] h = SHA512.HashData(seed32);
        BigInteger a = Clamp(h.AsSpan(0, 32));
        byte[] pub = Encode(Mul(a, BasePt)), sig = new byte[64];
        BigInteger r = HashModL(h.AsSpan(32, 32), message);
        byte[] rEnc = Encode(Mul(r, BasePt));
        BigInteger s = (r + HashModL(rEnc, pub, message) * a) % L;
        rEnc.CopyTo(sig, 0); WriteLe32(s, sig.AsSpan(32, 32));
        return sig;
    }

    /// <summary>Verify a 64-byte RFC 8032 Ed25519 signature against a 32-byte public key.</summary>
    public static bool Verify(ReadOnlySpan<byte> publicKey32, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature64)
    {
        if (publicKey32.Length != 32 || signature64.Length != 64 || !TryDecode(publicKey32, out var a) || !TryDecode(signature64[..32], out var r)) return false;
        BigInteger s = new(signature64[32..64], isUnsigned: true, isBigEndian: false);
        if (s >= L) return false;
        var lhs = Mul(s, BasePt); var rhs = Add(r, Mul(HashModL(signature64[..32], publicKey32, message), a));
        return Mod(lhs.X * rhs.Z - rhs.X * lhs.Z) == 0 && Mod(lhs.Y * rhs.Z - rhs.Y * lhs.Z) == 0;
    }

    private static Pt MakeBase() { BigInteger by = Mod(4 * Inv(5)), bx = RecoverX(by, 0)!.Value; return new(bx, by, 1, Mod(bx * by)); }
    private static BigInteger Mod(BigInteger x) { var r = x % P; return r.Sign < 0 ? r + P : r; }
    private static BigInteger Inv(BigInteger x) => BigInteger.ModPow(Mod(x), P - 2, P);
    private static BigInteger Clamp(ReadOnlySpan<byte> low32) { Span<byte> c = stackalloc byte[32]; low32.CopyTo(c); c[0] &= 248; c[31] = (byte)((c[31] & 127) | 64); return new(c, isUnsigned: true, isBigEndian: false); }
    private static BigInteger HashModL(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b, ReadOnlySpan<byte> c = default) { byte[] buf = new byte[a.Length + b.Length + c.Length]; a.CopyTo(buf); b.CopyTo(buf.AsSpan(a.Length)); c.CopyTo(buf.AsSpan(a.Length + b.Length)); return new BigInteger(SHA512.HashData(buf), isUnsigned: true, isBigEndian: false) % L; }
    private static Pt Add(Pt p, Pt q) { BigInteger a = Mod((p.Y - p.X) * (q.Y - q.X)), b = Mod((p.Y + p.X) * (q.Y + q.X)), c = Mod(p.T * D2 * q.T), d = Mod(p.Z * 2 * q.Z), e = Mod(b - a), f = Mod(d - c), g = Mod(d + c), h = Mod(b + a); return new(Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h)); }
    private static Pt Mul(BigInteger k, Pt pt) { Pt acc = Neutral, add = pt; while (k > 0) { if (!k.IsEven) acc = Add(acc, add); add = Add(add, add); k >>= 1; } return acc; }
    private static byte[] Encode(Pt pt) { BigInteger zi = Inv(pt.Z), x = Mod(pt.X * zi), y = Mod(pt.Y * zi); byte[] o = new byte[32]; WriteLe32(y, o); if (!x.IsEven) o[31] |= 0x80; return o; }
    private static bool TryDecode(ReadOnlySpan<byte> enc, out Pt pt) { Span<byte> c = stackalloc byte[32]; enc.CopyTo(c); int sign = (c[31] >> 7) & 1; c[31] &= 0x7F; BigInteger y = new(c, isUnsigned: true, isBigEndian: false); if (y >= P || RecoverX(y, sign) is not BigInteger x) { pt = Neutral; return false; } pt = new(x, y, 1, Mod(x * y)); return true; }
    private static BigInteger? RecoverX(BigInteger y, int sign) { BigInteger y2 = Mod(y * y), u = Mod(y2 - 1), v = Mod(D * y2 + 1), v3 = Mod(v * v * v), v7 = Mod(v3 * v3 * v), x = Mod(u * v3 * BigInteger.ModPow(Mod(u * v7), (P - 5) >> 3, P)), vx2 = Mod(v * x * x); if (vx2 != u) { if (vx2 != Mod(-u)) return null; x = Mod(x * SqrtM1); } if (x.IsZero && sign == 1) return null; return (x.IsEven ? 0 : 1) != sign ? P - x : x; }
    private static void WriteLe32(BigInteger v, Span<byte> dst) { dst.Clear(); v.TryWriteBytes(dst, out _, isUnsigned: true, isBigEndian: false); }
}
