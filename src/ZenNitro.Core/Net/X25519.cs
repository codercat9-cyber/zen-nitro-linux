using System.Numerics;
using System.Security.Cryptography;

namespace ZenNitro.Core.Net;

// X25519 (RFC 7748) — ключи WireGuard для WARP. В .NET встроенного нет;
// лестница Монтгомери на BigInteger: медленно, но ключ нужен один раз.
public static class X25519
{
    private static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;
    private static readonly BigInteger A24 = 121665;

    private static BigInteger Mod(BigInteger a) { var r = a % P; return r.Sign < 0 ? r + P : r; }
    private static BigInteger Inv(BigInteger a) => BigInteger.ModPow(a, P - 2, P);

    private static BigInteger DecodeLE(byte[] b) => new(b, isUnsigned: true, isBigEndian: false);

    private static byte[] EncodeLE(BigInteger v)
    {
        var raw = v.ToByteArray(isUnsigned: true, isBigEndian: false);
        var res = new byte[32];
        Array.Copy(raw, res, Math.Min(32, raw.Length));
        return res;
    }

    public static byte[] ScalarMult(byte[] scalar, byte[] u)
    {
        var k = (byte[])scalar.Clone();
        k[0] &= 248; k[31] &= 127; k[31] |= 64;
        var uc = (byte[])u.Clone();
        uc[31] &= 127;
        var x1 = DecodeLE(uc);
        var kk = DecodeLE(k);
        BigInteger x2 = 1, z2 = 0, x3 = x1, z3 = 1;
        var swap = 0;
        for (var t = 254; t >= 0; t--)
        {
            var kt = (int)((kk >> t) & 1);
            swap ^= kt;
            if (swap == 1) { (x2, x3) = (x3, x2); (z2, z3) = (z3, z2); }
            swap = kt;
            var a = Mod(x2 + z2); var aa = Mod(a * a);
            var b = Mod(x2 - z2); var bb = Mod(b * b);
            var e = Mod(aa - bb);
            var c = Mod(x3 + z3); var d = Mod(x3 - z3);
            var da = Mod(d * a); var cb = Mod(c * b);
            x3 = Mod((da + cb) * (da + cb));
            z3 = Mod(x1 * Mod((da - cb) * (da - cb)));
            x2 = Mod(aa * bb);
            z2 = Mod(e * Mod(aa + A24 * e));
        }
        if (swap == 1) { (x2, x3) = (x3, x2); (z2, z3) = (z3, z2); }
        return EncodeLE(Mod(x2 * Inv(z2)));
    }

    public static (string priv, string pub) NewKeyPair()
    {
        var priv = RandomNumberGenerator.GetBytes(32);
        priv[0] &= 248; priv[31] &= 127; priv[31] |= 64;
        var basePoint = new byte[32]; basePoint[0] = 9;
        var pub = ScalarMult(priv, basePoint);
        return (Convert.ToBase64String(priv), Convert.ToBase64String(pub));
    }
}
