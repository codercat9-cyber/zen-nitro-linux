using System.Text;

namespace ZenNitro.Core.Parsing;

// base64 любой масти: обычный, url-safe, без паддинга, с переносами строк.
public static class B64
{
    public static byte[]? TryBytes(string s)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        var sb = new StringBuilder(s.Length + 4);
        foreach (var c in s)
        {
            if (c is '\r' or '\n' or ' ' or '\t') continue;
            sb.Append(c switch { '-' => '+', '_' => '/', _ => c });
        }
        var t = sb.ToString().TrimEnd('=');
        switch (t.Length % 4)
        {
            case 1: return null;
            case 2: t += "=="; break;
            case 3: t += "="; break;
        }
        try { return Convert.FromBase64String(t); } catch (FormatException) { return null; }
    }

    public static string? TryText(string s)
    {
        var b = TryBytes(s);
        if (b == null) return null;
        try { return new UTF8Encoding(false, true).GetString(b); } catch (DecoderFallbackException) { return null; }
    }

    // base64 (как в .conf WireGuard) → hex (как хочет UAPI).
    public static string ToHex(string b64)
    {
        var b = TryBytes(b64);
        return b == null ? "" : Convert.ToHexString(b).ToLowerInvariant();
    }
}
