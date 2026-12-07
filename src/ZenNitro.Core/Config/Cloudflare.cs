using System.Net;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace ZenNitro.Core.Config;

// ТСПУ глушит «хромовое» приветствие TLS (с постквантовым ключом) по дороге
// к адресам Cloudflare — для нод за CDN берём отпечаток без ключа.
public static class Cloudflare
{
    public const string SafeFp = "android";
    private static readonly HashSet<string> Safe = new() { "android", "edge", "ios" };

    public static bool Risky(string? fp) => string.IsNullOrEmpty(fp) || !Safe.Contains(fp.ToLowerInvariant());

    private static readonly (byte[] net, int bits)[] Nets = new[]
    {
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
        "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
        "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
        "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
        "2a06:98c0::/29", "2c0f:f248::/32"
    }.Select(c => { var p = c.Split('/'); return (IPAddress.Parse(p[0]).GetAddressBytes(), int.Parse(p[1])); }).ToArray();

    public static bool Owns(string ip)
    {
        if (!IPAddress.TryParse(ip.Trim('[', ']'), out var a)) return false;
        var b = a.GetAddressBytes();
        foreach (var (net, bits) in Nets)
        {
            if (net.Length != b.Length) continue;
            var left = bits; var i = 0; var ok = true;
            while (left > 0)
            {
                var mask = left >= 8 ? 0xFF : (0xFF << (8 - left)) & 0xFF;
                if ((b[i] & mask) != (net[i] & mask)) { ok = false; break; }
                left -= 8; i++;
            }
            if (ok) return true;
        }
        return false;
    }
}

// «Как у Amnezia» — шум перед рукопожатием для UDP-нод через Xray (маска
// finalmask noise). Приманки берутся из AWG-профилей человека, каждая
// проверяется по той же грамматике, что и ядро (битая роняет конфиг).
public static class AwgBait
{
    private static readonly Regex Tag = new(@"<\s*([a-z]+)(?:\s+([^>]*?))?\s*>", RegexOptions.Compiled);
    private static readonly Regex Size = new(@"^\d{1,5}(-\d{1,5})?$", RegexOptions.Compiled);

    public static bool Valid(string exp)
    {
        if (string.IsNullOrWhiteSpace(exp) || exp.Length > 8192) return false;
        var last = 0; var count = 0;
        foreach (Match m in Tag.Matches(exp))
        {
            if (!string.IsNullOrWhiteSpace(exp[last..m.Index])) return false;
            last = m.Index + m.Length;
            count++;
            var key = m.Groups[1].Value;
            var arg = m.Groups[2].Value.Trim();
            switch (key)
            {
                case "b":
                    var hex = Regex.Replace(arg, @"\s", "");
                    if (hex.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) hex = hex[2..];
                    if (hex.Length == 0 || hex.Length % 2 != 0 || !hex.All(Uri.IsHexDigit)) return false;
                    break;
                case "r" or "rc" or "rd":
                    if (!Size.IsMatch(arg)) return false;
                    var parts = arg.Split('-').Select(int.Parse).ToArray();
                    if (parts[^1] > 65535 || parts[0] > parts[^1]) return false;
                    break;
                case "t" or "c" or "n":
                    if (arg.Length > 0) return false;
                    break;
                default:
                    return false;
            }
        }
        return count > 0 && string.IsNullOrWhiteSpace(exp[last..]);
    }

    public static List<string> FromProfiles(IEnumerable<Model.AwgProfile> profiles) =>
        profiles.SelectMany(p => Enumerable.Range(1, 5).Select(i => p.Junk.GetValueOrDefault($"i{i}")).Where(x => x != null).Cast<string>())
            .Select(x => x.Trim()).Where(Valid).Distinct().Take(3).ToList();

    public static JsonObject NoiseMask(IEnumerable<string> baits)
    {
        var items = new JsonArray();
        foreach (var b in baits) items.Add(new JsonObject { ["type"] = "exp", ["packet"] = b, ["delay"] = "5-15" });
        for (var i = 0; i < 3; i++) items.Add(new JsonObject { ["rand"] = "40-120", ["delay"] = "5-15" });
        return new JsonObject
        {
            ["type"] = "noise",
            ["settings"] = new JsonObject { ["reset"] = "30-60", ["noise"] = items }
        };
    }
}
