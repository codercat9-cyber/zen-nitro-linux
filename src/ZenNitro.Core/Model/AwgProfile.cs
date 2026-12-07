using System.Text.Json.Serialization;

namespace ZenNitro.Core.Model;

// Профиль AmneziaWG (он же WireGuard при пустой маскировке). Как Android
// model/AwgProfile.kt: маскировка хранится словарём ключей .conf в нижнем
// регистре, исходный текст — в Raw, чтобы пере-разобрать новой версией.
public sealed class AwgProfile
{
    public string Name { get; set; } = "Amnezia";
    public string PrivateKey { get; set; } = "";
    public List<string> Addresses { get; set; } = new();
    public List<string> Dns { get; set; } = new();
    public int Mtu { get; set; } = 1280;
    public int ListenPort { get; set; }
    public Dictionary<string, string> Junk { get; set; } = new();
    public string PeerPublicKey { get; set; } = "";
    public string PresharedKey { get; set; } = "";
    public string Endpoint { get; set; } = "";
    public List<string> AllowedIps { get; set; } = new() { "0.0.0.0/0", "::/0" };
    public int Keepalive { get; set; } = 25;
    public string KeepaliveRange { get; set; } = "";
    public string Raw { get; set; } = "";
    public int Ping { get; set; } = -1;

    public static readonly HashSet<string> Awg3Keys = new()
    {
        "headerprotectionkey", "contentpaddingaddition", "rekeyaftertime", "rekeytimeout",
        "rejectaftertime", "keepalivetimeout", "maxhandshakeattempts", "randomtrailers", "disablecookies"
    };

    public static readonly HashSet<string> LegacyOnly = new() { "j1", "j2", "j3", "itime" };

    [JsonIgnore]
    public string EndpointHost
    {
        get
        {
            var e = Endpoint.Trim();
            var i = e.LastIndexOf(':');
            var h = i > 0 ? e[..i] : e;
            return h.Trim('[', ']');
        }
    }

    [JsonIgnore]
    public int EndpointPort
    {
        get
        {
            var e = Endpoint.Trim();
            var i = e.LastIndexOf(':');
            return i > 0 && int.TryParse(e[(i + 1)..], out var p) ? p : 51820;
        }
    }

    public string Badge()
    {
        if (Junk.Keys.Any(Awg3Keys.Contains)) return "AWG 3";
        if (Junk.ContainsKey("s3") || Junk.ContainsKey("s4") ||
            Junk.Any(kv => kv.Key.Length == 2 && kv.Key[0] == 'h' && kv.Value.Contains('-'))) return "AWG 2.0";
        if (Junk.Keys.Any(k => k.StartsWith('i') || LegacyOnly.Contains(k))) return "AWG 1.5";
        return Junk.Count > 0 ? "AWG 1.0" : "WireGuard";
    }

    public string Display() => $"[{Badge()}]  {Name}  ·  {EndpointHost}";
}
