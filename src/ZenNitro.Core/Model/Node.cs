using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace ZenNitro.Core.Model;

// Одна нода (сервер). Поля и смысл — 1-в-1 с Android model/Node.kt, чтобы
// кеш нод и журналы читались одинаково на обеих платформах.
public sealed class Node
{
    public string Type { get; set; } = "";          // VLESS | VMess | Hysteria2 | TUIC | Trojan | Shadowsocks
    public string Name { get; set; } = "";
    public string Addr { get; set; } = "";
    public int Port { get; set; }
    public string Uuid { get; set; } = "";
    public string Encryption { get; set; } = "";    // VLESS Encryption (только Xray) / VMess security
    public string Auth { get; set; } = "";          // Hysteria2
    public string Password { get; set; } = "";      // Trojan/SS/TUIC
    public string Method { get; set; } = "";        // Shadowsocks
    public string Sni { get; set; } = "";
    public string Pbk { get; set; } = "";           // Reality public key
    public string Sid { get; set; } = "";           // Reality short id
    public string Flow { get; set; } = "";
    public string Transport { get; set; } = "tcp";  // tcp|ws|grpc|xhttp|http|httpupgrade|kcp
    public string Path { get; set; } = "";
    public string Host { get; set; } = "";
    public string ServiceName { get; set; } = "";
    public string Alpn { get; set; } = "";
    public string Security { get; set; } = "tls";
    public string Fp { get; set; } = "";
    public string Obfs { get; set; } = "";          // Hysteria2: salamander|gecko
    public string ObfsPw { get; set; } = "";
    public string Cc { get; set; } = "bbr";         // TUIC congestion control
    public string Mode { get; set; } = "";          // XHTTP mode
    public string Extra { get; set; } = "";         // XHTTP extra (сырой JSON)
    public string Fm { get; set; } = "";            // Xray Finalmask (сырой JSON)
    public string HopPorts { get; set; } = "";      // Hysteria2 порт-хоппинг «20000-50000»
    public string Seed { get; set; } = "";          // mKCP seed
    public string HeaderType { get; set; } = "";    // mKCP маскировка
    public int AlterId { get; set; }
    public bool Insecure { get; set; }
    public string Raw { get; set; } = "";           // готовый конфиг Xray провайдера (нода-группа)

    public string Sub { get; set; } = "";
    public bool Wl { get; set; }
    public int Ping { get; set; } = -1;
    public bool PingExact { get; set; } = true;
    public long PingAt { get; set; }
    public int SilentTries { get; set; }
    public long LastOkAt { get; set; }
    public bool Gone { get; set; }
    public long GoneAt { get; set; }

    public const int SilentLimit = 3;

    [JsonIgnore] public string Key => $"{Type}|{Addr}:{Port}|{Transport}|{Path}|{Uuid}{Password}{Auth}|{Sni}|{Name}";

    public Node Clone() => (Node)MemberwiseClone();

    private string TransportName() => Transport.ToLowerInvariant() switch
    {
        "ws" => "WS",
        "grpc" => "gRPC",
        "xhttp" or "splithttp" => "XHTTP",
        "http" or "h2" => "H2",
        "kcp" or "mkcp" => "mKCP",
        "httpupgrade" => "HU",
        _ => ""
    };

    public string Badge()
    {
        switch (Type)
        {
            case "VLESS":
            {
                var tr = TransportName();
                if (Pbk.Length > 0)
                    return Flow.Contains("vision") ? "Reality-Vision" : tr.Length > 0 ? "Reality-" + tr : "Reality";
                if (tr.Length > 0) return "VLESS-" + tr;
                return Security == "none" ? "VLESS" : "VLESS-TLS";
            }
            case "VMess":
            {
                var tr = TransportName();
                return tr.Length > 0 ? "VMess-" + tr : "VMess";
            }
            case "Hysteria2":
                return Obfs switch { "gecko" => "Hy2-Gecko", "" => "Hysteria2", _ => "Hy2-Salamander" };
            default:
                return Type;
        }
    }

    private static readonly HashSet<string> SupportedTransports = new(StringComparer.OrdinalIgnoreCase)
    {
        "tcp", "ws", "grpc", "http", "h2", "httpupgrade", "xhttp", "splithttp", "kcp", "mkcp"
    };

    public bool Supported() => Type is "VLESS" or "VMess" ? SupportedTransports.Contains(Transport) : Type.Length > 0;

    // QUIC/UDP-нода: проверять её TCP-коннектом бессмысленно.
    public bool Quic() => Type is "Hysteria2" or "TUIC" || Alpn.Split(',').Any(a => a.Trim() == "h3");

    // Белые списки: те же приметы, что на Android.
    private static readonly Regex WlName = new(
        @"бел(ые|ый|ых|ом)\s*спис|(?<![\p{L}])бс(?![\p{L}])|(?<![\p{L}])wl(?![\p{L}])|white\s*-?list",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly string[] Whitelist =
    {
        "userapi.com", "vk.com", "vk.ru", "vkuser", "vkvideo", "mycdn.me",
        "yandex.ru", "yandex.net", "yastatic.net", "mail.ru", "gosuslugi.ru"
    };

    public bool WhitelistNative()
    {
        var n = (Sni.Length > 0 ? Sni : Host).ToLowerInvariant();
        return n.Length > 0 && Whitelist.Any(n.Contains);
    }

    public bool WlNamed() => Wl || WlName.IsMatch(Name) || WlName.IsMatch(Sub);
    public bool WlCapable() => WlNamed() || WhitelistNative();

    public bool WlLike()
    {
        if (WlNamed() || WhitelistNative()) return true;
        var s = (Sni.Length > 0 ? Sni : Host).ToLowerInvariant().TrimEnd('.');
        return s.EndsWith(".ru") || s.EndsWith(".su") || s.EndsWith(".рф") ||
               s.EndsWith(".xn--p1ai") || s == "ok.ru" || s.EndsWith(".ok.ru");
    }

    // Можно ли прикрыть ноду чужим доменом (Reality — нельзя, без TLS — нечем).
    public bool Frontable() => Type == "VLESS" && Pbk.Length == 0 && Security != "none";

    public string PingText()
    {
        if (Ping is > 0 and <= 899) return PingExact ? $"{Ping} мс" : $"~{Ping} мс";
        if (Ping < 0 && LastOkAt > 0) return "✓ была";
        if (Ping < 0 && Quic()) return SilentTries >= SilentLimit ? "нет" : "…";
        return "нет";
    }

    public string Display() => $"[{Badge()}]  {Name}  ·  {PingText()}";
}

public sealed class Subscription
{
    public string Name { get; set; } = "";
    public string Url { get; set; } = "";
}
