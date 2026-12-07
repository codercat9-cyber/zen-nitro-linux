using System.Net.Http.Json;
using System.Text.Json.Nodes;
using ZenNitro.Core.Model;
using ZenNitro.Core.Parsing;

namespace ZenNitro.Core.Net;

// Cloudflare WARP: бесплатный WireGuard-выход. Регистрируем устройство по API
// клиента 1.1.1.1 (как wgcf), получаем адреса и reserved-байты. Дальше два
// применения:
//   • «WARP напрямую» — профиль для ядра AWG с мусорными пакетами (Jc/Jmin/
//     Jmax): обычный WireGuard к Cloudflare ТСПУ режет по рукопожатию, а
//     мусор перед ним сервер WARP молча выбрасывает — проходит;
//   • «WARP на выходе» — endpoint sing-box с detour через ноду: сайты (ИИ,
//     стриминг) видят адрес Cloudflare, а не дата-центра ноды.
public sealed class WarpAccount
{
    public string Id { get; set; } = "";
    public string Token { get; set; } = "";
    public string PrivateKey { get; set; } = "";
    public string PeerPublicKey { get; set; } = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
    public string V4 { get; set; } = "172.16.0.2";
    public string V6 { get; set; } = "";
    public string Endpoint { get; set; } = "engage.cloudflareclient.com:2408";
    public string EndpointIp { get; set; } = "162.159.192.1";
    public int EndpointPort { get; set; } = 2408;
    public int[] Reserved { get; set; } = { 0, 0, 0 };
    public DateTime CreatedAt { get; set; }

    public bool Valid => PrivateKey.Length > 0 && Id.Length > 0;
}

public static class Warp
{
    // Обе версии API живые (проверено 22.11.2026: на битый ключ отвечают
    // «Invalid public key», а не 404). Вторая — запасная.
    private static readonly (string url, string ver)[] Apis =
    {
        ("https://api.cloudflareclient.com/v0a2158/reg", "a-6.30-2158"),
        ("https://api.cloudflareclient.com/v0a1922/reg", "a-6.11-1922"),
    };

    public static string File => System.IO.Path.Combine(Paths.Data, "warp.json");

    public static WarpAccount? Load()
    {
        try
        {
            if (!System.IO.File.Exists(File)) return null;
            return System.Text.Json.JsonSerializer.Deserialize<WarpAccount>(System.IO.File.ReadAllText(File));
        }
        catch { return null; }
    }

    public static void Save(WarpAccount a)
    {
        Directory.CreateDirectory(Paths.Data);
        System.IO.File.WriteAllText(File, System.Text.Json.JsonSerializer.Serialize(a, J.Pretty));
    }

    // Регистрация. via — клиент через туннель (служебный вход ядра), если он
    // поднят: api.cloudflareclient.com у части операторов режут. Без туннеля —
    // по физической сети, имя нашим DoH и БЕЗ системного прокси: 20.11.2026
    // регистрация падала на мёртвом прокси Karing 127.0.0.1:3067.
    public static async Task<WarpAccount> RegisterAsync(HttpClient? via = null)
    {
        var (priv, pub) = X25519.NewKeyPair();
        using var own = via == null ? NetHttp.Physical(TimeSpan.FromSeconds(20), resolveWithDoh: true) : null;
        var http = via ?? own!;
        string text = "";
        Exception? last = null;
        foreach (var (url, ver) in Apis)
        {
            var body = new JsonObject
            {
                ["key"] = pub, ["install_id"] = "", ["fcm_token"] = "",
                ["tos"] = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ"),
                ["model"] = "PC", ["serial_number"] = "", ["locale"] = "ru_RU"
            };
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Post, url) { Content = JsonContent.Create(body) };
                req.Headers.UserAgent.ParseAdd("okhttp/3.12.1");
                req.Headers.Add("CF-Client-Version", ver);
                using var resp = await http.SendAsync(req);
                text = await resp.Content.ReadAsStringAsync();
                if (resp.IsSuccessStatusCode) { last = null; break; }
                last = new InvalidOperationException($"WARP: HTTP {(int)resp.StatusCode} {text[..Math.Min(160, text.Length)]}");
            }
            catch (Exception e) { last = e; }
        }
        if (last != null) throw last;
        var o = J.ParseObj(text) ?? throw new InvalidOperationException("WARP: ответ не JSON");
        var res = o.O("result") ?? o;
        var cfg = res.O("config");
        var peer = cfg.A("peers")?.FirstOrDefault() as JsonObject;
        var acc = new WarpAccount
        {
            Id = res.S("id"), Token = res.S("token"), PrivateKey = priv,
            PeerPublicKey = peer.S("public_key") is { Length: > 0 } pk ? pk : "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
            V4 = cfg.O("interface").O("addresses").S("v4", "172.16.0.2"),
            V6 = cfg.O("interface").O("addresses").S("v6"),
            CreatedAt = DateTime.Now
        };
        var host = peer.O("endpoint").S("host");
        if (host.Length > 0) acc.Endpoint = host;
        var v4 = peer.O("endpoint").S("v4");
        if (v4.Length > 0) acc.EndpointIp = v4.Split(':')[0];
        var cid = cfg.S("client_id");
        if (B64.TryBytes(cid) is { Length: >= 3 } rb) acc.Reserved = new[] { (int)rb[0], rb[1], rb[2] };
        if (!acc.Valid) throw new InvalidOperationException("WARP: в ответе нет id");
        Save(acc);
        return acc;
    }

    // Профиль для ядра AWG: WARP + мусор перед рукопожатием (S/H — стоковые,
    // иначе сервер Cloudflare не узнает пакеты).
    public static AwgProfile ToAwg(WarpAccount a)
    {
        var addrs = new List<string> { a.V4 + "/32" };
        if (a.V6.Length > 0) addrs.Add(a.V6 + "/128");
        return new AwgProfile
        {
            Name = "Cloudflare WARP",
            PrivateKey = a.PrivateKey,
            Addresses = addrs,
            Dns = new List<string> { "1.1.1.1", "1.0.0.1" },
            Mtu = 1280,
            Junk = new Dictionary<string, string>
            {
                ["jc"] = "4", ["jmin"] = "40", ["jmax"] = "70",
                ["s1"] = "0", ["s2"] = "0", ["h1"] = "1", ["h2"] = "2", ["h3"] = "3", ["h4"] = "4"
            },
            PeerPublicKey = a.PeerPublicKey,
            Endpoint = $"{a.EndpointIp}:{a.EndpointPort}",
            AllowedIps = new List<string> { "0.0.0.0/0", "::/0" },
            Keepalive = 25,
            Raw = ""
        };
    }

    // Endpoint sing-box 1.14 (WireGuard задаётся только через endpoints).
    public static JsonObject ToSingBoxEndpoint(WarpAccount a, string? detour)
    {
        var addr = new JsonArray(a.V4 + "/32");
        if (a.V6.Length > 0) addr.Add(a.V6 + "/128");
        var ep = new JsonObject
        {
            ["type"] = "wireguard", ["tag"] = "warp", ["mtu"] = 1280,
            ["address"] = addr, ["private_key"] = a.PrivateKey,
            ["peers"] = new JsonArray(new JsonObject
            {
                ["address"] = a.EndpointIp, ["port"] = a.EndpointPort, ["public_key"] = a.PeerPublicKey,
                ["allowed_ips"] = J.Arr(new[] { "0.0.0.0/0", "::/0" }),
                ["reserved"] = new JsonArray(a.Reserved[0], a.Reserved[1], a.Reserved[2]),
                ["persistent_keepalive_interval"] = 25
            })
        };
        if (!string.IsNullOrEmpty(detour)) ep["detour"] = detour;
        return ep;
    }

    // Режет ли OpenAI регион выхода. Без ключа живой регион отвечает 401
    // («Missing bearer»), запрещённый — 403 unsupported_country_region_territory.
    // null — не достучались, судить не о чем.
    public static async Task<bool?> AiBlockedAsync(HttpClient http)
    {
        try
        {
            using var r = await http.GetAsync("https://api.openai.com/v1/models");
            var t = await r.Content.ReadAsStringAsync();
            return (int)r.StatusCode == 403 && t.Contains("unsupported_country");
        }
        catch { return null; }
    }

    // Cloudflare trace: адрес, страна и warp=on/off — честная проверка, что
    // выход через WARP реально работает, а не только «включён».
    public static async Task<(string ip, string loc, bool warp)?> TraceAsync(HttpClient http)
    {
        try
        {
            var t = await http.GetStringAsync("https://www.cloudflare.com/cdn-cgi/trace");
            string V(string k) => t.Split('\n').FirstOrDefault(l => l.StartsWith(k + "="))?[(k.Length + 1)..].Trim() ?? "";
            return (V("ip"), V("loc"), V("warp") is "on" or "plus");
        }
        catch { return null; }
    }

    // ИИ-сервисы, которым нужен «чистый» выход (дата-центр ноды они режут).
    public static readonly string[] AiDomains =
    {
        "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "sora.com",
        "anthropic.com", "claude.ai", "claudeusercontent.com",
        "gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com", "bard.google.com",
        "perplexity.ai", "x.ai", "grok.com", "deepseek.com", "mistral.ai", "huggingface.co",
        "copilot.microsoft.com", "midjourney.com", "character.ai", "poe.com", "cursor.sh", "cursor.com",
        // Проверочный домен: trace через туннель покажет warp=on, если WARP на выходе жив.
        "cloudflare.com"
    };
}
