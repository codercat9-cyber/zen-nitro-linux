using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using ZenNitro.Core.Model;
using ZenNitro.Core.Net;
using ZenNitro.Core.Parsing;

namespace ZenNitro.Core;

// Загрузка и разбор подписок (порт Subscriptions.kt): спрашиваем панель
// несколькими именами клиентов и СКЛАДЫВАЕМ ответы, шлём HWID для панелей с
// лимитом устройств, заглушки (0.0.0.0, «приложение не поддерживается») —
// не ноды, а надпись на полке.
public static class Subscriptions
{
    public static string Version = "3.9.8";
    // Имя системы для журнала, терминала и заголовков подписки.
    public static string Os => OperatingSystem.IsWindows() ? "Windows" : "Linux";

    private static readonly string[] UnionAgents = { "ZenNitro/{v}", "Hiddify/2.5.7", "v2rayNG/1.9.16", "Happ/4.3.0" };
    private static readonly string[] Agents =
    {
        "Happ/4.3.0", "v2rayNG/1.9.16", "v2rayN/6.42", "Streisand/1.6.30", "Shadowrocket/2.2.ardo",
        "sing-box/1.11.0", "NekoBox/1.3.1",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126 Safari/537.36"
    };

    public static readonly ConcurrentDictionary<string, string> Titles = new();
    public static readonly ConcurrentDictionary<string, string> Stubs = new();
    public static readonly ConcurrentDictionary<string, string> Info = new();
    public static readonly List<string> Report = new();
    public static readonly List<string> Unparsed = new();
    public static string SubDns = "";
    public static string LastAgent = "";

    // Подписки качаем по физической сети, пока туннель не доказан живым
    // (мёртвый туннель не должен мешать скачать то, что его починит).
    public static Func<bool> TunnelProven { get; set; } = () => false;

    private static readonly HttpClient Direct = NetHttp.Physical(TimeSpan.FromSeconds(30), resolveWithDoh: true);
    private static readonly HttpClient Plain = new(new SocketsHttpHandler { AutomaticDecompression = DecompressionMethods.All, UseProxy = false })
    { Timeout = TimeSpan.FromSeconds(30) };

    private static HttpClient Client() => TunnelProven() ? Plain : Direct;

    public static async Task<List<Node>> LoadAllAsync(IEnumerable<Subscription> subs, IEnumerable<string> manual, IEnumerable<string> wl, CancellationToken ct = default)
    {
        lock (Report) Report.Clear();
        lock (Unparsed) Unparsed.Clear();
        Stubs.Clear();
        var nodes = new List<Node>();
        foreach (var s in subs)
        {
            AddReport($"▪ {s.Name}");
            var part = await FetchOneAsync(s.Url, ct);
            var name = s.Name;
            if (Titles.TryGetValue(s.Url, out var t) && t.Length > 0 && AutoNamed(s)) { name = t; s.Name = t; AddReport($"   ✏️ называю «{t}»"); }
            foreach (var n in part) n.Sub = name;
            nodes.AddRange(part);
        }
        foreach (var l in manual)
            if (Links.Parse(l) is { } n) { n.Sub = "Свои ссылки"; nodes.Add(n); }
        foreach (var l in wl)
            if (Links.Parse(l) is { } n) { n.Sub = "Аварийные"; n.Wl = true; nodes.Add(n); }
        return nodes.OrderBy(n => n.Sub).ThenBy(n => n.Badge()).ToList();
    }

    private static void AddReport(string s) { lock (Report) Report.Add(s); }

    private static bool AutoNamed(Subscription s)
    {
        if (!Uri.TryCreate(s.Url.Trim(), UriKind.Absolute, out var u)) return false;
        return s.Name == u.Host || Regex.IsMatch(s.Name, "^" + Regex.Escape(u.Host) + @" \(\d+\)$");
    }

    private static string MergeKey(Node n)
    {
        var plain = new string(n.Name.Where(char.IsLetterOrDigit).ToArray()).ToLowerInvariant();
        return $"{n.Type}|{n.Addr}:{n.Port}|{n.Transport}|{n.Path}|{n.Uuid}{n.Password}{n.Auth}|{n.Sni}|{plain}";
    }

    public static async Task<List<Node>> FetchOneAsync(string url, CancellationToken ct = default)
    {
        var u = url.Trim();
        if (Links.LooksLikeLink(u)) return Links.Parse(u) is { } one ? new List<Node> { one } : new List<Node>();

        var tasks = UnionAgents.Select(a => a.Replace("{v}", Version)).Select(async a => (agent: a, res: await GetAsync(u, a, ct))).ToList();
        var union = await Task.WhenAll(tasks);
        if (union.All(x => x.res == null)) { AddReport("   ✖ не ответил никто — нет связи с панелью"); return new(); }
        if (Info.TryGetValue(u, out var info)) AddReport($"   📊 {info}");

        var merged = new Dictionary<string, Node>();
        var gotFrom = new List<string>();
        foreach (var (agent, res) in union)
        {
            var shortName = agent.Split('/')[0];
            if (res == null) { AddReport($"   {shortName}: не ответил"); continue; }
            var (code, body) = res.Value;
            var (part, stub) = Decode(body);
            AddReport($"   {shortName}: HTTP {code}, {body.Length} симв. → {part.Count} нод");
            if (body.TrimStart().StartsWith('{') || body.TrimStart().StartsWith('['))
                foreach (var g in XrayConfigParser.Groups(body).Take(6)) AddReport($"   ⚖ {g}");
            if (part.Count == 0 && stub.Length > 0) { AddReport($"   ↳ заглушка панели: {stub}"); Stubs[u] = stub; }
            else if (part.Count == 0 && body.Trim().Length > 0)
                AddReport($"   ↳ не разобрано, начало: {body.Trim()[..Math.Min(110, body.Trim().Length)].Replace('\n', '⏎').Replace('\r', ' ')}");
            if (part.Count == 0) continue;
            gotFrom.Add(shortName);
            foreach (var n in part)
            {
                var k = MergeKey(n);
                if (!merged.TryGetValue(k, out var had)) merged[k] = n;
                else if (had.Raw.Length == 0 && n.Raw.Length > 0) had.Raw = n.Raw;
            }
        }
        if (merged.Count > 0) { LastAgent = string.Join("+", gotFrom); Stubs.TryRemove(u, out _); return merged.Values.ToList(); }

        foreach (var agent in Agents)
        {
            var r = await GetAsync(u, agent, ct);
            if (r == null || r.Value.body.Trim().Length == 0) return new();
            var (nodes, _) = Decode(r.Value.body);
            if (nodes.Count > 0) { LastAgent = agent.Split('/')[0]; Stubs.TryRemove(u, out _); return nodes; }
        }
        return new();
    }

    private static string Hwid(string url)
    {
        var host = Uri.TryCreate(url, UriKind.Absolute, out var u) ? u.Host : "";
        var h = SHA256.HashData(Encoding.UTF8.GetBytes($"zen|{Store.DeviceId()}|{host}"));
        return Convert.ToHexString(h, 0, 8).ToLowerInvariant();
    }

    private static async Task<(int code, string body)?> GetAsync(string url, string agent, CancellationToken ct)
    {
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            req.Headers.TryAddWithoutValidation("User-Agent", agent);
            req.Headers.TryAddWithoutValidation("Accept", "*/*");
            req.Headers.TryAddWithoutValidation("x-hwid", Hwid(url));
            req.Headers.TryAddWithoutValidation("x-device-os", Os);
            req.Headers.TryAddWithoutValidation("x-ver-os", Environment.OSVersion.Version.ToString());
            req.Headers.TryAddWithoutValidation("x-device-model", "PC");
            using var resp = await Client().SendAsync(req, ct);
            var title = Header(resp, "profile-title");
            if (title.Length > 0) Titles[url] = TitleOf(title);
            var ui = Header(resp, "subscription-userinfo");
            if (ui.Length > 0 && UserInfo(ui, title) is { } i) Info[url] = i;
            return ((int)resp.StatusCode, await resp.Content.ReadAsStringAsync(ct));
        }
        catch { return null; }
    }

    private static string Header(HttpResponseMessage r, string name) =>
        r.Headers.TryGetValues(name, out var v) ? v.FirstOrDefault() ?? "" :
        r.Content.Headers.TryGetValues(name, out var c) ? c.FirstOrDefault() ?? "" : "";

    private static string TitleOf(string raw)
    {
        var t = raw.StartsWith("base64:") ? B64.TryText(raw[7..]) ?? "" : raw;
        t = Regex.Replace(t, @"\s*-:\d+\s*$", "").Trim();
        return t.Length > 40 ? t[..40] : t;
    }

    // «upload=0; download=20143; total=5368709120; expire=1797890054» →
    // «0,0 из 5,0 ГБ · до 23.12.2026».
    private static string? UserInfo(string raw, string title)
    {
        var parts = raw.Split(';').Select(x => x.Trim().Split('=')).Where(kv => kv.Length == 2)
            .ToDictionary(kv => kv[0].Trim(), kv => kv[1].Trim());
        long L(string k) => parts.TryGetValue(k, out var v) && long.TryParse(v, out var l) ? l : 0;
        var used = L("upload") + L("download");
        var total = L("total");
        var exp = L("expire");
        var res = new List<string>();
        var name = title.Length > 0 ? TitleOf(title) : "";
        if (name.Length > 0) res.Add($"«{name}»");
        if (total > 0) res.Add($"{used / 1073741824.0:0.0} из {total / 1073741824.0:0.0} ГБ");
        else if (used > 0) res.Add($"{used / 1073741824.0:0.0} ГБ · безлимит");
        if (exp > 0) res.Add("до " + DateTimeOffset.FromUnixTimeSeconds(exp).LocalDateTime.ToString("dd.MM.yyyy"));
        return res.Count == 0 ? null : string.Join(" · ", res);
    }

    private static readonly HashSet<string> FakeHosts = new() { "0.0.0.0", "127.0.0.1", "::", "::1", "localhost", "" };
    private static bool Placeholder(Node n) => FakeHosts.Contains(n.Addr.Trim('[', ']')) || n.Addr.StartsWith("127.") || n.Port <= 1;

    // Тело подписки → ноды. Конфиг sing-box проверяем ПЕРВЫМ (у него тоже
    // есть «outbounds», и проверка Xray приняла бы его за свой).
    public static (List<Node> nodes, string stub) Decode(string body)
    {
        if (SingBoxConfigParser.LooksLike(body))
        {
            var fromBox = SingBoxConfigParser.Parse(body).Where(n => !Placeholder(n)).ToList();
            if (fromBox.Count > 0) { SubDns = SingBoxConfigParser.DnsFrom(body) ?? SubDns; return (fromBox, ""); }
        }
        if (XrayConfigParser.LooksLikeConfig(body))
        {
            var all = XrayConfigParser.Parse(body);
            var real = all.Where(n => !Placeholder(n)).ToList();
            if (real.Count > 0) { SubDns = XrayConfigParser.DnsFrom(body) ?? SubDns; return (real, ""); }
            var stubName = XrayConfigParser.StubName(body) ?? string.Join(" · ", all.Select(n => n.Name.Trim()));
            return (new(), stubName.Length > 200 ? stubName[..200] : stubName);
        }
        var direct = new Regex("(vless|vmess|hysteria2|hy2|tuic|trojan|ss)://");
        var text = direct.IsMatch(body) ? body : B64.TryText(body.Trim()) ?? body;
        var outList = new List<Node>();
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0) continue;
            var n = Links.Parse(line);
            if (n != null) { outList.Add(n); continue; }
            if (line.Contains("://")) lock (Unparsed) { var s = Links.SafeShape(line); if (!Unparsed.Contains(s)) Unparsed.Add(s); }
        }
        var realNodes = outList.Where(n => !Placeholder(n)).ToList();
        var stub = realNodes.Count == 0 && outList.Count > 0 ? string.Join(" · ", outList.Select(n => n.Name.Trim())) : "";
        return (realNodes, stub.Length > 200 ? stub[..200] : stub);
    }
}
