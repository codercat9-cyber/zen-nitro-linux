using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;
using ZenNitro.Core.Parsing;

namespace ZenNitro.Core.Engines;

// Управляющий интерфейс sing-box (clash_api): задержка до сервера, трафик,
// переключение selector (fail-closed block → proxy), сброс соединений, версия.
// Порт и секрет — свежие на подъём (порт ClashApi.kt).
public sealed class ClashApi
{
    public int Port { get; private set; } = 9095;
    public string Secret { get; private set; } = "";
    // Без системного прокси: мёртвый прокси чужого VPN (Karing 127.0.0.1:3067)
    // иначе ловил и запросы к нашему же 127.0.0.1 — «Clash API молчит».
    private readonly HttpClient _http = new(new SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(8) };

    public sealed record Conn(string Id, long Down, long Up, string Host, int Port, string Network);

    public async Task<List<Conn>> ConnectionsAsync()
    {
        var res = new List<Conn>();
        try
        {
            using var r = await _http.SendAsync(Req(HttpMethod.Get, "/connections"));
            if (!r.IsSuccessStatusCode) return res;
            var o = J.ParseObj(await r.Content.ReadAsStringAsync());
            foreach (var c in o.A("connections")?.OfType<JsonObject>() ?? Enumerable.Empty<JsonObject>())
            {
                var m = c.O("metadata");
                var host = m.S("host");
                if (host.Length == 0) host = m.S("destinationIP");
                res.Add(new Conn(c.S("id"), long.TryParse(c.S("download"), out var d) ? d : 0, long.TryParse(c.S("upload"), out var u) ? u : 0,
                    host, int.TryParse(m.S("destinationPort"), out var p) ? p : 0, m.S("network")));
            }
        }
        catch { }
        return res;
    }

    private string Base => $"http://127.0.0.1:{Port}";

    public int Claim()
    {
        Secret = PortPool.Token();
        Port = PortPool.Claim(9095, 9115);
        return Port;
    }

    private HttpRequestMessage Req(HttpMethod m, string path)
    {
        var r = new HttpRequestMessage(m, Base + path);
        if (Secret.Length > 0) r.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Secret);
        return r;
    }

    public async Task<bool> AliveAsync()
    {
        try { using var r = await _http.SendAsync(Req(HttpMethod.Get, "/version")); return r.IsSuccessStatusCode; }
        catch { return false; }
    }

    // Переключить selector (например proxy-sel: block → proxy или warp после
    // прохождения health-check). PUT /proxies/<selector> {"name":"<target>"}.
    public async Task<bool> SelectAsync(string selector, string target)
    {
        try
        {
            using var req = Req(HttpMethod.Put, $"/proxies/{Uri.EscapeDataString(selector)}");
            var body = new JsonObject { ["name"] = target }.ToJsonString();
            req.Content = new StringContent(body, Encoding.UTF8, "application/json");
            using var r = await _http.SendAsync(req);
            return r.IsSuccessStatusCode;
        }
        catch { return false; }
    }

    // Текущий выбранный выход в selector (для проверок и диагностики).
    public async Task<string> SelectedAsync(string selector)
    {
        try
        {
            using var r = await _http.SendAsync(Req(HttpMethod.Get, $"/proxies/{Uri.EscapeDataString(selector)}"));
            if (!r.IsSuccessStatusCode) return "";
            var o = J.ParseObj(await r.Content.ReadAsStringAsync());
            return o.S("now");
        }
        catch { return ""; }
    }

    // Сбросить все текущие соединения ядра (WatchBrain Act.Reset / мягкая встряска).
    public async Task<bool> CloseAllConnectionsAsync()
    {
        try
        {
            using var r = await _http.SendAsync(Req(HttpMethod.Delete, "/connections"));
            return r.IsSuccessStatusCode;
        }
        catch { return false; }
    }

    public async Task<int> DelayAsync(string proxy = "proxy", string url = "http://cp.cloudflare.com/generate_204", int timeout = 5000)
    {
        try
        {
            var q = $"/proxies/{Uri.EscapeDataString(proxy)}/delay?timeout={timeout}&url={Uri.EscapeDataString(url)}";
            using var r = await _http.SendAsync(Req(HttpMethod.Get, q));
            if (!r.IsSuccessStatusCode) return -1;
            var body = J.ParseObj(await r.Content.ReadAsStringAsync());
            return body.I("delay", -1);
        }
        catch { return -1; }
    }

    public async Task<(long up, long down, int conns)> TrafficAsync()
    {
        try
        {
            using var r = await _http.SendAsync(Req(HttpMethod.Get, "/connections"));
            if (!r.IsSuccessStatusCode) return (0, 0, 0);
            var o = J.ParseObj(await r.Content.ReadAsStringAsync());
            return (long.TryParse(o.S("uploadTotal"), out var u) ? u : 0,
                    long.TryParse(o.S("downloadTotal"), out var d) ? d : 0,
                    o.A("connections")?.Count ?? 0);
        }
        catch { return (0, 0, 0); }
    }
}
