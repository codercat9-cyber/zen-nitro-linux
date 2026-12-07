using System.Text.Json.Nodes;
using ZenNitro.Core.Config;
using ZenNitro.Core.Net;
using ZenNitro.Core.Parsing;

namespace ZenNitro.Core.Engines;

// xray.exe run -c config.json. SOCKS на случайном порту с паролем и sniffing.
// Имена серверов разрешаем САМИ (DoH мимо туннеля) и кладём в конфиг уже IP —
// иначе Go-резолвер Xray спросит DNS оператора, а тот подменяет.
public sealed class XrayEngine : ProcEngine
{
    protected override string Tag => "Xray";
    public int Port { get; private set; } = 10809;
    public string User { get; private set; } = "";
    public string Pass { get; private set; } = "";
    public volatile bool Respawning;
    public JsonObject? LastConfig { get; private set; }

    private static readonly HashSet<string> Proxy = new() { "vless", "vmess", "trojan", "shadowsocks", "hysteria", "hysteria2", "tuic" };

    public void Claim()
    {
        User = "x" + PortPool.Token(8);
        Pass = PortPool.Token(20);
        Port = PortPool.ClaimRandom(20000, 40000);
    }

    // keepPort — перезапуск ОДНОГО Xray: тот же порт и пароль, sing-box и TUN
    // работают дальше и снова находят Xray, как только он встал.
    public bool Start(JsonObject config, Action<string> onLog, bool keepPort = false)
    {
        Respawning = keepPort;
        try
        {
            Stop();
            if (keepPort)
            {
                for (var i = 0; i < 15 && !PortPool.Free(Port, reuse: true); i++) Thread.Sleep(200);
            }
            else
            {
                var reaped = ReapByName("xray.exe");
                if (reaped > 0) onLog($"♻️ Погасил брошенный Xray ({reaped})");
                Claim();
            }
            WithSocks(config);
            ResolveServers(config, onLog);
            CloudflareSafe(config, onLog);
            XrayConfig.ToFinalmask(config);
            LastConfig = (JsonObject)config.DeepClone();

            Directory.CreateDirectory(Paths.Run);
            var cfg = System.IO.Path.Combine(Paths.Run, "xray.json");
            File.WriteAllText(cfg, config.ToJsonString(J.Pretty));
            try
            {
                Launch(Paths.Xray, new[] { "run", "-c", cfg }, Paths.Cores, line =>
                {
                    if (CoreNoise.IsBenign(line)) return;
                    if (line.Contains("[Warning]") || line.Contains("[Error]") || line.Contains("failed") || line.Contains("started"))
                        onLog("[Xray] " + (line.Length > 200 ? line[..200] : line));
                });
            }
            catch (Exception e) { LastError = e.Message; return false; }
            if (!WaitPort(Port, 30, 200, onLog)) return false;
            WarmUp(onLog);
            return true;
        }
        finally
        {
            Respawning = false;
        }
    }

    private void WithSocks(JsonObject config)
    {
        if (config.A("inbounds") is not { } ins) return;
        foreach (var o in ins.OfType<JsonObject>())
        {
            if (o.S("tag") != "socks-in") continue;
            o["port"] = Port;
            o["listen"] = "127.0.0.1";
            o["settings"] = new JsonObject
            {
                ["udp"] = true, ["auth"] = "password",
                ["accounts"] = new JsonArray(new JsonObject { ["user"] = User, ["pass"] = Pass })
            };
            o["sniffing"] ??= new JsonObject
            {
                ["enabled"] = true,
                ["destOverride"] = J.Arr(new[] { "http", "tls", "quic" })
            };
        }
    }

    // Разрешаем адреса всех выходов параллельно нашим DoH.
    private int ResolveServers(JsonObject config, Action<string> onLog)
    {
        var outs = config.A("outbounds");
        if (outs == null) return 0;
        var spots = new List<(JsonObject outb, JsonObject spot)>();
        foreach (var o in outs.OfType<JsonObject>())
        {
            if (!Proxy.Contains(o.S("protocol"))) continue;
            var s = o.O("settings");
            if (s == null) continue;
            if (s.A("vnext") is { } vn) foreach (var v in vn.OfType<JsonObject>()) spots.Add((o, v));
            if (s.A("servers") is { } sv) foreach (var v in sv.OfType<JsonObject>()) spots.Add((o, v));
            if (s.ContainsKey("address")) spots.Add((o, s));
        }
        var hosts = spots.Select(x => x.spot.S("address")).Where(h => h.Length > 0 && !Physical.IsIp(h)).Distinct().ToList();
        if (hosts.Count == 0) return 0;
        var ips = new Dictionary<string, string?>();
        Parallel.ForEach(hosts, new ParallelOptions { MaxDegreeOfParallelism = 8 }, h =>
        {
            var ip = Resolver.Resolve(h);
            lock (ips) ips[h] = ip;
        });
        var done = 0;
        foreach (var (outb, spot) in spots)
        {
            var host = spot.S("address");
            if (!ips.TryGetValue(host, out var ip) || ip == null) continue;
            var ss = outb.O("streamSettings");
            var tls = ss.O("tlsSettings");
            var sni = tls.S("serverName");
            if (tls != null && sni.Length == 0) tls["serverName"] = host;
            if (sni.Length == 0)
                foreach (var k in new[] { "wsSettings", "httpupgradeSettings", "xhttpSettings", "splithttpSettings" })
                {
                    var t = ss.O(k);
                    if (t == null) continue;
                    var hdr = t.O("headers").S("Host");
                    if (t.S("host").Length == 0 && hdr.Length == 0) t["host"] = host;
                }
            spot["address"] = ip;
            done++;
        }
        if (hosts.Count == 1) onLog($"🔎 {hosts[0]} → {ips[hosts[0]] ?? "не найден"}");
        else onLog($"🔎 Адреса серверов группы: {ips.Values.Count(v => v != null)} из {hosts.Count}");
        return done;
    }

    private static void CloudflareSafe(JsonObject config, Action<string> onLog)
    {
        var o = config.A("outbounds")?.OfType<JsonObject>().FirstOrDefault();
        var addr = o.O("settings").A("vnext")?.FirstOrDefault().S("address") ?? "";
        var tls = o.O("streamSettings").O("tlsSettings");
        if (tls == null) return;
        var fp = tls.S("fingerprint");
        if (!Cloudflare.Owns(addr) || !Cloudflare.Risky(fp)) return;
        tls["fingerprint"] = Cloudflare.SafeFp;
        onLog($"☁️ Нода за Cloudflare — отпечаток {Cloudflare.SafeFp} вместо {(fp.Length > 0 ? fp : "стандартного")}");
    }

    // Прогрев: первый XHTTP-запрос дорогой (xmux-сессия до 5 с) — делаем сами,
    // чтобы живая нода не записалась в мёртвые из-за короткого таймаута проверки.
    private void WarmUp(Action<string> onLog)
    {
        try
        {
            var t = Environment.TickCount64;
            using var http = NetHttp.ViaProxy(Port, User, Pass, TimeSpan.FromSeconds(12));
            var r = http.GetAsync("http://cp.cloudflare.com/generate_204").GetAwaiter().GetResult();
            onLog($"🔥 Прогрев Xray: HTTP {(int)r.StatusCode} за {Environment.TickCount64 - t} мс");
        }
        catch (Exception e) { onLog($"⚠️ Прогрев Xray не прошёл: {e.Message}"); }
    }

    public string Version()
    {
        try
        {
            var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(Paths.Xray, "version")
            { RedirectStandardOutput = true, UseShellExecute = false, CreateNoWindow = true })!;
            var o = p.StandardOutput.ReadToEnd(); p.WaitForExit();
            var m = System.Text.RegularExpressions.Regex.Match(o, @"Xray ([0-9.]+)");
            return m.Success ? m.Groups[1].Value : "?";
        }
        catch { return "?"; }
    }
}
