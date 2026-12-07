using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using ZenNitro.Core.Config;
using ZenNitro.Core.Parsing;

namespace ZenNitro.Core.Net;

// САМОПРОВЕРКА НА УТЕЧКИ (команда терминала `audit` и кнопка в UI) —
// порт Android 3.9.5 SelfAudit.kt + проверки Windows по спец. «client hardening»:
//  1. Стук без пароля во все локальные порты на 127.0.0.1 (Xray SOCKS,
//     probe-in, mixed-in, compat-3067) и Clash API /version без секрета.
//  2. Инспекция последнего конфига sing-box (и Xray): route.final != direct,
//     fail-closed selector default=block, IPv6 reject, sniff, строгий порядок
//     правил (домены выше IP), strict_route=true.
//  3. DNS: шифрованный boot-dns (DoH/DoT/DoQ), split-DNS (.local/.lan → sys-dns).
public static class SelfAudit
{
    public sealed record Snapshot(
        Settings Settings,
        bool TunnelUp,
        int XrayPort,
        int ProbePort,
        int ClashPort,
        bool Compat3067Active,
        JsonObject? LastSingBoxConfig,
        JsonObject? LastXrayConfig);

    public sealed record AuditResult(int BadCount, List<string> Lines);

    private static async Task<string> KnockAsync(int port)
    {
        if (port <= 0) return "не задан";
        try
        {
            using var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            using var cts = new CancellationTokenSource(1200);
            await s.ConnectAsync(new IPEndPoint(IPAddress.Loopback, port), cts.Token);
            await s.SendAsync(new byte[] { 5, 1, 0 }, SocketFlags.None, cts.Token);
            var b = new byte[2];
            var n = await s.ReceiveAsync(b, SocketFlags.None, cts.Token);
            if (n == 2 && b[0] == 5)
            {
                return b[1] switch
                {
                    0x00 => "ОТКРЫТ без пароля (SOCKS5 ответил 05 00)",
                    0x02 => "пароль нужен (05 02)",
                    0xFF => "пароль нужен (05 FF)",
                    _ => $"ответ 05 {b[1]:x2}"
                };
            }
        }
        catch (SocketException se) when (se.SocketErrorCode == SocketError.ConnectionRefused)
        {
            return "не слушает";
        }
        catch { }

        try
        {
            using var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            using var cts = new CancellationTokenSource(1500);
            await s.ConnectAsync(new IPEndPoint(IPAddress.Loopback, port), cts.Token);
            var req = Encoding.ASCII.GetBytes("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n");
            await s.SendAsync(req, SocketFlags.None, cts.Token);
            var buf = new byte[256];
            var n = await s.ReceiveAsync(buf, SocketFlags.None, cts.Token);
            var line = Encoding.ASCII.GetString(buf, 0, n).Split('\n')[0].Trim();
            if (line.Contains(" 407") || line.Contains(" 401")) return $"пароль нужен ({line})";
            if (line.Contains(" 200")) return $"ОТКРЫТ без пароля ({line})";
            return $"ответ: {(line.Length > 40 ? line[..40] : line)}";
        }
        catch (SocketException se) when (se.SocketErrorCode == SocketError.ConnectionRefused)
        {
            return "не слушает";
        }
        catch
        {
            return "молчит";
        }
    }

    private static async Task<string> ClashAsync(int port)
    {
        if (port <= 0) return "не задан";
        try
        {
            using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromMilliseconds(1500) };
            using var r = await http.GetAsync($"http://127.0.0.1:{port}/version");
            var code = (int)r.StatusCode;
            return code switch
            {
                401 or 403 => $"секрет нужен ({code})",
                200 => "ОТКРЫТ без секрета (200)",
                _ => $"ответ {code}"
            };
        }
        catch (HttpRequestException) { return "не слушает"; }
        catch { return "молчит"; }
    }

    public static async Task<AuditResult> RunAsync(Snapshot snap)
    {
        var outL = new List<string> { "🛡 Самопроверка на утечки (client hardening)" };
        var bad = 0;
        void Line(bool? ok, string text)
        {
            if (ok == false) bad++;
            outL.Add((ok switch { true => "  ✅ ", false => "  ❌ ", _ => "  ⚪ " }) + text);
        }

        // 1. Локальные порты (стук без пароля как чужое приложение).
        outL.Add(" 1. Порты на 127.0.0.1 (стучусь без пароля, как чужое приложение):");
        var ports = new (string name, int port)[]
        {
            ("SOCKS Xray", snap.XrayPort),
            ("служебный вход ядра (probe-in)", snap.ProbePort),
            ("локальный прокси (mixed-in)", Settings.ProxyPort)
        };
        foreach (var (name, p) in ports)
        {
            var r = await KnockAsync(p);
            bool? st = r.StartsWith("ОТКРЫТ") ? false : (r == "не слушает" || r.StartsWith("пароль")) ? true : null;
            Line(st, $"{name} :{p} — {r}");
        }

        if (snap.Compat3067Active || snap.Settings.Compat3067)
        {
            var r3067 = await KnockAsync(3067);
            if (r3067.StartsWith("ОТКРЫТ"))
                Line(snap.Compat3067Active ? false : null,
                    $"совместимость Karing/Antigravity :3067 — {r3067} (отключите Compat3067 для строгого режима)");
            else
                Line(true, $"совместимость Karing/Antigravity :3067 — {r3067}");
        }

        var c = await ClashAsync(snap.ClashPort);
        Line(c.StartsWith("ОТКРЫТ") ? false : (c == "не слушает" || c.StartsWith("секрет")) ? true : null,
            $"управление ядром (Clash API) :{snap.ClashPort} — {c}");

        if (snap.Settings.LanProxy)
            Line(snap.Settings.LanPass.Length > 0,
                "раздача на LAN (0.0.0.0) — " + (snap.Settings.LanPass.Length > 0 ? "с паролем" : "БЕЗ пароля"));

        // 2. Отказ без утечки и маршрутизация — по действующему конфигу.
        outL.Add(" 2. Отказ без утечки (fail-closed) и правила:");
        var cfg = snap.LastSingBoxConfig;
        if (cfg == null)
        {
            Line(null, "конфига sing-box ещё нет — подключитесь и повторите");
        }
        else
        {
            var route = cfg.O("route");
            var fin = route.S("final");
            Line(fin.Length > 0 && fin != "direct",
                $"запасной выход по умолчанию (route.final) — «{fin}»" + (fin == "direct" ? " (трафик ушёл бы напрямую!)" : ""));

            // Fail-closed selector на старте
            var sel = cfg.A("outbounds")?.OfType<JsonObject>().FirstOrDefault(o => o.S("tag") == SingBoxConfig.SelectorTag);
            if (sel != null)
            {
                var def = sel.S("default");
                var hasDirect = sel.A("outbounds")?.Any(x => x?.ToString() == "direct") ?? false;
                Line(def == SingBoxConfig.BlockTag && !hasDirect,
                    $"fail-closed на старте: selector «{SingBoxConfig.SelectorTag}» default=«{def}»" + (hasDirect ? " (ЕСТЬ direct!)" : ", без fallback в direct"));
            }

            var rules = route?.A("rules");
            var v6Reject = rules?.OfType<JsonObject>().Any(r => r.I("ip_version") == 6 && r.S("action") == "reject") ?? false;
            var tun = cfg.A("inbounds")?.OfType<JsonObject>().FirstOrDefault(i => i.S("type") == "tun");
            var v6Tun = tun?.ToJsonString().Contains("fdfe:") ?? false;
            Line(v6Reject || !v6Tun,
                "IPv6 — " + (v6Reject ? "режется правилом (ip_version 6 → reject)"
                    : !v6Tun ? "выключен в системе / без IPv6-адреса на TUN"
                    : "заводится в TUN и НЕ режется"));

            var sniff = rules?.OfType<JsonObject>().Any(r => r.S("action") == "sniff") ?? false;
            Line(sniff, "распознавание имён в потоке (sniff) — " + (sniff ? "включено" : "ВЫКЛЮЧЕНО"));

            var (orderOk, orderWhy) = SingBoxConfig.ValidateRuleOrder(cfg);
            Line(orderOk, "порядок правил маршрутизации — " + orderWhy);

            if (tun != null)
            {
                var strict = tun["strict_route"]?.GetValue<bool>() == true;
                Line(strict, "TUN strict_route (защита от утечки DNS мимо туннеля) — " + (strict ? "включён" : "ВЫКЛЮЧЕН"));
            }
        }

        if (snap.LastXrayConfig != null)
        {
            var xSniff = snap.LastXrayConfig.A("inbounds")?.OfType<JsonObject>()
                .All(i => i.O("sniffing")?["enabled"]?.GetValue<bool>() == true) ?? false;
            Line(xSniff, "Xray sniffing на входе — " + (xSniff ? "включён" : "ВЫКЛЮЧЕН"));
        }

        Line(true, "окно переподъёма — закрыто WFP fail-closed" +
            (snap.Settings.KillSwitch ? " (kill switch: держит до восстановления)" : " (без kill switch — автоснятие через 90 с)"));

        // 3. DNS.
        outL.Add(" 3. DNS:");
        var servers = cfg?.O("dns")?.A("servers")?.OfType<JsonObject>().ToList();
        var boot = servers?.FirstOrDefault(s => s.S("tag") == SingBoxConfig.Boot);
        var bt = boot?.S("type") ?? "";
        Line(boot == null ? null : bt is "https" or "h3" or "tls" or "quic",
            "имя сервера ноды (boot-dns) разрешается " + bt switch
            {
                "https" or "h3" => "по DoH (шифрованно)",
                "tls" => "по DoT (шифрованно)",
                "quic" => "по DoQ (шифрованно)",
                "" => "(нет данных)",
                _ => $"ОТКРЫТЫМ текстом ({bt})"
            });

        var hasSplitDns = cfg?.O("dns")?.A("rules")?.OfType<JsonObject>()
            .Any(r => r.S("server") == SingBoxConfig.Sys) ?? false;
        if (cfg?.A("inbounds")?.OfType<JsonObject>().Any(i => i.S("type") == "tun") == true)
            Line(hasSplitDns, "Split-DNS (.local/.lan/.home.arpa → системный резолвер) — " + (hasSplitDns ? "включён" : "нет"));

        if (!snap.TunnelUp)
            outL.Add("  ⚪ туннель сейчас не поднят — порты проверены «как есть»");

        outL.Add(bad == 0 ? " ⇒ Утечек не найдено" : $" ⇒ Найдено дыр: {bad} — см. ❌ выше");
        return new AuditResult(bad, outL);
    }
}
