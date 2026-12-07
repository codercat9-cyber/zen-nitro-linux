using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ZenNitro.Core.Model;
using ZenNitro.Core.Net;
using ZenNitro.Core.Parsing;

namespace ZenNitro.Core.Config;

// Всё, что нужно сборщику на один подъём. Порты и пароли — свежие на каждый
// подъём (ClashApi/LocalProbe/Xray на Android), здесь их кладём сразу.
public sealed class BoxOptions
{
    public Node? Node;
    public bool Geo;
    public bool AdBlock = true;
    public bool Ipv6;
    public bool Armor = true;
    public bool AntiMl = true;             // случайный keepalive (против метронома 30/15 с)
    public bool FakeIp;                    // быстрый DNS Fake-IP (по умолчанию выкл.)
    public bool StartBlocked = true;       // fail-closed на старте: selector стоит на block до прохождения ProbeAsync
    public bool ViaXray;
    public int XrayPort;
    public string XrayUser = "", XrayPass = "";
    public bool ProxyMode;                 // только прокси, без TUN
    public bool LocalProxy;                // TUN + прокси
    public bool SystemProxy;               // в режиме прокси прописать системный прокси Windows
    public string FrontDomain = "";
    public int HyDown, HyUp;
    public IReadOnlyCollection<string> BypassApps = Array.Empty<string>();
    public IReadOnlyCollection<string> DirectProcesses = Array.Empty<string>();
    public IReadOnlyCollection<string> UserBlock = Array.Empty<string>();
    public IReadOnlyCollection<string> UserProxy = Array.Empty<string>();
    public IReadOnlyCollection<string> UserDirect = Array.Empty<string>();
    public bool LanProxy;
    public string LanUser = "zen", LanPass = "";
    public string LocalUser = "", LocalPass = "";
    public string DohUrl = "https://9.9.9.9/dns-query";
    public string DirectDohUrl = "https://9.9.9.9/dns-query";
    public int ClashPort;
    public string ClashSecret = "";
    public int ProbePort;
    public string ProbeUser = "", ProbePass = "";
    public string TunStack = "auto";
    public bool BlockQuic = true;
    public string Fingerprint = "edge";
    public bool AllowHeavy;                // человек сам выбрал chrome/firefox — тяжёлое приветствие не трогаем
    public bool Pq;                        // сервер REALITY ≥ 26.9 требует X25519MLKEM768 — полный Chrome (LightHello.PqRefused)
    public string RulesDir = "";
    public string ServerIp = "";           // адрес ноды, разрешённый заранее нашим DoH
    public Net.WarpAccount? Warp;          // WARP на выходе ноды (detour через proxy)
    public bool WarpAll;                   // весь трафик → нода → WARP
    public bool WarpAi;                    // только ИИ-сервисы → нода → WARP
    public string TunName = Physical.TunName;
    public bool TunIpv6 = true;            // IPv6-адрес на TUN (нет, если IPv6 в системе выключен)
    public bool Compat3067;                // вход 127.0.0.1:3067 для программ, настроенных под Karing
}

// Конфиг sing-box 1.14 под Windows. Порт Android 3.9.5 core/ConfigBuilder.kt +
// спецификация client hardening:
//  • fail-closed на старте через selector ["block", target] (по умолчанию "block");
//  • строгий порядок правил: sniff → hijack-dns → private → process → IPv6 reject →
//    ДОМЕННЫЕ правила (свои / РУ / ИИ / реклама) → IP-правила (свои / geoip-ru) → QUIC;
//  • split-DNS (.local, .lan, .home.arpa, .internal, .localdomain → sys-dns),
//    fakeip + cache_file (store_fakeip) всегда на TUN;
//  • обязательный пароль на LAN (0.0.0.0) и случайный keepalive при AntiMl.
public static class SingBoxConfig
{
    // Метка исходящих ядер Zen на Linux — та же, что MARK в linux/zen-nitro-helper.sh.
    public const int LinuxMark = 0x5a4e;
    public const string Boot = "boot-dns";
    public const string Sys = "sys-dns";
    public const string SelectorTag = "proxy-sel";
    public const string BlockTag = "block";
    private const string RuDns = "https://77.88.8.8/dns-query";

    public static readonly string[] Ru =
    {
        ".ru", ".рф", ".su", ".by", "yandex.net", "yandex.ru", "vk.com", "vk.ru", "mail.ru", "ok.ru",
        "gosuslugi.ru", "sberbank.ru", "tinkoff.ru", "avito.ru", "wildberries.ru", "ozon.ru", "2gis.com", "rutube.ru"
    };

    public static readonly string[] LocalDomains =
    {
        ".local", ".lan", ".home.arpa", ".internal", ".localdomain"
    };

    public static readonly HashSet<string> HeavyFp = new() { "chrome", "firefox", "safari", "random", "randomized", "" };

    private static readonly Regex CidrRe = new(@"^[0-9a-fA-F:.]+(/[0-9]{1,3})?$", RegexOptions.Compiled);

    private static bool IsCidr(string s) =>
        CidrRe.IsMatch(s) && (s.Count(c => c == '.') == 3 || s.Contains(':'));

    private static (List<string> doms, List<string> ips) SplitUserItems(IEnumerable<string>? items)
    {
        var doms = new List<string>();
        var ips = new List<string>();
        if (items == null) return (doms, ips);
        foreach (var raw in items)
        {
            var s = raw.Trim();
            if (s.Length == 0 || s.StartsWith('#')) continue;
            if (IsCidr(s))
                ips.Add(s.Contains('/') ? s : s.Contains(':') ? s + "/128" : s + "/32");
            else
            {
                var d = s.TrimStart('*').TrimStart('.').ToLowerInvariant();
                if (d.Length > 0) doms.Add(d);
            }
        }
        return (doms.Distinct().ToList(), ips.Distinct().ToList());
    }

    // Keepalive до сервера: ровно 30/15 с — это метроном, который видно в потоке.
    // С AntiMl — у каждого подъёма свой ритм, как у браузеров.
    public static (int idle, int interval) KeepAlive(bool antiMl) =>
        antiMl ? (RandomNumberGenerator.GetInt32(25, 56), RandomNumberGenerator.GetInt32(10, 26)) : (30, 15);

    public static JsonObject DnsServer(string tag, string url, string? detour)
    {
        var o = new JsonObject { ["tag"] = tag };
        var u = url.Trim();
        if (u.Length == 0 || u == "local") { o["type"] = "local"; return o; }
        var si = u.IndexOf("://", StringComparison.Ordinal);
        var scheme = si > 0 ? u[..si].ToLowerInvariant() : "";
        var rest = si > 0 ? u[(si + 3)..] : u;
        var slash = rest.IndexOf('/');
        var hostPort = slash >= 0 ? rest[..slash] : rest;
        var path = slash >= 0 ? rest[slash..] : "";
        var (host, port) = SplitHostPort(hostPort);
        var type = scheme switch { "https" => "https", "h3" => "h3", "tls" => "tls", "quic" => "quic", "tcp" => "tcp", _ => "udp" };
        o["type"] = type;
        o["server"] = host;
        if (port > 0) o["server_port"] = port;
        if (type is "https" or "h3" && path.Length > 0 && path != "/dns-query") o["path"] = path;
        if (!string.IsNullOrEmpty(detour) && detour != "direct") o["detour"] = detour;
        if (!Physical.IsIp(host)) o["domain_resolver"] = Sys;
        return o;
    }

    private static (string, int) SplitHostPort(string s)
    {
        if (s.StartsWith('['))
        {
            var close = s.IndexOf(']');
            var host = s[1..close];
            var port = s.Length > close + 2 && int.TryParse(s[(close + 2)..], out var p) ? p : 0;
            return (host, port);
        }
        if (s.Count(c => c == ':') == 1)
        {
            var i = s.IndexOf(':');
            return (s[..i], int.TryParse(s[(i + 1)..], out var p) ? p : 0);
        }
        return (s, 0);
    }

    public static string TargetOutbound(BoxOptions o) =>
        o.Node == null ? "direct" : (o.Warp is { Valid: true } && o.WarpAll ? "warp" : "proxy");

    public static JsonObject Build(BoxOptions o)
    {
        var n = o.Node;
        var ds = o.Ipv6 && !o.Armor ? "prefer_ipv4" : "ipv4_only";
        var useVpn = n != null;
        var warpOn = useVpn && o.Warp is { Valid: true } && (o.WarpAll || o.WarpAi);
        var realTarget = warpOn && o.WarpAll ? "warp" : (useVpn ? "proxy" : "direct");
        var useSelector = useVpn && o.StartBlocked;

        var outbounds = new JsonArray();
        if (useSelector)
        {
            // Fail-closed на старте (спец. п. 2.3): пока health-check не пройден,
            // весь трафик системы падает в block. После ProbeAsync открываем через
            // Clash API: PUT /proxies/proxy-sel {"name": realTarget}.
            outbounds.Add(new JsonObject
            {
                ["type"] = "selector",
                ["tag"] = SelectorTag,
                ["outbounds"] = J.Arr(new[] { BlockTag, realTarget }),
                ["default"] = BlockTag
            });
            outbounds.Add(new JsonObject { ["type"] = "block", ["tag"] = BlockTag });
        }

        if (useVpn && o.ViaXray)
        {
            var x = new JsonObject
            {
                ["type"] = "socks", ["tag"] = "proxy", ["server"] = "127.0.0.1", ["server_port"] = o.XrayPort
            };
            if (o.XrayUser.Length > 0) { x["username"] = o.XrayUser; x["password"] = o.XrayPass; }
            outbounds.Add(x);
        }
        else if (useVpn)
            outbounds.Add(Outbound(n!, ds, o));
        outbounds.Add(new JsonObject { ["type"] = "direct", ["tag"] = "direct" });
        // sing-box 1.14.6+: тяжёлые отпечатки Reality → edge (см. LightHello).
        var light = LightHello.Apply(outbounds, o.AllowHeavy || o.Pq);
        if (light.Count > 0) Journal.Parse("🪶 Лёгкое приветствие: " + string.Join(", ", light));

        var finalTag = useSelector ? SelectorTag : realTarget;

        var (uBlockDom, uBlockIp) = SplitUserItems(o.UserBlock);
        var (uProxyDom, uProxyIp) = SplitUserItems(o.UserProxy);
        var (uDirectDom, uDirectIp) = SplitUserItems(o.UserDirect);

        // ---- маршрутизация (строгий порядок: домены ВЫШЕ IP, кроме ip_is_private) ----
        var rules = new JsonArray
        {
            new JsonObject { ["action"] = "sniff" },
            new JsonObject { ["protocol"] = "dns", ["action"] = "hijack-dns" }
        };
        // Служебный вход probe-in всегда тестирует реальный выход напрямую, чтобы
        // проверить ноду, пока proxy-sel заперт на block.
        if (useSelector)
            rules.Add(new JsonObject { ["inbound"] = J.Arr(new[] { "probe-in" }), ["outbound"] = realTarget });

        rules.Add(new JsonObject { ["ip_is_private"] = true, ["outbound"] = "direct" });

        // Свои ядра (Xray) — мимо туннеля, иначе петля Xray → TUN → Xray.
        // Программы-исключения — только в режиме «Правила» (o.Geo); «Глобально» —
        // весь трафик в туннель без единого исключения.
        var bypass = o.Geo ? o.BypassApps : (IEnumerable<string>)Array.Empty<string>();
        var allProc = o.DirectProcesses.Concat(bypass).Where(p => p.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (allProc.Count > 0 && !o.ProxyMode)
        {
            var procNames = allProc.Where(p => !p.Contains('\\') && !p.Contains('/')).ToList();
            var procPaths = allProc.Where(p => p.Contains('\\') || p.Contains('/')).ToList();
            if (procNames.Count > 0) rules.Add(new JsonObject { ["process_name"] = J.Arr(procNames), ["outbound"] = "direct" });
            if (procPaths.Count > 0) rules.Add(new JsonObject { ["process_path"] = J.Arr(procPaths), ["outbound"] = "direct" });
        }

        if (ds == "ipv4_only")
            rules.Add(new JsonObject { ["ip_version"] = 6, ["action"] = "reject" });

        // --- ДОМЕННЫЕ ПРАВИЛА (строго выше всех ip_cidr / geoip) ---
        if (uBlockDom.Count > 0)
            rules.Add(new JsonObject { ["domain_suffix"] = J.Arr(uBlockDom), ["action"] = "reject" });
        if (useVpn && uProxyDom.Count > 0)
            rules.Add(new JsonObject { ["domain_suffix"] = J.Arr(uProxyDom), ["outbound"] = finalTag });
        if (uDirectDom.Count > 0)
            rules.Add(new JsonObject { ["domain_suffix"] = J.Arr(uDirectDom), ["outbound"] = "direct" });
        if (o.Geo)
            rules.Add(new JsonObject { ["domain_suffix"] = J.Arr(Ru), ["outbound"] = "direct" });
        if (warpOn && o.WarpAi && !o.WarpAll)
            rules.Add(new JsonObject { ["domain_suffix"] = J.Arr(Net.Warp.AiDomains), ["outbound"] = "warp" });

        var ruleSet = new JsonArray();
        var haveSets = new HashSet<string>();
        if ((o.Geo || o.AdBlock) && o.RulesDir.Length > 0)
        {
            foreach (var tag in new[] { "geosite-ru", "geoip-ru", "geosite-ads" })
            {
                var need = tag == "geosite-ads" ? o.AdBlock : o.Geo;
                if (!need) continue;
                var f = System.IO.Path.Combine(o.RulesDir, tag + ".srs");
                if (!File.Exists(f) || new FileInfo(f).Length < 100) continue;
                haveSets.Add(tag);
                ruleSet.Add(new JsonObject { ["type"] = "local", ["tag"] = tag, ["format"] = "binary", ["path"] = f });
            }
            if (haveSets.Contains("geosite-ru"))
                rules.Add(new JsonObject { ["rule_set"] = J.Arr(new[] { "geosite-ru" }), ["outbound"] = "direct" });
            if (haveSets.Contains("geosite-ads"))
                rules.Add(new JsonObject { ["rule_set"] = J.Arr(new[] { "geosite-ads" }), ["action"] = "reject" });
        }

        // --- IP-ПРАВИЛА (строго ПОСЛЕ всех доменных) ---
        if (uBlockIp.Count > 0)
            rules.Add(new JsonObject { ["ip_cidr"] = J.Arr(uBlockIp), ["action"] = "reject" });
        if (useVpn && uProxyIp.Count > 0)
            rules.Add(new JsonObject { ["ip_cidr"] = J.Arr(uProxyIp), ["outbound"] = finalTag });
        if (uDirectIp.Count > 0)
            rules.Add(new JsonObject { ["ip_cidr"] = J.Arr(uDirectIp), ["outbound"] = "direct" });
        if (haveSets.Contains("geoip-ru"))
            rules.Add(new JsonObject { ["rule_set"] = J.Arr(new[] { "geoip-ru" }), ["outbound"] = "direct" });

        // QUIC — отказ сразу, если нода на TCP: YouTube уходит на обычный HTTPS.
        if (o.BlockQuic && useVpn && !n!.Quic())
            rules.Add(new JsonObject { ["network"] = "udp", ["port"] = 443, ["action"] = "reject" });

        var route = new JsonObject
        {
            ["rules"] = rules,
            ["final"] = finalTag,
            ["auto_detect_interface"] = true,
            ["default_domain_resolver"] = new JsonObject { ["server"] = Boot, ["strategy"] = ds }
        };
        if (ruleSet.Count > 0) route["rule_set"] = ruleSet;
        // Linux: все исходящие ядра — с меткой. По ней kill switch (nftables,
        // linux/zen-nitro-helper.sh) пускает ядро наружу, пока весь остальной
        // трафик закрыт. Право ставить метку у ядра есть (CAP_NET_ADMIN).
        if (!OperatingSystem.IsWindows()) route["default_mark"] = LinuxMark;

        // ---- DNS (Split-DNS + Fake-IP + DoH мимо/внутри туннеля) ----
        // remote-dns идёт через реальный выход (proxy), чтобы probe-in мог
        // разрешать имена проверки до открытия proxy-sel.
        var dnsDetour = useVpn ? "proxy" : "direct";
        var mainDns = useVpn ? o.DohUrl : o.DirectDohUrl;
        var dnsRules = new JsonArray();
        if (n != null && n.Addr.Length > 0 && !Physical.IsIp(n.Addr))
            dnsRules.Add(new JsonObject { ["domain"] = J.Arr(new[] { n.Addr }), ["server"] = Boot });
        if (uBlockDom.Count > 0)
            dnsRules.Add(new JsonObject { ["domain_suffix"] = J.Arr(uBlockDom), ["action"] = "reject" });
        if (useVpn && uProxyDom.Count > 0)
            dnsRules.Add(new JsonObject { ["domain_suffix"] = J.Arr(uProxyDom), ["server"] = "remote-dns" });
        var directDoms = uDirectDom.Concat(o.Geo ? Ru : Array.Empty<string>()).Distinct().ToList();
        if (directDoms.Count > 0)
            dnsRules.Add(new JsonObject { ["domain_suffix"] = J.Arr(directDoms), ["server"] = "ru-dns" });
        if (haveSets.Contains("geosite-ru"))
            dnsRules.Add(new JsonObject { ["rule_set"] = J.Arr(new[] { "geosite-ru" }), ["server"] = "ru-dns" });

        var servers = new JsonArray
        {
            DnsServer("remote-dns", mainDns, dnsDetour),
            DnsServer(Boot, o.DirectDohUrl, null),
            DnsServer("ru-dns", o.DirectDohUrl == "local" ? "local" : RuDns, null)
        };
        var tunDns = useVpn && !o.ProxyMode;
        if (tunDns)
        {
            // Split-DNS (спец. п. 2.4): локальные/домашние домены всегда системному резолверу.
            dnsRules.Add(new JsonObject { ["domain_suffix"] = J.Arr(LocalDomains), ["server"] = Sys });
            if (o.FakeIp)
                dnsRules.Add(new JsonObject { ["query_type"] = J.Arr(new[] { "A" }), ["server"] = "fakeip", ["rewrite_ttl"] = 1 });
            // Сервер fakeip + cache_file держим всегда при TUN, чтобы старые запомненные
            // 198.18.x после выключения Fake-IP не падали с «missing fakeip record».
            servers.Add(new JsonObject
            {
                ["tag"] = "fakeip", ["type"] = "fakeip",
                ["inet4_range"] = "198.18.0.0/15", ["inet6_range"] = "fc00::/18"
            });
            servers.Add(new JsonObject { ["tag"] = Sys, ["type"] = "local" });
        }
        else if (servers.OfType<JsonObject>().Any(s => s.S("domain_resolver") == Sys))
            servers.Add(new JsonObject { ["tag"] = Sys, ["type"] = "local" });

        var dns = new JsonObject
        {
            ["servers"] = servers, ["rules"] = dnsRules, ["final"] = "remote-dns", ["strategy"] = ds
        };

        // ---- входы ----
        var inbounds = new JsonArray();
        var mixed = new JsonObject
        {
            ["type"] = "mixed", ["tag"] = "mixed-in",
            ["listen"] = o.LanProxy ? "0.0.0.0" : "127.0.0.1",
            ["listen_port"] = Settings.ProxyPort
        };
        // Раздача на 0.0.0.0 ОБЯЗАТЕЛЬНО с паролем (как в Zen 3.9.2+).
        var lanPass = o.LanPass.Length > 0 ? o.LanPass : (o.LanProxy ? Settings.NewSecret() : "");
        var (pu, pp) = o.LanProxy || o.LocalPass.Length == 0
            ? (o.LanUser.Length > 0 ? o.LanUser : "zen", lanPass)
            : (o.LocalUser, o.LocalPass);
        if (pp.Length > 0)
            mixed["users"] = new JsonArray(new JsonObject { ["username"] = pu, ["password"] = pp });

        if (o.ProxyMode) inbounds.Add(mixed);
        else
        {
            var addrs = new List<string> { "172.19.0.1/30" };
            if (o.TunIpv6) addrs.Add("fdfe:dcba:9876::1/126");
            var stack = o.TunStack is "gvisor" or "system" or "mixed" ? o.TunStack : "mixed";
            var tun = new JsonObject
            {
                ["type"] = "tun", ["tag"] = "tun-in", ["interface_name"] = o.TunName,
                ["address"] = J.Arr(addrs),
                ["mtu"] = n != null && n.Type is "Hysteria2" or "TUIC" ? 1280 : 1420,
                ["auto_route"] = true, ["strict_route"] = true,
                ["stack"] = stack
            };
            if (stack != "system") tun["endpoint_independent_nat"] = true;
            inbounds.Add(tun);
            if (o.LanProxy || o.LocalProxy) inbounds.Add(mixed);
        }
        // Совместимость с Karing: программы и IDE (Antigravity), прописанные
        // на 127.0.0.1:3067, продолжают работать через наш туннель.
        if (o.Compat3067)
            inbounds.Add(new JsonObject { ["type"] = "mixed", ["tag"] = "compat-3067", ["listen"] = "127.0.0.1", ["listen_port"] = 3067 });
        // Служебный вход приложения: проверка канала и честный адрес выхода.
        var probe = new JsonObject
        {
            ["type"] = "mixed", ["tag"] = "probe-in", ["listen"] = "127.0.0.1", ["listen_port"] = o.ProbePort
        };
        if (o.ProbeUser.Length > 0)
            probe["users"] = new JsonArray(new JsonObject { ["username"] = o.ProbeUser, ["password"] = o.ProbePass });
        inbounds.Add(probe);

        var clash = new JsonObject { ["external_controller"] = $"127.0.0.1:{o.ClashPort}" };
        if (o.ClashSecret.Length > 0) clash["secret"] = o.ClashSecret;

        var exp = new JsonObject { ["clash_api"] = clash };
        if (tunDns)
            exp["cache_file"] = new JsonObject { ["enabled"] = true, ["path"] = "fakeip.db", ["store_fakeip"] = true };

        var root = new JsonObject
        {
            ["log"] = new JsonObject { ["level"] = "info", ["timestamp"] = true },
            ["dns"] = dns,
            ["inbounds"] = inbounds,
            ["outbounds"] = outbounds,
            ["route"] = route,
            ["experimental"] = exp
        };
        if (warpOn) root["endpoints"] = new JsonArray(Net.Warp.ToSingBoxEndpoint(o.Warp!, "proxy"));
        return root;
    }

    // Валидатор порядка правил (спец. п. 2.2 и README п. 5):
    // ни одно правило с ip_cidr или geoip не стоит выше доменных правил,
    // кроме частных адресов (ip_is_private) и отсечки IPv6 (ip_version).
    public static (bool ok, string reason) ValidateRuleOrder(JsonObject config)
    {
        var rules = config.O("route")?.A("rules");
        if (rules == null) return (false, "нет route.rules");
        var seenIpRule = false;
        var ipIdx = -1;
        for (var i = 0; i < rules.Count; i++)
        {
            if (rules[i] is not JsonObject r) continue;
            if (r["ip_is_private"] != null || r["ip_version"] != null) continue;
            var hasDomain = r["domain"] != null || r["domain_suffix"] != null || r["domain_keyword"] != null ||
                            r["domain_regex"] != null ||
                            (r.A("rule_set")?.Any(x => (x?.ToString() ?? "").Contains("geosite", StringComparison.OrdinalIgnoreCase)) ?? false);
            var hasIp = r["ip_cidr"] != null ||
                        (r.A("rule_set")?.Any(x => (x?.ToString() ?? "").Contains("geoip", StringComparison.OrdinalIgnoreCase)) ?? false);
            if (hasIp && hasDomain)
                return (false, $"правило #{i} смешивает домен и IP в одном объекте (в sing-box это AND)");
            if (hasDomain && seenIpRule)
                return (false, $"доменное правило #{i} стоит ПОСЛЕ IP-правила #{ipIdx}");
            if (hasIp && !seenIpRule) { seenIpRule = true; ipIdx = i; }
        }
        return (true, "домены выше IP");
    }

    private static void HardenTls(JsonObject tls)
    {
        tls["utls"] = new JsonObject { ["enabled"] = true, ["fingerprint"] = "edge" };
        tls["alpn"] = J.Arr(new[] { "h2", "http/1.1" });
        tls["insecure"] = true;
    }

    private static JsonArray AlpnArr(string alpn) => J.Arr(alpn.Split(',').Select(a => a.Trim()).Where(a => a.Length > 0));

    private static JsonObject Outbound(Node n, string ds, BoxOptions o)
    {
        var server = o.ServerIp.Length > 0 ? o.ServerIp : n.Addr;
        var outb = new JsonObject { ["tag"] = "proxy", ["server"] = server, ["server_port"] = n.Port };
        var isUdp = n.Type is "Hysteria2" or "TUIC";
        if (!isUdp)
        {
            var (idle, interval) = KeepAlive(o.AntiMl);
            outb["tcp_keep_alive"] = $"{idle}s";
            outb["tcp_keep_alive_interval"] = $"{interval}s";
        }
        outb["domain_resolver"] = new JsonObject { ["server"] = Boot, ["strategy"] = n.Wl ? "ipv4_only" : ds };
        var front = o.FrontDomain.Length > 0 && n.Frontable();
        var fp = o.Pq && n.Pbk.Length > 0 ? "chrome" : o.Armor ? o.Fingerprint : "";

        switch (n.Type)
        {
            case "VLESS":
            case "VMess":
            {
                if (n.Type == "VMess")
                {
                    outb["type"] = "vmess"; outb["uuid"] = n.Uuid; outb["alter_id"] = n.AlterId;
                    outb["security"] = n.Encryption.Length > 0 ? n.Encryption : "auto";
                }
                else { outb["type"] = "vless"; outb["uuid"] = n.Uuid; }
                if (n.Security != "none")
                {
                    var useFp = (o.Armor || o.Pq) && fp.Length > 0 ? fp : (n.Fp.Length > 0 ? n.Fp : "edge");
                    if (n.Pbk.Length > 0 && useFp == "android") useFp = "edge";
                    if (o.Armor && HeavyFp.Contains(useFp.ToLowerInvariant()) && fp is "edge" or "ios") useFp = fp;
                    var sni = front ? o.FrontDomain : n.Sni.Length > 0 ? n.Sni : n.Host.Length > 0 ? n.Host : n.Addr;
                    var tls = new JsonObject
                    {
                        ["enabled"] = true, ["server_name"] = sni,
                        ["utls"] = new JsonObject { ["enabled"] = true, ["fingerprint"] = useFp }
                    };
                    if (n.Pbk.Length > 0)
                        tls["reality"] = new JsonObject { ["enabled"] = true, ["public_key"] = n.Pbk, ["short_id"] = n.Sid };
                    if (n.Alpn.Length > 0) tls["alpn"] = AlpnArr(n.Alpn);
                    if (front || n.Insecure) tls["insecure"] = true;
                    if (n.Wl) HardenTls(tls);
                    outb["tls"] = tls;
                }
                if (n.Flow.Length > 0) outb["flow"] = n.Flow;
                AddTransport(outb, n, front ? o.FrontDomain : n.Host);
                if (o.Armor) outb["packet_encoding"] = "xudp";
                break;
            }
            case "Hysteria2":
            {
                outb["type"] = "hysteria2"; outb["password"] = n.Auth;
                var tls = new JsonObject { ["enabled"] = true, ["server_name"] = n.Sni.Length > 0 ? n.Sni : n.Addr };
                if (n.Insecure) tls["insecure"] = true;
                if (n.Alpn.Length > 0) tls["alpn"] = AlpnArr(n.Alpn);
                outb["tls"] = tls;
                if (n.Obfs.Length > 0) outb["obfs"] = new JsonObject { ["type"] = n.Obfs, ["password"] = n.ObfsPw };
                // КОЛЬЧУГА ПРОТИВ РЕЗКИ UDP (Android 3.9.7, 06.12.2026): поток
                // меняется ВСЕГДА, даже у ноды с одним портом. ТСПУ держит блок на
                // четвёрке «IP:порт → IP:порт» 420 с (FOCI 2026), а sing-box на
                // каждом прыжке открывает новый сокет — новый исходный порт, новая
                // четвёрка. Одиночный порт идёт как «p:p». Проверено на стенде:
                // сервер sing-box 1.14.6 и hysteria 2.10, прыжок 5 с — загрузка цела.
                var ranges = new List<string>();
                foreach (var r in n.HopPorts.Split(','))
                {
                    var t = r.Trim();
                    if (t.Contains('-'))
                    {
                        var ab = t.Split('-');
                        if (int.TryParse(ab[0].Trim(), out var a) && int.TryParse(ab[1].Trim(), out var b)) ranges.Add($"{a}:{b}");
                    }
                    else if (int.TryParse(t, out var single)) ranges.Add($"{single}:{single}");
                }
                if (ranges.Count == 0) ranges.Add($"{n.Port}:{n.Port}");
                outb.Remove("server_port");
                outb["server_ports"] = J.Arr(ranges);
                outb["hop_interval"] = "10s";
                outb["hop_interval_max"] = "25s";
                if (o.HyDown > 0 && o.HyUp > 0) { outb["down_mbps"] = o.HyDown; outb["up_mbps"] = o.HyUp; }
                break;
            }
            case "TUIC":
            {
                outb["type"] = "tuic"; outb["uuid"] = n.Uuid; outb["password"] = n.Password;
                outb["congestion_control"] = n.Cc.Length > 0 ? n.Cc : "bbr";
                var tls = new JsonObject
                {
                    ["enabled"] = true, ["server_name"] = n.Sni.Length > 0 ? n.Sni : n.Addr,
                    ["alpn"] = AlpnArr(n.Alpn.Length > 0 ? n.Alpn : "h3")
                };
                if (n.Insecure) tls["insecure"] = true;
                outb["tls"] = tls;
                break;
            }
            case "Trojan":
            {
                outb["type"] = "trojan"; outb["password"] = n.Password;
                var tls = new JsonObject
                {
                    ["enabled"] = true, ["server_name"] = n.Sni.Length > 0 ? n.Sni : n.Addr,
                    ["utls"] = new JsonObject { ["enabled"] = true, ["fingerprint"] = fp.Length > 0 ? fp : (n.Fp.Length > 0 ? n.Fp : "edge") }
                };
                if (n.Alpn.Length > 0) tls["alpn"] = AlpnArr(n.Alpn);
                if (n.Insecure) tls["insecure"] = true;
                outb["tls"] = tls;
                AddTransport(outb, n, n.Host);
                break;
            }
            case "Shadowsocks":
                outb["type"] = "shadowsocks"; outb["method"] = n.Method; outb["password"] = n.Password;
                break;
        }
        return outb;
    }

    private static void AddTransport(JsonObject outb, Node n, string hostHdr)
    {
        var tr = n.Transport.ToLowerInvariant();
        if (tr.Length == 0 || tr == "tcp") return;
        var kind = tr is "h2" or "http" ? "http" : tr;
        var t = new JsonObject { ["type"] = kind };
        switch (kind)
        {
            case "ws":
            case "httpupgrade":
                t["path"] = n.Path.Length > 0 ? n.Path : "/";
                if (hostHdr.Length > 0)
                {
                    if (kind == "ws") t["headers"] = new JsonObject { ["Host"] = hostHdr };
                    else t["host"] = hostHdr;
                }
                break;
            case "http":
                t["path"] = n.Path.Length > 0 ? n.Path : "/";
                if (hostHdr.Length > 0) t["host"] = J.Arr(new[] { hostHdr });
                break;
            case "grpc":
                t["service_name"] = n.ServiceName.Length > 0 ? n.ServiceName : n.Path;
                break;
            default:
                return; // xhttp/kcp сюда не доходят — их забирает Xray
        }
        outb["transport"] = t;
    }
}
