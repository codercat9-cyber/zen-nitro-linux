using System.Diagnostics;
using System.Text.Json.Nodes;
using ZenNitro.Core;
using ZenNitro.Core.Config;
using ZenNitro.Core.Engines;
using ZenNitro.Core.Model;
using ZenNitro.Core.Net;
using ZenNitro.Core.Neuro;
using ZenNitro.Core.Parsing;

// Матрица проверок (аналог Android ConfigMatrixTest + спецификация client hardening):
//  1. разбор ссылок всех протоколов;
//  2. sing-box check + валидатор порядка правил (домены выше IP) по каждому протоколу × режиму + PcTunnel;
//  3. xray run -test + проверки 3.9.5 (hellochrome_120, finalmask.tcp, [salamander, noise, udphop], BoostRaw, ToFinalmask);
//  4. winws2 --dry-run по всем шести пресетам щита;
//  5. AWG: разбор .conf и UAPI; X25519 по тест-вектору RFC 7748;
//  6. ZEN NEURO — обучение обеих MLP-сетей;
//  7. Hardening 3.9.5: CoreNoise, CoreAutopsy, WatchBrain (рамки и Thompson sampling).
//  8. Шейпер: формы на конфиги Xray и sing-box (xray -test, sing-box check), ансамбль, рамки.
var fails = 0;
var total = 0;
void Ok(bool ok, string what, string detail = "")
{
    total++;
    if (!ok) fails++;
    Console.ForegroundColor = ok ? ConsoleColor.Green : ConsoleColor.Red;
    Console.Write(ok ? "  ✔ " : "  ✖ ");
    Console.ResetColor();
    Console.WriteLine(what + (ok || detail.Length == 0 ? "" : "\n      " + detail.Replace("\n", "\n      ")));
}

Console.OutputEncoding = System.Text.Encoding.UTF8;
if (args.Length > 0 && args[0] == "e2e") return await ZenNitro.Check.E2E.Run(args.Length > 1 ? args[1] : Paths.Root);
if (args.Length > 0) Paths.Override(args[0]);
var checkData = Path.Combine(Path.GetTempPath(), "zen-check-" + Environment.ProcessId);
Paths.DataOverride = checkData;
AppDomain.CurrentDomain.ProcessExit += (_, _) => { try { Directory.Delete(checkData, true); } catch { } };
Console.WriteLine($"ZEN NITRO {Subscriptions.Version} · проверка конфигов · корень {Paths.Root}");

// ---------------------------------------------------------------- 1. ссылки
Console.WriteLine("\n[1] Разбор ссылок");
var links = new Dictionary<string, string>
{
    ["vless-reality"] = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=tcp&security=reality&pbk=Q3VyZTI1NTE5UHViS2V5MDEyMzQ1Njc4OWFiY2RlZmc&sid=ab12&sni=www.microsoft.com&fp=chrome&flow=xtls-rprx-vision#Reality%20FI",
    ["vless-ws-tls"] = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=ws&security=tls&path=%2Fws&host=cdn.example.com&sni=cdn.example.com#WS%20TLS",
    ["vless-grpc"] = "vless://11111111-2222-3333-4444-555555555555@203.0.113.11:443?type=grpc&security=reality&serviceName=grpc&pbk=Q3VyZTI1NTE5UHViS2V5MDEyMzQ1Njc4OWFiY2RlZmc&sid=01&sni=yahoo.com#gRPC",
    ["vless-xhttp"] = "vless://11111111-2222-3333-4444-555555555555@203.0.113.12:443?type=xhttp&security=tls&path=%2Fx&host=x.example.com&sni=x.example.com&mode=auto&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D#AI%F0%9F%A4%96",
    ["vless-xhttp-bare"] = "vless://11111111-2222-3333-4444-555555555555@203.0.113.19:443?type=xhttp&security=reality&pbk=Q3VyZTI1NTE5UHViS2V5MDEyMzQ1Njc4OWFiY2RlZmc&sid=ab12&sni=www.microsoft.com&path=%2Fx&mode=auto#XHTTP%20Bare",
    ["vmess"] = "vmess://" + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("{\"v\":\"2\",\"ps\":\"VMess AT\",\"add\":\"203.0.113.13\",\"port\":\"443\",\"id\":\"11111111-2222-3333-4444-555555555555\",\"aid\":\"0\",\"net\":\"ws\",\"path\":\"/vm\",\"host\":\"vm.example.com\",\"tls\":\"tls\",\"sni\":\"vm.example.com\"}")),
    ["hy2"] = "hysteria2://p%40ss@203.0.113.14:443,20000-50000?sni=hy.example.com&obfs=salamander&obfs-password=secret#Hy2%20LV",
    ["hy2-short"] = "hy2://pass@203.0.113.15:8443#Hy2%20short",
    ["tuic"] = "tuic://11111111-2222-3333-4444-555555555555:pw@203.0.113.16:443?sni=tuic.example.com&congestion_control=bbr&alpn=h3#TUIC",
    ["trojan"] = "trojan://trojanpass@203.0.113.17:443?sni=tr.example.com#Trojan",
    ["ss"] = "ss://" + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("2022-blake3-aes-128-gcm:MTIzNDU2Nzg5MDEyMzQ1Ng==")) + "@203.0.113.18:8388#SS",
    ["vless-ipv6"] = "vless://11111111-2222-3333-4444-555555555555@[2001:db8::1]:443?security=tls&sni=v6.example.com#IPv6",
};
var nodes = new Dictionary<string, Node>();
foreach (var (k, l) in links)
{
    var n = Links.Parse(l);
    Ok(n != null && n.Addr.Length > 0 && n.Port > 0, $"{k,-14} → {(n == null ? "null" : $"[{n.Badge()}] {n.Name} {n.Addr}:{n.Port}")}");
    if (n != null) nodes[k] = n;
}
Ok(nodes["hy2"].Auth == "p@ss" && nodes["hy2"].HopPorts == "443,20000-50000", "hy2: пароль с @ и порт-хоппинг", $"auth={nodes["hy2"].Auth} hop={nodes["hy2"].HopPorts}");
Ok(nodes["vless-ipv6"].Addr == "2001:db8::1", "vless: IPv6 в скобках");
Ok(CoreSelector.XrayHandles(nodes["vless-xhttp"]), "xhttp уходит на Xray");
Ok(!CoreSelector.XrayHandles(nodes["vless-reality"]), "reality остаётся на sing-box");

var sub64 = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(string.Join("\n", links.Values)));
var (dec, _) = Subscriptions.Decode(sub64);
Ok(dec.Count == links.Count, $"подписка base64: {dec.Count} из {links.Count}");
var (stubNodes, stub) = Subscriptions.Decode("vless://u@0.0.0.0:1#Приложение%20не%20поддерживается");
Ok(stubNodes.Count == 0 && stub.Contains("не поддерживается"), "заглушка 0.0.0.0 — не нода");

// Лёгкое приветствие (sing-box 1.14.6+): тяжёлые отпечатки Reality → edge.
{
    string FpOf(Node node, bool heavyOk)
    {
        // Без брони: отпечаток берётся из ссылки ноды (с бронёй всегда edge).
        var cfg = SingBoxConfig.Build(new BoxOptions { Node = node, Armor = false, ClashPort = 9095, ProbePort = 31000, StartBlocked = false, AllowHeavy = heavyOk });
        return cfg.A("outbounds")!.OfType<System.Text.Json.Nodes.JsonObject>().First(x => x.S("tag") == "proxy").O("tls").O("utls").S("fingerprint");
    }
    var real = nodes["vless-reality"];
    var savedFp = real.Fp;
    real.Fp = "chrome";
    Ok(FpOf(real, false) == "edge", "LightHello: Reality chrome → edge");
    Ok(FpOf(real, true) == "chrome", "LightHello: выбор человека chrome сохраняется");
    real.Fp = "safari";
    Ok(FpOf(real, true) == "edge", "LightHello: Reality safari → edge даже при выборе человека");
    real.Fp = "ios";
    Ok(FpOf(real, false) == "ios", "LightHello: ios не трогаем");
    real.Fp = savedFp;
}

// ---------------------------------------------------------------- 2. sing-box
Console.WriteLine("\n[2] sing-box check + порядок правил + hardening");
var hasBox = File.Exists(Paths.SingBox);
if (!hasBox) Ok(false, "нет cores\\sing-box.exe");
var warp = new WarpAccount { Id = "t", PrivateKey = X25519.NewKeyPair().priv, V4 = "172.16.0.2", V6 = "2606:4700:110:8a36::1", Reserved = new[] { 1, 2, 3 } };
var modes = new (string name, Action<BoxOptions> apply)[]
{
    ("tun+failclosed", o => { }),
    ("tun+proxy+auth", o => { o.LocalProxy = true; o.LocalUser = "zen_ab"; o.LocalPass = "pw"; }),
    ("proxy", o => { o.ProxyMode = true; }),
    ("geo+bypass+adblock", o => { o.Geo = true; o.AdBlock = true; o.BypassApps = new[] { "sberbank.exe", @"C:\App\bank.exe" }; o.RulesDir = Paths.Rules; }),
    ("lan-autopass+ipv6", o => { o.LanProxy = true; o.LanPass = ""; o.Ipv6 = true; o.Armor = false; }),
    ("warp-ai", o => { o.Warp = warp; o.WarpAi = true; }),
    ("warp-all+stack", o => { o.Warp = warp; o.WarpAll = true; o.TunStack = "gvisor"; }),
    ("doh-name+local", o => { o.DohUrl = "https://dns.example.net/dns-query"; o.DirectDohUrl = "local"; }),
    ("compat3067+noipv6", o => { o.Compat3067 = true; o.TunIpv6 = false; o.TunName = "ZenTun3"; o.LocalProxy = true; }),
    ("system-stack", o => { o.TunStack = "system"; o.Geo = true; o.BypassApps = new[] { "game.exe" }; }),
    ("fakeip+splitdns", o => { o.FakeIp = true; o.Geo = true; o.RulesDir = Paths.Rules; }),
    ("user-lists-mixed", o =>
    {
        o.Geo = true; o.RulesDir = Paths.Rules;
        o.UserBlock = new[] { "ads.example.com", "198.51.100.5" };
        o.UserProxy = new[] { "secret.ru", "203.0.113.0/24" };
        o.UserDirect = new[] { "bank.local.test", "192.0.2.10" };
    }),
};
if (hasBox)
{
    var orderFails = 0;
    foreach (var (k, n) in nodes)
    {
        var viaXray = CoreSelector.XrayHandles(n);
        foreach (var (mname, apply) in modes)
        {
            var o = new BoxOptions
            {
                Node = n, ViaXray = viaXray, XrayPort = 23456, XrayUser = "x", XrayPass = "y",
                ClashPort = 9095, ClashSecret = "s", ProbePort = 31000, ProbeUser = "p", ProbePass = "q",
                DirectProcesses = viaXray ? new[] { "xray.exe" } : Array.Empty<string>(),
                ServerIp = Physical.IsIp(n.Addr) ? n.Addr : "203.0.113.99", Fingerprint = "edge"
            };
            apply(o);
            var cfgObj = SingBoxConfig.Build(o);
            var (ordOk, ordWhy) = SingBoxConfig.ValidateRuleOrder(cfgObj);
            if (!ordOk) orderFails++;
            var cfg = cfgObj.ToJsonString(J.Pretty);
            var (ok, output) = SingBoxEngine.Check(cfg);
            Ok(ok && ordOk, $"{k,-14} × {mname}", ok ? ordWhy : output);
        }
    }
    Ok(orderFails == 0, $"валидатор порядка правил (домены выше IP): провалов {orderFails}");

    // Инварианты hardening sing-box
    var strictCfg = SingBoxConfig.Build(new BoxOptions
    {
        Node = nodes["vless-reality"], ClashPort = 9095, ClashSecret = "s", ProbePort = 31000, ProbeUser = "p", ProbePass = "q",
        LanProxy = true, LanPass = "", FakeIp = false, Geo = true, RulesDir = Paths.Rules
    });
    var sel = strictCfg.A("outbounds")?.OfType<JsonObject>().FirstOrDefault(x => x.S("tag") == SingBoxConfig.SelectorTag);
    Ok(strictCfg.O("route").S("final") == SingBoxConfig.SelectorTag && sel != null && sel.S("default") == SingBoxConfig.BlockTag,
        "fail-closed: route.final=proxy-sel, selector default=block");
    var lanIn = strictCfg.A("inbounds")?.OfType<JsonObject>().FirstOrDefault(x => x.S("tag") == "mixed-in");
    Ok(lanIn?.A("users")?.Count > 0, "LAN 0.0.0.0 с пустым LanPass получает автопароль (никогда не открыт)");
    var hasSysDns = strictCfg.O("dns")?.A("rules")?.OfType<JsonObject>().Any(r => r.S("server") == SingBoxConfig.Sys) ?? false;
    var hasCache = strictCfg.O("experimental")?.O("cache_file")?["store_fakeip"]?.GetValue<bool>() == true;
    Ok(hasSysDns && hasCache, "TUN: split-DNS (.local/.lan → sys-dns) + cache_file store_fakeip");

    // Режим «Через телефон (USB)»
    var pcTun = PcTunnelConfig.Build(new PcTunnelConfig.Options
    {
        PhoneHost = "192.168.42.129", PhonePort = 2080, PhoneUser = "zen", PhonePass = "pw123456",
        ClashPort = 9095, ClashSecret = "s", ProbePort = 31001, ProbeUser = "p", ProbePass = "q"
    });
    var (pcOk, pcOut) = SingBoxEngine.Check(pcTun.ToJsonString(J.Pretty));
    var (pcOrd, pcOrdWhy) = SingBoxConfig.ValidateRuleOrder(pcTun);
    Ok(pcOk && pcOrd, "PcTunnel (через телефон USB) × sing-box check + порядок правил", pcOk ? pcOrdWhy : pcOut);

    // Только щит (без ноды)
    var (ok0, out0) = SingBoxEngine.Check(SingBoxConfig.Build(new BoxOptions { ClashPort = 9095, ProbePort = 31000, StartBlocked = false }).ToJsonString());
    Ok(ok0, "без ноды (direct)", out0);
}

// ---------------------------------------------------------------- 3. Xray
Console.WriteLine("\n[3] xray run -test + 3.9.5 hardening");
if (File.Exists(Paths.Xray))
{
    var xnodes = nodes.Where(kv => CoreSelector.XrayHandles(kv.Value) || CoreSelector.BothPossible(kv.Value)).ToList();
    foreach (var (k, n) in xnodes)
        foreach (var armor in new[] { true, false })
        {
            var cfg = XrayConfig.Build(n, new XrayConfig.XOptions { Armor = armor, AntiMl = armor, Reroll = true, SocksPort = 23456, SocksUser = "x", SocksPass = "y", FragOn = true, MuxOn = armor, Bait = new() { "<b 0x01020304><r 16>" } });
            var (ok, output) = XrayTest(cfg.ToJsonString(J.Pretty));
            Ok(ok, $"{k,-14} × {(armor ? "броня+3.9.5" : "голый")}", output);
        }

    // Проверка hellochrome_120, tcpUserTimeout, sniffing, finalmask.tcp
    var realX = XrayConfig.Build(nodes["vless-reality"], new XrayConfig.XOptions { Armor = true, AntiMl = true, Reroll = true, SocksPort = 23456, SocksUser = "x", SocksPass = "y" });
    var realFp = realX.A("outbounds")?.FirstOrDefault()?.O("streamSettings")?.O("realitySettings").S("fingerprint");
    var realTout = realX.A("outbounds")?.FirstOrDefault()?.O("streamSettings")?.O("sockopt").I("tcpUserTimeout");
    var realSniff = realX.A("inbounds")?.FirstOrDefault()?.O("sniffing")?["enabled"]?.GetValue<bool>() == true;
    var realNoFrag = realX.A("outbounds")?.FirstOrDefault()?.O("streamSettings")?.O("finalmask") == null;
    Ok(realFp == XrayConfig.LightFp && realTout == XrayConfig.RerollMs && realSniff && realNoFrag,
        $"Xray Reality: fp={realFp}, tcpUserTimeout={realTout}, sniffing={realSniff}, AntiMl без нарезки={realNoFrag}");

    var wsX = XrayConfig.Build(nodes["vless-ws-tls"], new XrayConfig.XOptions { Armor = true, AntiMl = true, FragOn = true, SocksPort = 23456, SocksUser = "x", SocksPass = "y" });
    var wsFrag = wsX.A("outbounds")?.FirstOrDefault()?.O("streamSettings")?.O("finalmask")?.A("tcp")?.OfType<JsonObject>().Any(m => m.S("type") == "fragment") ?? false;
    Ok(wsFrag, "Xray WS+TLS: нарезка через finalmask.tcp (не deprecated freedom)");

    // Проверка порядка finalmask.udp для Hysteria2: [salamander, noise, udphop]
    var hyX = XrayConfig.Build(nodes["hy2"], new XrayConfig.XOptions { Armor = true, SocksPort = 23456, SocksUser = "x", SocksPass = "y" });
    var udpMasks = hyX.A("outbounds")?.FirstOrDefault()?.O("streamSettings")?.O("finalmask")?.A("udp")?.OfType<JsonObject>().Select(m => m.S("type")).ToList() ?? new();
    Ok(udpMasks.SequenceEqual(new[] { "salamander", "noise", "udphop" }),
        $"Xray Hysteria2 finalmask.udp порядок: [{string.Join(", ", udpMasks)}] (udphop строго последний)");

    // Проверка ToFinalmask (миграция старого freedom frag → finalmask.tcp)
    var legacy = J.ParseObj("""
    {"log":{"loglevel":"info"},"inbounds":[{"tag":"socks-in","listen":"127.0.0.1","port":23456,"protocol":"socks","settings":{"udp":true,"auth":"noauth"}}],
     "outbounds":[
      {"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"203.0.113.10","port":443,"users":[{"id":"11111111-2222-3333-4444-555555555555","encryption":"none"}]}]},
       "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"example.com","fingerprint":"hellochrome_120"},"sockopt":{"dialerProxy":"frag"}}},
      {"tag":"direct","protocol":"freedom"},
      {"tag":"frag","protocol":"freedom","settings":{"fragment":{"packets":"tlshello","length":"100-200","interval":"10-20"}}}]}
    """)!;
    XrayConfig.ToFinalmask(legacy);
    var hasFragOut = legacy.A("outbounds")?.OfType<JsonObject>().Any(x => x.S("tag") == "frag") ?? true;
    var hasTcpFm = legacy.A("outbounds")?.FirstOrDefault()?.O("streamSettings")?.O("finalmask")?.A("tcp")?.OfType<JsonObject>().Any(m => m.S("type") == "fragment") ?? false;
    var (fmOk, fmOut) = XrayTest(legacy.ToJsonString(J.Pretty));
    Ok(!hasFragOut && hasTcpFm && fmOk, "ToFinalmask: перенос freedom frag → finalmask.tcp + xray -test", fmOut);

    // Нода-группа провайдера + BoostRaw (замена тяжёлого chrome на hellochrome_120)
    var raw = "{\"remarks\":\"АВТО ВЫБОР\",\"inbounds\":[{\"tag\":\"socks\",\"port\":10808,\"protocol\":\"socks\"}],\"outbounds\":[" +
              "{\"tag\":\"a\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"203.0.113.21\",\"port\":443,\"users\":[{\"id\":\"11111111-2222-3333-4444-555555555555\",\"encryption\":\"none\",\"flow\":\"xtls-rprx-vision\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"reality\",\"realitySettings\":{\"serverName\":\"www.microsoft.com\",\"publicKey\":\"Q3VyZTI1NTE5UHViS2V5MDEyMzQ1Njc4OWFiY2RlZmc\",\"shortId\":\"ab\",\"fingerprint\":\"chrome\"}}}," +
              "{\"tag\":\"b\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"203.0.113.22\",\"port\":443,\"users\":[{\"id\":\"11111111-2222-3333-4444-555555555555\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"b.example.com\",\"fingerprint\":\"chrome\"}}}," +
              "{\"tag\":\"direct\",\"protocol\":\"freedom\"}]," +
              "\"routing\":{\"balancers\":[{\"tag\":\"bal\",\"selector\":[\"a\",\"b\"],\"strategy\":{\"type\":\"leastPing\"}}],\"rules\":[{\"inboundTag\":[\"socks\"],\"balancerTag\":\"bal\"},{\"domain\":[\"geosite:ru\"],\"outboundTag\":\"direct\"}]}," +
              "\"observatory\":{\"subjectSelector\":[\"a\",\"b\"],\"probeUrl\":\"https://www.google.com/generate_204\"}}";
    var gnodes = XrayConfigParser.Parse(raw);
    Ok(gnodes.Count == 1 && gnodes[0].Raw.Length > 0, "группа провайдера распознана");
    if (gnodes.Count == 1)
    {
        var gcfg = XrayConfig.Build(gnodes[0], new XrayConfig.XOptions { Armor = true, AntiMl = true, Reroll = true, SocksPort = 23456 });
        var boostedFp = gcfg.A("outbounds")?.FirstOrDefault()?.O("streamSettings")?.O("realitySettings").S("fingerprint");
        var (ok, output) = XrayTest(gcfg.ToJsonString(J.Pretty));
        Ok(ok && boostedFp == XrayConfig.LightFp, $"группа провайдера × BoostRaw (fp={boostedFp}) × xray -test", output);
    }
}
else Ok(false, "нет cores\\xray.exe");

// ---------------------------------------------------------------- 4. zapret2
var shieldExe = OperatingSystem.IsWindows() ? Paths.Winws2 : Path.Combine(Paths.ZapretDir, "nfqws2");
Console.WriteLine($"\n[4] {Path.GetFileName(shieldExe)} --dry-run");
if (File.Exists(shieldExe))
    for (var i = 0; i < ZapretEngine.Presets.Count; i++)
    {
        var (ok, output) = ZapretEngine.DryRun(i);
        Ok(ok, $"пресет {i}: {ZapretEngine.Presets[i].Name}", output.Length > 600 ? output[^600..] : output);
    }
else Ok(false, "нет " + shieldExe);

// ---------------------------------------------------------------- 5. AWG / X25519
Console.WriteLine("\n[5] AmneziaWG и X25519");
var conf = "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.8.1.2/32\nDNS = 1.1.1.1\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 0\nS2 = 0\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\nI1 = <b 0xc000000001><r 32>\nHeaderProtectionKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nRandomTrailers = on\n\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nEndpoint = awg.example.com:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25-35\n";
var p = AwgParser.ParseConf(conf, "test");
Ok(p != null && p.Badge() == "AWG 3", $"разбор .conf → {p?.Badge()}");
if (p != null)
{
    var u = AwgEngine.BuildUapi(p, "203.0.113.30");
    Ok(u.Contains("header_protection_key=") && u.Contains("random_trailers=true") && u.Contains("persistent_keepalive_interval=25-35") && u.Contains("endpoint=203.0.113.30:51820"), "UAPI собран", u);
}
var alicePriv = Convert.FromHexString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
var basePt = new byte[32]; basePt[0] = 9;
var alicePub = Convert.ToHexString(X25519.ScalarMult(alicePriv, basePt)).ToLowerInvariant();
Ok(alicePub == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", "X25519 тест-вектор RFC 7748", alicePub);
var awgWarp = Warp.ToAwg(warp);
Ok(AwgEngine.BuildUapi(awgWarp, "162.159.192.1").Contains("jc=4"), "WARP → профиль AWG с мусором");

// ---------------------------------------------------------------- 6. нейросеть
Console.WriteLine("\n[6] ZEN NEURO — учится ли сеть сама");
{
    var neuro = new ZenNeuro();
    var ctx = new LineContext("Wi-Fi", nodes["vless-xhttp"], null, ViaXray: true, DpiOn: true, FragOn: true, Armor: true, Warp: false,
        CanRespawnXray: true, CanSwitchCore: false, CanReshape: true, CanWarp: true);
    var rnd = new Random(7);
    LineSample Sick(int kind) => kind switch
    {
        0 => new(rnd.Next(200, 400), true, 0, rnd.Next(500, 3000), 500, 12, 30, 25, 5, Frozen16k: rnd.Next(3, 6)),
        1 => new(rnd.Next(100, 300), true, 0, 20_000, 3000, 8, 60, 2, 5, ResetsPerMin: rnd.Next(20, 40)),
        _ => new(-1, false, rnd.Next(1, 4), 0, 0, 3, 40, 0, 5)
    };
    var cure = new[] { Remedy.ReshapePackets, Remedy.ToggleFrag, Remedy.RespawnXray };
    var all = Enum.GetValues<Remedy>();
    for (var i = 0; i < 1500; i++)
    {
        var kind = i % 3;
        var a = all[rnd.Next(all.Length)];
        neuro.Teach(ctx, Sick(kind), a, a == cure[kind] ? 1.0 : -0.5);
    }
    for (var kind = 0; kind < 3; kind++)
    {
        var right = 0;
        for (var t = 0; t < 20; t++) if (neuro.Rank(ctx, Sick(kind)) == cure[kind]) right++;
        Ok(right >= 18, $"болезнь «{new[] { "заморозка 16–20 КБ", "шквал RST", "канал молчит" }[kind]}» → сеть выбирает «{ZenNeuro.Name(cure[kind])}» в {right}/20");
    }
    Ok(neuro.Confidence >= 1.0, $"доверие сети после обучения: {neuro.Confidence:P0}");
    var good = nodes["hy2"]; var bad = nodes["vless-ws-tls"];
    for (var i = 0; i < 300; i++) { neuro.NodeOutcome("Wi-Fi", good, true); neuro.NodeOutcome("Wi-Fi", bad, false); }
    Ok(neuro.NodeChance("Wi-Fi", good) > 0.9 && neuro.NodeChance("Wi-Fi", bad) < 0.1,
        $"сеть нод: шанс hy2 {neuro.NodeChance("Wi-Fi", good):P0}, ws-tls {neuro.NodeChance("Wi-Fi", bad):P0}");
    // Ранжирование нод нейросетью убрано 06.12.2026: ноды она не выбирает.
}

// ---------------------------------------------------------------- 7. 3.9.5 модули
Console.WriteLine("\n[7] Модули 3.9.5: CoreNoise, CoreAutopsy, WatchBrain");
{
    Ok(CoreNoise.IsBenign("connection download closed: endpoint not connected") &&
       CoreNoise.IsBenign("failed to handle UDP input > io: read/write on closed pipe") &&
       CoreNoise.IsBenign("use of closed network connection") &&
       CoreNoise.IsBenign("report handshake success: broken pipe") &&
       !CoreNoise.IsBenign("dial tcp 91.243.86.203:8461: connect: connection refused") &&
       !CoreNoise.IsBenign("read tcp 10.0.0.2:50000->203.0.113.10:443: i/o timeout"),
       "CoreNoise: отделяет безвредный шум от реальных ошибок");

    var e1 = CoreAutopsy.Parse("dial tcp 91.243.86.203:8461: connect: connection refused");
    var e2 = CoreAutopsy.Parse("read tcp 127.0.0.1:24567->127.0.0.1:53211: connection reset by peer");
    Ok(e1.Ip == "91.243.86.203" && e1.Port == 8461 && CoreAutopsy.Kind("connect: connection refused") == "refused" &&
       e2.SrcIp == "127.0.0.1" && e2.SrcPort == 24567 && e2.Ip == "127.0.0.1" && e2.Port == 53211 &&
       CoreAutopsy.Kind("connection reset by peer") == "reset",
       "CoreAutopsy: точный парсинг dial и A->B (различает src/dst)");

    var wb = new WatchBrain();
    var rnd = new Random(42);
    var wctx = WatchBrain.Ctx("NET", "Wi-Fi", false);
    // Рамка: waitsSoFar == 2 запрещает Wait.
    var noWait = Enumerable.Range(0, 30).All(_ => wb.PickFrom(wctx, rebuildOk: false, canRespawn: true, waitsSoFar: 2, rnd).Action != WatchBrain.Act.Wait);
    Ok(noWait, "WatchBrain: не больше 2 Wait подряд");
    // Рамка: 12 промахов → сон, Recovered → просыпается.
    for (var i = 0; i < 13; i++) wb.Choose(true, wctx, canRespawn: true, rnd, persist: false);
    var slept = wb.Asleep;
    wb.Recovered(persist: false);
    Ok(slept && !wb.Asleep, "WatchBrain: 12 промахов → сон, Recovered → снова в деле");
    // Обучение: Reset выигрывает у остальных после 40 успехов.
    var wb2 = new WatchBrain();
    for (var i = 0; i < 40; i++)
    {
        wb2.Record(wctx, WatchBrain.Act.Reset, true);
        wb2.Record(wctx, WatchBrain.Act.Wait, false);
        wb2.Record(wctx, WatchBrain.Act.Respawn, false);
        wb2.Record(wctx, WatchBrain.Act.Rebuild, false);
    }
    var resetHits = Enumerable.Range(0, 20).Count(_ => wb2.PickFrom(wctx, rebuildOk: true, canRespawn: true, waitsSoFar: 0, rnd).Action == WatchBrain.Act.Reset);
    Ok(resetHits >= 18, $"WatchBrain: Thompson sampling выбирает обученный Reset ({resetHits}/20)");
}

// ---------------------------------------------------------------- 8. шейпер
Console.WriteLine("\n[8] Шейпер — форма пакетов (ансамбль MLP), конфиги ядер");
{
    Ok(Shaper.Bucket("Tele2", 8) == 5 && Shaper.Bucket("wifi", 8) == 0, "шейпер: FNV-1a как у Android (Tele2 → 5, wifi → 0)");
    var b0 = Shaper.Base("light", fragOn: true, muxOn: false, userHeavy: false);
    var odd = b0 with { Frag = 2, FLo = 3, FHi = 9, DLo = 0, DHi = 4, Reroll = 0, Mux = true, Xmux = 3, HLo = 5, HHi = 12, Fp = "ios" };
    Ok(Shaper.ShapeOf(odd.Key) == odd, $"шейпер: ключ формы туда-обратно ({odd.Key})");

    var ws = nodes["vless-ws-tls"]; var real = nodes["vless-reality"]; var xh = nodes["vless-xhttp"]; var hy = nodes["hy2"];
    var wlNode = Links.Parse(links["vless-ws-tls"])!; wlNode.Wl = true;
    Ok(Shaper.SpaceOf(wlNode, true, false, true) == null && Shaper.SpaceOf(nodes["tuic"], true, false, true) == null,
        "шейпер: белые списки и TUIC — не его");
    var spR = Shaper.SpaceOf(real, antiMl: true, userHeavy: false, viaXray: true)!;
    Ok(!spR.Frag && !spR.Mux, "шейпер: Reality при маскировке от ИИ — целым, Vision без mux");
    var spBox = Shaper.SpaceOf(ws, true, false, viaXray: false)!;
    Ok(spBox.Frag && !spBox.FragSize && !spBox.Reroll && !spBox.Mux && spBox.Fp, "шейпер: через sing-box — только нарезка без чисел и отпечаток");
    Ok(!Shaper.SpaceOf(ws, true, userHeavy: true, viaXray: true)!.Fp, "шейпер: выбранный тобой chrome/firefox не трогает");

    var spW = Shaper.SpaceOf(ws, true, false, true)!;
    const string ctx = "Tele2|tls|2";
    Ok(Shaper.PickFrom(new List<Shaper.Rec>(), ctx, spW, b0, null, false, false, new Random(7)) == null &&
       Shaper.PickFrom(Enumerable.Repeat(new Shaper.Rec(ctx, b0.Key, 0.9), 5).ToList(), ctx, spW, b0, null, false, false, new Random(7)) == null,
       "шейпер: пока твоё живёт — не лезет");
    var good = b0 with { FLo = 1, FHi = 5, DLo = 1, DHi = 3 };
    var recs = Enumerable.Repeat(new Shaper.Rec(ctx, b0.Key, 0.32), 6).Concat(Enumerable.Repeat(new Shaper.Rec(ctx, good.Key, 0.92), 6)).ToList();
    var mv = Shaper.PickFrom(recs, ctx, spW, b0, null, false, false, new Random(7));
    Ok(mv != null && mv.Shape != b0 && mv.Mu > mv.MuBase, $"шейпер: твоё замерзает здесь — уходит ({mv?.Shape.Text(spW)})");
    var cur = b0 with { Fp = "ios" };
    Ok(Enumerable.Range(0, 20).All(i => Shaper.PickFrom(new List<Shaper.Rec>(), "MTS|tls|1", spW, b0, cur, lockFp: true, force: true, new Random(i)) is { } p && p.Shape.Fp == "ios" && p.Shape.Key != cur.Key),
        "шейпер: пересборка на заморозке меняет форму, отпечаток прежний");
    var learn = Enumerable.Range(0, 40).SelectMany(i => new[] { new Shaper.Rec("Beeline|tls|3", good.Key, 0.9), new Shaper.Rec("Beeline|tls|3", (b0 with { FLo = 150 + i, FHi = 300 + i }).Key, 0.3) }).ToList();
    var ens = new Shaper.Ensemble(learn);
    var sg = ens.Score("Beeline|tls|3", good with { FHi = 6 }).mu; var sb = ens.Score("Beeline|tls|3", b0 with { FLo = 180, FHi = 330 }).mu;
    Ok(sg > sb + 0.2, $"шейпер: ансамбль выучил, что работает ({sg:0.00} против {sb:0.00})");
    Ok(Shaper.Reward(false, 10_000_000, 3_600_000, false) == 0 && Shaper.Reward(true, 20_000, 30_000, true) < 0.45 &&
       Shaper.Reward(true, 30_000, 25_000, false) >= 0.7, "шейпер: награда (рукопожатие 0, ранняя заморозка < 0.45, чистый конец ≥ 0.7)");

    // Постквантовое приветствие по требованию сервера (REALITY ≥ 26.9).
    Ok(LightHello.PqRefused("2026/12/07 19:59:56 [Error] [925752871] transport/internet/reality: REALITY: received real certificate (potential MITM or redirection)") &&
       LightHello.PqRefused("ERROR [1] connection: open outbound connection: reality verification failed") &&
       !LightHello.PqRefused("dial tcp 203.0.113.10:443: i/o timeout"),
       "PQ: подмена сайта сервером REALITY узнаётся в журнале Xray и sing-box, таймаут — нет");
    {
        var xLight = XrayConfig.Build(real, new XrayConfig.XOptions { Armor = true, AntiMl = true, SocksPort = 23456, SocksUser = "x", SocksPass = "y" });
        var xPq = XrayConfig.Build(real, new XrayConfig.XOptions { Armor = true, AntiMl = true, Pq = true, AllowHeavy = true, Fingerprint = "chrome", SocksPort = 23456, SocksUser = "x", SocksPass = "y" });
        var xPqBare = XrayConfig.Build(real, new XrayConfig.XOptions { Armor = false, Pq = true, AllowHeavy = true, SocksPort = 23456, SocksUser = "x", SocksPass = "y" });
        string XFp(JsonObject c) => c.A("outbounds")?.OfType<JsonObject>().First(o => o.S("tag") == "proxy").O("streamSettings")?.O("realitySettings").S("fingerprint") ?? "";
        var (xok, xout) = File.Exists(Paths.Xray) ? XrayTest(xPq.ToJsonString(J.Pretty)) : (true, "");
        Ok(XFp(xLight) == XrayConfig.LightFp && XFp(xPq) == "chrome" && XFp(xPqBare) == "chrome" && xok,
            $"PQ × Xray: обычно {XFp(xLight)}, ноде с требованием — {XFp(xPq)} (и без брони — {XFp(xPqBare)}) × xray -test", xout);
        BoxOptions Bo(bool pq, bool armor) => new()
        {
            Node = real, ClashPort = 9095, ClashSecret = "s", ProbePort = 31000, ProbeUser = "p", ProbePass = "q", ServerIp = real.Addr,
            Armor = armor, Fingerprint = pq ? "chrome" : "edge", AllowHeavy = pq, Pq = pq
        };
        string BFp(JsonObject c) => c.A("outbounds")?.OfType<JsonObject>().First(o => o.S("tag") == "proxy").O("tls")?.O("utls").S("fingerprint") ?? "";
        var bLight = SingBoxConfig.Build(Bo(false, true)); var bPq = SingBoxConfig.Build(Bo(true, true)); var bPqBare = SingBoxConfig.Build(Bo(true, false));
        var (bok, bout) = hasBox ? SingBoxEngine.Check(bPq.ToJsonString(J.Pretty)) : (true, "");
        Ok(BFp(bLight) == "edge" && BFp(bPq) == "chrome" && BFp(bPqBare) == "chrome" && bok,
            $"PQ × sing-box: обычно {BFp(bLight)}, ноде с требованием — {BFp(bPq)} (и без брони — {BFp(bPqBare)}) × sing-box check", bout);
    }

    // Формы на настоящие конфиги: Xray и sing-box должны их принять.
    var forms = new List<Shaper.Shape> { b0, odd, b0 with { Frag = 0, Reroll = 0 }, b0 with { Frag = 1, FLo = 1, FHi = 5, DLo = 1, DHi = 3, Xmux = 1 }, b0 with { Xmux = 2, HLo = 25, HHi = 50 } };
    var rm = new Random(11);
    for (var i = 0; i < 6; i++) forms.Add(Shaper.Mutate(forms[rm.Next(forms.Count)], spW, rm));
    if (File.Exists(Paths.Xray))
        foreach (var (k, n) in new[] { ("ws-tls", ws), ("reality", real), ("xhttp", xh), ("hy2", hy) })
        {
            var sp = Shaper.SpaceOf(n, true, false, viaXray: true)!;
            var bad = 0; var last = "";
            var baseCfg = XrayConfig.Build(n, new XrayConfig.XOptions { Armor = true, AntiMl = true, Reroll = true, FragOn = true, SocksPort = 23456, SocksUser = "x", SocksPass = "y" });
            foreach (var f in forms)
            {
                var c = (JsonObject)baseCfg.DeepClone();
                var s = Shaper.Clamp(f, sp, b0);
                Shaper.ApplyXray(c, s, sp);
                var once = c.ToJsonString();
                Shaper.ApplyXray(c, s, sp);
                if (c.ToJsonString() != once) { bad++; last = "не идемпотентно: " + s.Key; continue; }
                var (ok, o) = XrayTest(c.ToJsonString(J.Pretty));
                if (!ok) { bad++; last = s.Key + " → " + o; }
            }
            Ok(bad == 0, $"шейпер × Xray {k,-8}: {forms.Count} форм × xray -test", last);
        }
    if (hasBox)
        foreach (var (k, n) in new[] { ("ws-tls", ws), ("reality", real), ("hy2", hy), ("hy2-short", nodes["hy2-short"]) })
        {
            var sp = Shaper.SpaceOf(n, true, false, viaXray: false)!;
            var bad = 0; var last = "";
            foreach (var f in forms)
            {
                var s = Shaper.Clamp(f, sp, b0);
                var cfg = SingBoxConfig.Build(new BoxOptions
                {
                    Node = n, ClashPort = 9095, ClashSecret = "s", ProbePort = 31000, ProbeUser = "p", ProbePass = "q",
                    ServerIp = Physical.IsIp(n.Addr) ? n.Addr : "203.0.113.99", Fingerprint = Shaper.FpForCore(s, "edge")
                });
                Shaper.ApplyBox(cfg, s, sp);
                var (ok, o) = SingBoxEngine.Check(cfg.ToJsonString(J.Pretty));
                if (!ok) { bad++; last = s.Key + " → " + o; }
            }
            Ok(bad == 0, $"шейпер × sing-box {k,-9}: {forms.Count} форм × sing-box check", last);
        }
}

Console.WriteLine($"\nИтого: {total - fails} из {total} прошли" + (fails > 0 ? $", провалов: {fails}" : ""));
return fails == 0 ? 0 : 1;

static (bool ok, string output) XrayTest(string json)
{
    Directory.CreateDirectory(Paths.Run);
    var f = Path.Combine(Paths.Run, "xray-check.json");
    File.WriteAllText(f, json);
    var psi = new ProcessStartInfo(Paths.Xray) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
    psi.ArgumentList.Add("run"); psi.ArgumentList.Add("-test"); psi.ArgumentList.Add("-c"); psi.ArgumentList.Add(f);
    using var pr = Process.Start(psi)!;
    var o = pr.StandardOutput.ReadToEnd() + pr.StandardError.ReadToEnd();
    pr.WaitForExit(15000);
    return (pr.ExitCode == 0, o.Trim().Length > 700 ? o.Trim()[^700..] : o.Trim());
}
