using System.Text.Json.Nodes;
using ZenNitro.Core.Model;
using ZenNitro.Core.Parsing;

namespace ZenNitro.Core.Config;

// Конфиг Xray 26.10+: нода поднимается своим SOCKS-входом на 127.0.0.1 с паролем
// и обязательным sniffing, sing-box ходит в него socks-outbound'ом.
// Порт Android 3.9.5 XrayEngine.kt:
//  • лёгкий отпечаток hellochrome_120 (517–596 байт без постквантового ключа);
//  • порядок finalmask.udp: [salamander, noise, udphop] (udphop строго последним!);
//  • нарезка ClientHello через finalmask.tcp {type: fragment} вместо deprecated freedom;
//  • AntiMl (случайный keepalive, Reality целым приветствием, xmux-лимит рукопожатий);
//  • Reroll (tcpUserTimeout=12000; на Windows в Xray 26.10.21 принимается конфигом,
//    хотя системный аналог TCP_MAXRT ядро пока не выставляет);
//  • BoostRaw + ToFinalmask для групп провайдера.
public static class XrayConfig
{
    public const string LightFp = "hellochrome_120";
    public const string FragTag = "frag";
    public const int RerollMs = 12_000;

    private static readonly HashSet<string> Proxy = new()
    { "vless", "vmess", "trojan", "shadowsocks", "hysteria", "hysteria2", "tuic" };

    // Отпечаток для Xray: тяжёлый (с постквантовым ключом) → hellochrome_120,
    // если человек не выбрал тяжёлый явно.
    public static string Fp(string fp, bool reality, bool allowHeavy)
    {
        var l = fp.ToLowerInvariant();
        return l switch
        {
            "chrome" or "firefox" or "safari" => allowHeavy ? l : LightFp,
            "" or "edge" or "random" or "randomized" => LightFp,
            "android" => reality ? LightFp : "android",
            _ => l
        };
    }

    public sealed class XOptions
    {
        public bool Armor = true;
        public bool AntiMl = true;
        public bool Reroll = true;
        public string Fingerprint = "edge";
        public bool AllowHeavy;
        public bool Pq;                    // сервер REALITY ≥ 26.9 требует X25519MLKEM768 — полный Chrome (LightHello.PqRefused)
        public bool MuxOn;
        public bool FragOn = true;
        public int SocksPort = 10809;
        public string SocksUser = "", SocksPass = "";
        public string FrontDomain = "";
        public List<string> Bait = new();
        public string ServerIp = "";   // адрес, разрешённый нашим DoH
    }

    public static JsonObject Build(Node n, XOptions o)
    {
        if (n.Raw.Length > 0) return BuildRaw(n, o);
        if (n.Type == "Hysteria2") return BuildHysteria2(n, o);

        var front = o.FrontDomain.Length > 0 && n.Pbk.Length == 0;
        var tr = n.Transport.ToLowerInvariant();
        var network = tr == "splithttp" ? "xhttp" : tr;
        if (network.Length == 0) network = "tcp";
        var stream = new JsonObject { ["network"] = network };

        switch (network)
        {
            case "xhttp":
            {
                var x = new JsonObject();
                if (n.Extra.Length > 0 && J.ParseObj(n.Extra) is { } e)
                    foreach (var kv in e) x[Alias(kv.Key)] = kv.Value?.DeepClone();
                var path = n.Path.Length > 0 ? n.Path : "/";
                x["path"] = path.EndsWith('/') ? path : path + "/";
                var h = front ? o.FrontDomain : n.Host;
                if (h.Length > 0) x["host"] = h;
                if (n.Mode.Length > 0) x["mode"] = n.Mode;
                if (n.Wl && n.Mode.Length == 0 && n.Extra.Length == 0)
                {
                    x["mode"] = "stream-one";
                    x["xmux"] = new JsonObject { ["maxConnections"] = 1, ["maxReuseTimes"] = 0 };
                }
                else if (o.AntiMl && !n.Wl && x["xmux"] == null && n.Extra.Length == 0)
                {
                    // Ограничение всплесков >3 параллельных рукопожатий к одному SNI (спец. п. 2.1)
                    // и рандомизация времени жизни соединений через клиентский xmux.
                    // maxConcurrency и maxConnections в Xray взаимоисключающие — задаём maxConnections=2.
                    x["xmux"] = new JsonObject
                    {
                        ["maxConnections"] = 2,
                        ["cMaxReuseTimes"] = "64-128",
                        ["hMaxRequestTimes"] = "600-900",
                        ["hMaxReusableSecs"] = "1800-3000"
                    };
                }
                stream["xhttpSettings"] = x;
                break;
            }
            case "kcp":
            case "mkcp":
            {
                stream["network"] = "kcp";
                var k = new JsonObject { ["header"] = new JsonObject { ["type"] = n.HeaderType.Length > 0 ? n.HeaderType : "none" } };
                var seed = n.Seed.Length > 0 ? n.Seed : n.Path;
                if (seed.Length > 0) k["seed"] = seed;
                stream["kcpSettings"] = k;
                break;
            }
            case "ws":
            {
                var w = new JsonObject { ["path"] = n.Path.Length > 0 ? n.Path : "/" };
                var h = front ? o.FrontDomain : n.Host;
                if (h.Length > 0) w["host"] = h;
                stream["wsSettings"] = w;
                break;
            }
            case "grpc":
                stream["grpcSettings"] = new JsonObject { ["serviceName"] = n.ServiceName.Length > 0 ? n.ServiceName : n.Path };
                break;
            case "httpupgrade":
            {
                var w = new JsonObject { ["path"] = n.Path.Length > 0 ? n.Path : "/" };
                var h = front ? o.FrontDomain : n.Host;
                if (h.Length > 0) w["host"] = h;
                stream["httpupgradeSettings"] = w;
                break;
            }
        }

        var sni = front ? o.FrontDomain : n.Sni.Length > 0 ? n.Sni : n.Host.Length > 0 ? n.Host : n.Addr;
        var useFp = o.Pq && n.Pbk.Length > 0 ? "chrome" : Fp(o.Armor && o.Fingerprint.Length > 0 ? o.Fingerprint : n.Fp, n.Pbk.Length > 0, o.AllowHeavy);
        if (n.Pbk.Length > 0)
        {
            stream["security"] = "reality";
            stream["realitySettings"] = new JsonObject
            {
                ["serverName"] = sni, ["publicKey"] = n.Pbk, ["shortId"] = n.Sid, ["fingerprint"] = useFp
            };
        }
        else if (n.Security != "none")
        {
            var t = new JsonObject { ["serverName"] = sni, ["fingerprint"] = useFp };
            if (n.Alpn.Length > 0) t["alpn"] = J.Arr(n.Alpn.Split(',').Select(a => a.Trim()));
            if (n.Wl)
            {
                // Аварийный профиль: лёгкий Chrome 120 без постквантового ключа.
                t["fingerprint"] = Fp("chrome", reality: false, allowHeavy: false);
                t["alpn"] = J.Arr(new[] { "h2", "http/1.1" });
            }
            if (front || n.Insecure)
            {
                var real = n.Sni.Length > 0 ? n.Sni : n.Host.Length > 0 ? n.Host : n.Addr;
                t["verifyPeerCertByName"] = real;
            }
            stream["security"] = "tls";
            stream["tlsSettings"] = t;
        }
        else stream["security"] = "none";

        var (kaIdle, kaInt) = SingBoxConfig.KeepAlive(o.AntiMl);
        var sockopt = new JsonObject { ["tcpKeepAliveIdle"] = kaIdle, ["tcpKeepAliveInterval"] = kaInt };
        if (o.Reroll) sockopt["tcpUserTimeout"] = RerollMs;
        stream["sockopt"] = sockopt;

        if (n.Fm.Length > 0 && J.ParseObj(n.Fm) is { } fm) stream["finalmask"] = fm;

        // Нарезка ClientHello через streamSettings.finalmask.tcp (вместо deprecated
        // freedom fragment). С AntiMl Reality идёт целым приветствием (имя чужое).
        var needFrag = o.Armor && !n.WlLike() && o.FragOn && network != "kcp" &&
                       n.Security != "none" && !(o.AntiMl && n.Pbk.Length > 0);
        if (needFrag) AddFragmentFinalmask(stream);

        var user = new JsonObject { ["id"] = n.Uuid, ["encryption"] = n.Encryption.Length > 0 ? n.Encryption : "none" };
        if (n.Flow.Length > 0) user["flow"] = n.Flow;

        var proto = n.Type == "VMess" ? "vmess" : "vless";
        var settings = proto == "vmess"
            ? new JsonObject { ["vnext"] = new JsonArray(new JsonObject
                {
                    ["address"] = o.ServerIp.Length > 0 ? o.ServerIp : n.Addr, ["port"] = n.Port,
                    ["users"] = new JsonArray(new JsonObject { ["id"] = n.Uuid, ["alterId"] = n.AlterId, ["security"] = n.Encryption.Length > 0 ? n.Encryption : "auto" })
                }) }
            : new JsonObject { ["vnext"] = new JsonArray(new JsonObject
                {
                    ["address"] = o.ServerIp.Length > 0 ? o.ServerIp : n.Addr, ["port"] = n.Port,
                    ["users"] = new JsonArray(user)
                }) };

        var proxy = new JsonObject { ["tag"] = "proxy", ["protocol"] = proto, ["settings"] = settings, ["streamSettings"] = stream };
        if (o.MuxOn && o.Armor && network != "xhttp" && n.Flow.Length == 0)
            proxy["mux"] = new JsonObject { ["enabled"] = true, ["concurrency"] = 8, ["xudpConcurrency"] = 8, ["xudpProxyUDP443"] = "reject" };

        var inbound = Inbound(o);
        var outbounds = new JsonArray(proxy, new JsonObject { ["tag"] = "direct", ["protocol"] = "freedom" });

        return new JsonObject
        {
            ["log"] = new JsonObject { ["loglevel"] = "info" },
            ["inbounds"] = new JsonArray(inbound),
            ["outbounds"] = outbounds
        };
    }

    private static void AddFragmentFinalmask(JsonObject stream, string packets = "tlshello", string length = "100-200", string delay = "10-20")
    {
        var fm = stream.O("finalmask");
        if (fm == null) { fm = new JsonObject(); stream["finalmask"] = fm; }
        var tcp = fm.A("tcp");
        if (tcp == null) { tcp = new JsonArray(); fm["tcp"] = tcp; }
        if (tcp.OfType<JsonObject>().Any(x => x.S("type") == "fragment")) return;
        tcp.Add(new JsonObject
        {
            ["type"] = "fragment",
            ["settings"] = new JsonObject { ["packets"] = packets, ["length"] = length, ["delay"] = delay }
        });
    }

    // Перенос устаревшего freedom fragment + dialerProxy="frag" → streamSettings.finalmask.tcp
    // (порт XrayEngine.kt toFinalmask из Android 3.9.5).
    public static JsonObject ToFinalmask(JsonObject root)
    {
        try
        {
            var outs = root.A("outbounds");
            if (outs == null) return root;
            JsonObject? frag = null;
            foreach (var item in outs.OfType<JsonObject>())
                if (item.S("tag") == FragTag && item.S("protocol") == "freedom") { frag = item; break; }
            var f = frag?.O("settings")?.O("fragment");
            if (frag == null || f == null) return root;

            var packets = f.S("packets"); if (packets.Length == 0) packets = "tlshello";
            var length = f.S("length"); if (length.Length == 0) length = "100-200";
            var delay = f.S("interval"); if (delay.Length == 0) delay = "10-20";
            var ka = frag.O("streamSettings")?.O("sockopt");
            var moved = 0;

            foreach (var item in outs.OfType<JsonObject>())
            {
                var st = item.O("streamSettings");
                var so = st?.O("sockopt");
                if (st == null || so == null || so.S("dialerProxy") != FragTag) continue;
                so.Remove("dialerProxy");
                if (ka != null)
                    foreach (var kv in ka)
                        if (!so.ContainsKey(kv.Key)) so[kv.Key] = kv.Value?.DeepClone();
                if (so.Count == 0) st.Remove("sockopt");
                AddFragmentFinalmask(st, packets, length, delay);
                moved++;
            }
            if (moved > 0)
            {
                var keep = new JsonArray();
                foreach (var item in outs)
                    if (!ReferenceEquals(item, frag)) keep.Add(item?.DeepClone());
                root["outbounds"] = keep;
            }
        }
        catch { }
        return root;
    }

    private static JsonObject Inbound(XOptions o)
    {
        var settings = new JsonObject { ["udp"] = true };
        if (o.SocksUser.Length > 0)
        {
            settings["auth"] = "password";
            settings["accounts"] = new JsonArray(new JsonObject { ["user"] = o.SocksUser, ["pass"] = o.SocksPass });
        }
        else settings["auth"] = "noauth";
        return new JsonObject
        {
            ["tag"] = "socks-in", ["listen"] = "127.0.0.1", ["port"] = o.SocksPort, ["protocol"] = "socks",
            ["settings"] = settings,
            ["sniffing"] = new JsonObject { ["enabled"] = true, ["destOverride"] = J.Arr(new[] { "http", "tls", "quic" }) }
        };
    }

    private static JsonObject BuildHysteria2(Node n, XOptions o)
    {
        var sni = n.Sni.Length > 0 ? n.Sni : n.Addr;
        var tls = new JsonObject { ["serverName"] = sni, ["alpn"] = J.Arr((n.Alpn.Length > 0 ? n.Alpn : "h3").Split(',').Select(a => a.Trim())) };
        // ПОРЯДОК МАСОК СТРОГИЙ (3.9.5): Xray разворачивает список задом наперёд
        // (NewFinalMask: slices.Reverse) — последняя маска ближе всех к проводу.
        // udphop ОБЯЗАН стоять ПОСЛЕДНИМ, иначе «incorrect index: 1 *udphop.Config»!
        var masks = new JsonArray();
        if (n.Obfs.Equals("salamander", StringComparison.OrdinalIgnoreCase) && n.ObfsPw.Length > 0)
            masks.Add(new JsonObject { ["type"] = "salamander", ["settings"] = new JsonObject { ["password"] = n.ObfsPw } });
        if (o.Armor && !n.Wl) masks.Add(AwgBait.NoiseMask(o.Bait));
        var hop = n.HopPorts.Split(',').Select(r => r.Trim().Replace(':', '-')).Where(t => System.Text.RegularExpressions.Regex.IsMatch(t, @"^\d+(-\d+)?$")).ToList();
        // КОЛЬЧУГА ПРОТИВ РЕЗКИ UDP (Android 3.9.7): intervalLocal — новый сокет
        // (новый исходный порт, новая четвёрка для ТСПУ) на каждом прыжке, всегда;
        // intervalRemote — ещё и порт сервера, если провайдер дал диапазон.
        var hopSet = new JsonObject
        {
            ["mode"] = hop.Count > 0 ? "intervalLocal,intervalRemote" : "intervalLocal",
            ["interval"] = "10-25"
        };
        if (hop.Count > 0) hopSet["remotePorts"] = string.Join(",", hop);
        masks.Add(new JsonObject { ["type"] = "udphop", ["settings"] = hopSet });
        var stream = new JsonObject
        {
            ["network"] = "hysteria",
            ["hysteriaSettings"] = new JsonObject { ["version"] = 2, ["auth"] = n.Auth },
            ["security"] = "tls", ["tlsSettings"] = tls
        };
        if (masks.Count > 0) stream["finalmask"] = new JsonObject { ["udp"] = masks };
        var proxy = new JsonObject
        {
            ["tag"] = "proxy", ["protocol"] = "hysteria",
            ["settings"] = new JsonObject { ["version"] = 2, ["address"] = o.ServerIp.Length > 0 ? o.ServerIp : n.Addr, ["port"] = n.Port },
            ["streamSettings"] = stream
        };
        return new JsonObject
        {
            ["log"] = new JsonObject { ["loglevel"] = "info" },
            ["inbounds"] = new JsonArray(Inbound(o)),
            ["outbounds"] = new JsonArray(proxy, new JsonObject { ["tag"] = "direct", ["protocol"] = "freedom" })
        };
    }

    private static readonly System.Text.RegularExpressions.Regex GeoItem =
        new(@"^(geoip|geosite|ext|ext-ip|ext-domain):", System.Text.RegularExpressions.RegexOptions.IgnoreCase);

    // Броня для группы провайдера (порт XrayEngine.kt boostRaw):
    // тяжёлый отпечаток → hellochrome_120, tcpUserTimeout, нарезка через finalmask.tcp.
    private static void BoostRaw(JsonObject root, XOptions o)
    {
        var outs = root.A("outbounds");
        if (outs == null) return;
        foreach (var item in outs.OfType<JsonObject>())
        {
            if (item.S("protocol") is not ("vless" or "vmess" or "trojan")) continue;
            var st = item.O("streamSettings");
            if (st == null) continue;
            foreach (var k in new[] { "realitySettings", "tlsSettings" })
            {
                if (st.O(k) is { } s)
                    s["fingerprint"] = o.Pq && k == "realitySettings" ? "chrome" : Fp(s.S("fingerprint"), reality: k == "realitySettings", o.AllowHeavy);
            }
            var net = st.S("network").ToLowerInvariant();
            if (net.Length == 0) net = "tcp";
            var sec = st.S("security").ToLowerInvariant();
            if (sec.Length == 0) sec = "none";
            if (net is "kcp" or "mkcp" or "quic" || sec == "none") continue;
            var so = st.O("sockopt");
            if (so == null) { so = new JsonObject(); st["sockopt"] = so; }
            if (o.Reroll && !so.ContainsKey("tcpUserTimeout")) so["tcpUserTimeout"] = RerollMs;
            if (o.FragOn && !(o.AntiMl && sec == "reality") && so.S("dialerProxy").Length == 0)
                AddFragmentFinalmask(st);
        }
    }

    // Готовый конфиг провайдера (нода-группа): берём как есть, усиливаем под
    // броню, меняем вход на наш с паролем и sniffing, выкидываем служебное/гео.
    private static JsonObject BuildRaw(Node n, XOptions o)
    {
        var root = J.ParseObj(n.Raw) ?? new JsonObject();
        if (o.Armor && !n.WlLike()) BoostRaw(root, o);
        foreach (var k in new[] { "api", "stats", "metrics", "reverse", "fakedns", "remarks" }) root.Remove(k);
        root["log"] = new JsonObject { ["loglevel"] = "info" };
        var oldIns = root.A("inbounds");
        var oldTags = oldIns?.OfType<JsonObject>().Select(i => i.S("tag")).Where(t => t.Length > 0).ToHashSet() ?? new HashSet<string>();
        root["inbounds"] = new JsonArray(Inbound(o));
        if (root.O("routing")?.A("rules") is { } rules)
        {
            var kept = new JsonArray();
            foreach (var r in rules.OfType<JsonObject>().ToList())
            {
                if (r.S("outboundTag") == "api") continue;
                if (r.A("inboundTag") is { } tags)
                {
                    var mapped = tags.Select(t => t?.ToString() ?? "").Select(t => oldTags.Contains(t) ? "socks-in" : t).Distinct().ToList();
                    if (mapped.Count == 0 || mapped.All(t => t == "api")) continue;
                    r["inboundTag"] = J.Arr(mapped);
                }
                var drop = false;
                foreach (var key in new[] { "domain", "ip", "source" })
                {
                    if (r.A(key) is not { } a) continue;
                    var left = a.Select(x => x?.ToString() ?? "").Where(x => !GeoItem.IsMatch(x)).ToList();
                    if (left.Count == 0) { drop = true; break; }
                    if (left.Count < a.Count) r[key] = J.Arr(left);
                }
                if (!drop) kept.Add(r.DeepClone());
            }
            root.O("routing")!["rules"] = kept;
        }
        if (root.O("dns")?.ToJsonString() is { } dnsStr && System.Text.RegularExpressions.Regex.IsMatch(dnsStr, "\"(geoip|geosite|ext|ext-ip|ext-domain):", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
            root.Remove("dns");
        return ToFinalmask(root);
    }

    private static readonly Dictionary<string, string> AliasMap = new()
    {
        ["sessionPlacement"] = "sessionIDPlacement", ["sessionKey"] = "sessionIDKey",
        ["sessionTable"] = "sessionIDTable", ["sessionLength"] = "sessionIDLength"
    };
    private static string Alias(string k) => AliasMap.GetValueOrDefault(k, k);

    public static List<(string host, int port)> GroupEndpoints(Node n, int max = 4)
    {
        var res = new List<(string, int)>();
        try
        {
            var outs = J.ParseObj(n.Raw).A("outbounds");
            if (outs == null) return res;
            foreach (var o in outs.OfType<JsonObject>())
            {
                if (!Proxy.Contains(o.S("protocol"))) continue;
                var s = o.O("settings");
                JsonNode? v = (s.A("vnext")?.FirstOrDefault() as JsonObject) ?? (s.A("servers")?.FirstOrDefault() as JsonObject) ?? (JsonNode?)s;
                var a = v.S("address"); var p = v.I("port");
                if (a.Length > 0 && p > 0 && !res.Contains((a, p))) res.Add((a, p));
                if (res.Count >= max) break;
            }
        }
        catch { }
        return res;
    }
}
