using System.Text.Json.Nodes;
using ZenNitro.Core.Model;

namespace ZenNitro.Core.Parsing;

// Подписка, отдающая готовые конфиги Xray (Capybara, Happ-шаблоны).
// Группа (несколько серверов / балансировщик) хранится целиком в Node.Raw.
public static class XrayConfigParser
{
    private static readonly string[] Stub =
    {
        "не поддерживается", "not supported", "unsupported", "обнови", "update your", "подписка не найдена", "not found"
    };

    public static readonly HashSet<string> Proxy = new()
    {
        "vless", "vmess", "trojan", "shadowsocks", "hysteria", "hysteria2", "tuic", "wireguard"
    };

    public static bool LooksLikeConfig(string body)
    {
        var t = body.TrimStart();
        return (t.StartsWith('{') || t.StartsWith('[')) && t.Contains("\"outbounds\"");
    }

    public static bool IsStub(string name) => Stub.Any(s => name.ToLowerInvariant().Contains(s));

    private static IEnumerable<JsonObject> Configs(string body)
    {
        var n = J.Parse(body.TrimStart());
        if (n is JsonArray a) return a.OfType<JsonObject>();
        if (n is JsonObject o) return new[] { o };
        return Array.Empty<JsonObject>();
    }

    public static List<Node> Parse(string body)
    {
        var outList = new List<Node>();
        var i = 0;
        foreach (var cfg in Configs(body))
        {
            i++;
            var name = cfg.S("remarks");
            if (name.Length == 0) name = $"config-{i}";
            if (IsStub(name)) continue;
            var n = NodeFrom(cfg, name);
            if (n == null) continue;
            if (IsGroup(cfg)) n.Raw = cfg.ToJsonString();
            outList.Add(n);
        }
        return outList;
    }

    public static string? DnsFrom(string body)
    {
        foreach (var cfg in Configs(body))
        {
            var servers = cfg.O("dns").A("servers");
            if (servers == null) continue;
            foreach (var s in servers)
            {
                var addr = s is JsonValue v && v.TryGetValue<string>(out var str) ? str : s.S("address");
                if (addr.StartsWith("https://")) return addr;
            }
        }
        return null;
    }

    public static string? StubName(string body) =>
        Configs(body).Select(c => c.S("remarks")).FirstOrDefault(IsStub);

    public static bool IsGroup(JsonObject cfg)
    {
        var outs = cfg.A("outbounds");
        if (outs == null) return false;
        var proxies = outs.OfType<JsonObject>().Count(o => Proxy.Contains(o.S("protocol")));
        return proxies >= 2 || (cfg.O("routing").A("balancers")?.Count ?? 0) > 0;
    }

    public static List<string> Groups(string body)
    {
        var res = new List<string>();
        var i = 0;
        foreach (var cfg in Configs(body))
        {
            i++;
            var outs = cfg.A("outbounds");
            if (outs == null) continue;
            var name = cfg.S("remarks");
            if (name.Length == 0) name = $"конфиг {i}";
            var proxies = outs.OfType<JsonObject>().Where(o => Proxy.Contains(o.S("protocol"))).ToList();
            var bal = cfg.O("routing").A("balancers");
            if (proxies.Count >= 2 || (bal?.Count ?? 0) > 0)
            {
                var addrs = string.Join(", ", proxies.Take(4).Select(p =>
                {
                    var s = p.O("settings");
                    JsonNode? v = (s.A("vnext")?.FirstOrDefault() as JsonObject) ?? (s.A("servers")?.FirstOrDefault() as JsonObject) ?? (JsonNode?)s;
                    return $"{v.S("address")}:{v.I("port")}";
                })) + (proxies.Count > 4 ? " …" : "");
                var strategy = (bal?.FirstOrDefault() as JsonObject).O("strategy").S("type");
                res.Add($"«{name}»: {proxies.Count} серверов ({addrs})" +
                        ((bal?.Count ?? 0) > 0 ? $", балансировщик {(strategy.Length > 0 ? strategy : "random")}" : "") +
                        " — поднимаю конфиг целиком, Xray сам уходит с зависшего");
            }
        }
        return res;
    }

    private static Node? NodeFrom(JsonObject cfg, string name)
    {
        var outs = cfg.A("outbounds");
        if (outs == null) return null;
        foreach (var o in outs.OfType<JsonObject>())
        {
            var proto = o.S("protocol");
            var st = o.O("streamSettings") ?? new JsonObject();
            var net = st.S("network", "tcp").ToLowerInvariant();
            var sec = st.S("security", "none").ToLowerInvariant();
            var tls = st.O("tlsSettings");
            var reality = st.O("realitySettings");
            var ts = (JsonNode?)reality ?? tls;
            var fp = ts.S("fingerprint");
            var sni = ts.S("serverName");
            var alpn = J.Join(tls.A("alpn"));
            string path = "", host = "", svc = "", mode = "", extra = "";
            switch (net)
            {
                case "ws":
                    var ws = st.O("wsSettings");
                    path = ws.S("path");
                    host = ws.O("headers").S("Host");
                    if (host.Length == 0) host = ws.S("host");
                    break;
                case "grpc":
                    svc = st.O("grpcSettings").S("serviceName");
                    break;
                case "httpupgrade":
                    var hu = st.O("httpupgradeSettings");
                    path = hu.S("path"); host = hu.S("host");
                    break;
            }
            if ((st.O("xhttpSettings") ?? st.O("splithttpSettings")) is { } xh)
            {
                path = xh.S("path"); host = xh.S("host"); mode = xh.S("mode");
                extra = xh.ToJsonString();
            }
            var insecure = tls.B("allowInsecure");
            switch (proto)
            {
                case "vless":
                case "vmess":
                {
                    var v = o.O("settings").A("vnext")?.FirstOrDefault() as JsonObject;
                    var user = v.A("users")?.FirstOrDefault() as JsonObject;
                    if (v == null || user == null) continue;
                    var enc = user.S("encryption");
                    if (proto == "vmess")
                        return new Node
                        {
                            Type = "VMess", Name = name, Addr = v.S("address"), Port = v.I("port", 443),
                            Uuid = user.S("id"), AlterId = user.I("alterId"),
                            Encryption = user.S("security", "auto"), Sni = sni,
                            Transport = net == "splithttp" ? "xhttp" : net, Path = path, Host = host,
                            ServiceName = svc, Alpn = alpn, Security = sec == "none" ? "none" : "tls", Fp = fp,
                            Insecure = insecure
                        };
                    return new Node
                    {
                        Type = "VLESS", Name = name, Addr = v.S("address"), Port = v.I("port", 443),
                        Uuid = user.S("id"), Encryption = enc == "none" ? "" : enc, Flow = user.S("flow"),
                        Sni = sni, Pbk = reality.S("publicKey"), Sid = reality.S("shortId"),
                        Transport = net == "splithttp" ? "xhttp" : net, Path = path, Host = host, ServiceName = svc,
                        Alpn = alpn, Security = reality != null ? "reality" : sec, Fp = fp, Mode = mode, Extra = extra,
                        Insecure = insecure
                    };
                }
                case "trojan":
                {
                    var s = o.O("settings").A("servers")?.FirstOrDefault() as JsonObject;
                    if (s == null) continue;
                    return new Node
                    {
                        Type = "Trojan", Name = name, Addr = s.S("address"), Port = s.I("port", 443),
                        Password = s.S("password"), Sni = sni, Transport = net, Path = path, Host = host,
                        ServiceName = svc, Alpn = alpn, Security = sec, Fp = fp, Insecure = insecure
                    };
                }
                case "shadowsocks":
                {
                    var s = o.O("settings").A("servers")?.FirstOrDefault() as JsonObject;
                    if (s == null) continue;
                    return new Node
                    {
                        Type = "Shadowsocks", Name = name, Addr = s.S("address"), Port = s.I("port", 443),
                        Password = s.S("password"), Method = s.S("method"), Security = "none"
                    };
                }
            }
        }
        return null;
    }
}

// Подписка, отдающая готовый конфиг sing-box (Hiddify/Karing-шаблоны).
public static class SingBoxConfigParser
{
    private static readonly HashSet<string> Service = new() { "direct", "block", "dns", "selector", "urltest", "socks", "http" };

    public static bool LooksLike(string body)
    {
        var t = body.TrimStart();
        if (!t.StartsWith('{') || !t.Contains("\"outbounds\"")) return false;
        return t.Contains("\"server_port\"") || t.Contains("\"route\"") || t.Contains("\"listen\"") ||
               (t.Contains("\"inbounds\"") && t.Contains("\"tun\""));
    }

    public static List<Node> Parse(string body)
    {
        var res = new List<Node>();
        var root = J.ParseObj(body.TrimStart());
        var outs = root.A("outbounds");
        if (outs == null) return res;
        foreach (var o in outs.OfType<JsonObject>())
            if (NodeFrom(o) is { } n) res.Add(n);
        return res;
    }

    public static string? DnsFrom(string body)
    {
        var servers = J.ParseObj(body.TrimStart()).O("dns").A("servers");
        if (servers == null) return null;
        foreach (var s in servers)
        {
            var addr = s is JsonValue v && v.TryGetValue<string>(out var str) ? str : s.S("address");
            if (addr.StartsWith("https://")) return addr;
            if (s.S("type") == "https" && s.S("server").Length > 0)
                return $"https://{s.S("server")}{(s.S("path").Length > 0 ? s.S("path") : "/dns-query")}";
        }
        return null;
    }

    private static Node? NodeFrom(JsonObject o)
    {
        var proto = o.S("type").ToLowerInvariant();
        if (proto.Length == 0 || Service.Contains(proto)) return null;
        var addr = o.S("server");
        var port = o.I("server_port");
        if (addr.Length == 0 || port == 0) return null;
        var name = o.S("tag");
        if (name.Length == 0) name = addr;
        var tls = o.O("tls");
        var sni = tls.S("server_name");
        var alpn = J.Join(tls.A("alpn"));
        var reality = tls.O("reality");
        var pbk = reality.S("public_key");
        var sid = reality.S("short_id");
        var fp = tls.O("utls").S("fingerprint");
        var insecure = tls.B("insecure");
        var hasTls = tls.B("enabled");
        var tr = o.O("transport");
        var transport = tr.S("type");
        if (transport.Length == 0) transport = "tcp";
        var path = tr.S("path");
        var host = tr.O("headers").S("Host");
        if (host.Length == 0 && tr.A("host") is { Count: > 0 } ha) host = ha[0] is JsonValue hv && hv.TryGetValue<string>(out var hs) ? hs : "";
        var service = tr.S("service_name");
        var hop = o.A("server_ports") is { } sp ? string.Join(",", sp.Select(x => (x?.ToString() ?? "").Replace(':', '-'))) : "";
        return proto switch
        {
            "vless" => new Node
            {
                Type = "VLESS", Name = name, Addr = addr, Port = port, Uuid = o.S("uuid"), Flow = o.S("flow"),
                Sni = sni, Pbk = pbk, Sid = sid, Fp = fp, Alpn = alpn, Transport = transport, Path = path,
                Host = host, ServiceName = service, Security = hasTls ? (pbk.Length > 0 ? "reality" : "tls") : "none",
                Insecure = insecure
            },
            "vmess" => new Node
            {
                Type = "VMess", Name = name, Addr = addr, Port = port, Uuid = o.S("uuid"), AlterId = o.I("alter_id"),
                Encryption = o.S("security", "auto"), Sni = sni, Fp = fp, Alpn = alpn, Transport = transport,
                Path = path, Host = host, ServiceName = service, Security = hasTls ? "tls" : "none", Insecure = insecure
            },
            "trojan" => new Node
            {
                Type = "Trojan", Name = name, Addr = addr, Port = port, Password = o.S("password"), Sni = sni, Fp = fp,
                Alpn = alpn, Transport = transport, Path = path, Host = host, ServiceName = service, Security = "tls",
                Insecure = insecure
            },
            "hysteria2" => new Node
            {
                Type = "Hysteria2", Name = name, Addr = addr, Port = port, Auth = o.S("password"), Sni = sni, Alpn = alpn,
                Obfs = o.O("obfs").S("type"), ObfsPw = o.O("obfs").S("password"), HopPorts = hop, Insecure = insecure
            },
            "tuic" => new Node
            {
                Type = "TUIC", Name = name, Addr = addr, Port = port, Uuid = o.S("uuid"), Password = o.S("password"),
                Cc = o.S("congestion_control", "bbr"), Sni = sni, Alpn = alpn, Insecure = insecure
            },
            "shadowsocks" => new Node
            {
                Type = "Shadowsocks", Name = name, Addr = addr, Port = port, Method = o.S("method"),
                Password = o.S("password"), Security = "none"
            },
            _ => null
        };
    }
}
