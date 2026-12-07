using System.Text.RegularExpressions;
using ZenNitro.Core.Model;

namespace ZenNitro.Core.Parsing;

// Разбор ссылок нод по частям, а не одной регуляркой (порт Subscriptions.kt):
// Hysteria2 без «?», IPv6 в скобках, порт-хоппинг «443,20000-50000», ссылка
// без порта — ничего не теряется молча.
public static class Links
{
    public static readonly string[] Schemes = { "vless://", "vmess://", "hysteria2://", "hy2://", "trojan://", "ss://", "tuic://" };

    public static bool LooksLikeLink(string s) => Schemes.Any(x => s.StartsWith(x, StringComparison.OrdinalIgnoreCase));

    public static Node? Parse(string line)
    {
        var l = line.Trim();
        if (l.StartsWith("vless://")) return Vless(l);
        if (l.StartsWith("vmess://")) return Vmess(l);
        if (l.StartsWith("hysteria2://") || l.StartsWith("hy2://")) return Hy2(l);
        if (l.StartsWith("tuic://")) return Tuic(l);
        if (l.StartsWith("trojan://")) return Trojan(l);
        if (l.StartsWith("ss://")) return Ss(l);
        return null;
    }

    // Как показать непонятую ссылку, ничего не выдав: схема, хост и длина.
    public static string SafeShape(string line)
    {
        var i = line.IndexOf("://", StringComparison.Ordinal);
        var scheme = i > 0 ? line[..i] : "?";
        var tail = i > 0 ? line[(i + 3)..] : "";
        var at = tail.LastIndexOf('@');
        var host = (at >= 0 ? tail[(at + 1)..] : tail).Split('?', '#')[0];
        if (host.Length > 40) host = host[..40];
        return $"{scheme}:// … @{host} ({line.Length} симв.)";
    }

    public static string Dec(string s)
    {
        try { return Uri.UnescapeDataString(s.Replace('+', ' ')); } catch { return s; }
    }

    // В userinfo «+» законный символ пароля — его не трогаем.
    private static string DecUser(string s)
    {
        try { return Uri.UnescapeDataString(s); } catch { return s; }
    }

    private static Dictionary<string, string> Params(string qs)
    {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var part in qs.Split('&'))
        {
            var i = part.IndexOf('=');
            if (i < 0) continue;
            d[Dec(part[..i])] = Dec(part[(i + 1)..]);
        }
        return d;
    }

    private static bool Truthy(string? v) => v != null && v.ToLowerInvariant() is "1" or "true" or "yes";

    private sealed record Parts(string User, string Host, int Port, string Ports, string Path, Dictionary<string, string> Q, string Name);

    private static Parts? SplitUri(string line, string scheme, int defPort = 443)
    {
        var rest = line[(scheme.Length + 3)..];
        if (rest.Length == 0) return null;
        var name = "";
        var h = rest.IndexOf('#');
        if (h >= 0) { name = Dec(rest[(h + 1)..]); rest = rest[..h]; }
        var qs = "";
        var qm = rest.IndexOf('?');
        if (qm >= 0) { qs = rest[(qm + 1)..]; rest = rest[..qm]; }
        var at = rest.LastIndexOf('@');
        if (at < 0) return null;
        var user = rest[..at];
        var hostPort = rest[(at + 1)..];
        var path = "";
        var slash = hostPort.IndexOf('/');
        if (slash >= 0) { path = hostPort[slash..]; hostPort = hostPort[..slash]; }
        string host, portPart;
        if (hostPort.StartsWith('['))
        {
            var close = hostPort.IndexOf(']');
            if (close < 0) return null;
            host = hostPort[1..close];
            portPart = hostPort[(close + 1)..].TrimStart(':');
        }
        else
        {
            var colon = hostPort.LastIndexOf(':');
            if (colon < 0) { host = hostPort; portPart = ""; }
            else { host = hostPort[..colon]; portPart = hostPort[(colon + 1)..]; }
        }
        if (string.IsNullOrWhiteSpace(host)) return null;
        var ports = portPart.Contains(',') || portPart.Contains('-') ? portPart : "";
        var m = Regex.Match(portPart, @"\d+");
        var port = m.Success && int.TryParse(m.Value, out var p) ? p : defPort;
        return new Parts(user, host, port, ports, path, Params(qs), name.Length > 0 ? name : host);
    }

    private static string G(Dictionary<string, string> q, string k) => q.TryGetValue(k, out var v) ? v : "";

    private static Node? Vless(string l)
    {
        var u = SplitUri(l, "vless");
        if (u == null) return null;
        var p = u.Q;
        var enc = G(p, "encryption");
        return new Node
        {
            Type = "VLESS", Name = u.Name, Addr = u.Host, Port = u.Port, Uuid = u.User,
            Encryption = enc == "none" ? "" : enc,
            Sni = G(p, "sni"), Pbk = G(p, "pbk"), Sid = G(p, "sid"), Flow = G(p, "flow"),
            Transport = p.TryGetValue("type", out var t) && t.Length > 0 ? t : "tcp",
            Path = G(p, "path"), Host = G(p, "host"), ServiceName = G(p, "serviceName"),
            Alpn = G(p, "alpn"), Security = p.TryGetValue("security", out var s) && s.Length > 0 ? s : "tls",
            Fp = G(p, "fp"), Mode = G(p, "mode"), Extra = G(p, "extra"), Fm = G(p, "fm"),
            Seed = G(p, "seed"), HeaderType = G(p, "headerType"),
            Insecure = Truthy(G(p, "allowInsecure")) || Truthy(G(p, "insecure"))
        };
    }

    private static Node? Vmess(string l)
    {
        var json = B64.TryText(l["vmess://".Length..].Trim());
        if (json == null) return null;
        var o = J.ParseObj(json);
        if (o == null) return null;
        string Str(params string[] keys)
        {
            foreach (var k in keys)
            {
                var v = o.S(k).Trim();
                if (v.Length > 0 && v != "null") return v;
            }
            return "";
        }
        var addr = Str("add", "address", "host");
        if (addr.Length == 0 || !int.TryParse(Str("port"), out var port)) return null;
        var net = Str("net", "network");
        if (net.Length == 0) net = "tcp";
        var tls = Str("tls", "security");
        var scy = Str("scy", "security");
        var name = Str("ps", "remarks", "name");
        var headerType = Str("type");
        return new Node
        {
            Type = "VMess", Name = name.Length > 0 ? name : addr, Addr = addr, Port = port,
            Uuid = Str("id"),
            AlterId = int.TryParse(Str("aid", "alterId"), out var aid) ? aid : 0,
            Encryption = scy is "auto" or "none" or "zero" or "aes-128-gcm" or "chacha20-poly1305" ? scy : "auto",
            Sni = Str("sni", "peer"), Transport = net, Path = Str("path"), Host = Str("host"),
            ServiceName = net == "grpc" ? Str("serviceName", "path") : "",
            Alpn = Str("alpn"), Security = tls is "tls" or "reality" ? "tls" : "none",
            Fp = Str("fp"), HeaderType = headerType == "none" ? "" : headerType,
            Insecure = Truthy(Str("allowInsecure", "insecure"))
        };
    }

    private static Node? Hy2(string l0)
    {
        var l = l0.StartsWith("hy2://") ? "hysteria2://" + l0["hy2://".Length..] : l0;
        var u = SplitUri(l, "hysteria2");
        if (u == null) return null;
        var p = u.Q;
        var sni = G(p, "sni"); if (sni.Length == 0) sni = G(p, "peer");
        var opw = G(p, "obfs-password"); if (opw.Length == 0) opw = G(p, "obfs_password"); if (opw.Length == 0) opw = G(p, "obfsParam");
        var hop = u.Ports; if (hop.Length == 0) hop = G(p, "mport"); if (hop.Length == 0) hop = G(p, "ports");
        return new Node
        {
            Type = "Hysteria2", Name = u.Name, Addr = u.Host, Port = u.Port, Auth = DecUser(u.User),
            Sni = sni, Alpn = G(p, "alpn"), Obfs = G(p, "obfs"), ObfsPw = opw, HopPorts = hop,
            Insecure = Truthy(G(p, "insecure")) || Truthy(G(p, "allowInsecure"))
        };
    }

    private static Node? Tuic(string l)
    {
        var u = SplitUri(l, "tuic");
        if (u == null) return null;
        var p = u.Q;
        var c = u.User.IndexOf(':');
        var sni = G(p, "sni"); if (sni.Length == 0) sni = G(p, "peer");
        var alpn = G(p, "alpn"); if (alpn.Length == 0) alpn = "h3";
        var cc = G(p, "congestion_control"); if (cc.Length == 0) cc = "bbr";
        return new Node
        {
            Type = "TUIC", Name = u.Name, Addr = u.Host, Port = u.Port,
            Uuid = c < 0 ? u.User : u.User[..c], Password = c < 0 ? "" : DecUser(u.User[(c + 1)..]),
            Sni = sni, Alpn = alpn, Cc = cc,
            Insecure = Truthy(G(p, "allow_insecure")) || Truthy(G(p, "insecure"))
        };
    }

    private static Node? Trojan(string l)
    {
        var u = SplitUri(l, "trojan");
        if (u == null) return null;
        var p = u.Q;
        var sni = G(p, "sni"); if (sni.Length == 0) sni = G(p, "peer");
        var type = G(p, "type");
        return new Node
        {
            Type = "Trojan", Name = u.Name, Addr = u.Host, Port = u.Port, Password = DecUser(u.User),
            Sni = sni, Alpn = G(p, "alpn"), Fp = G(p, "fp"),
            Transport = type.Length > 0 ? type : "tcp", Path = G(p, "path"), Host = G(p, "host"),
            ServiceName = G(p, "serviceName"),
            Insecure = Truthy(G(p, "allowInsecure")) || Truthy(G(p, "insecure"))
        };
    }

    private static Node? Ss(string l)
    {
        var body = l[5..];
        var name = "";
        var h = body.IndexOf('#');
        if (h >= 0) { name = Dec(body[(h + 1)..]); body = body[..h]; }
        var q = body.IndexOf('?');
        if (q >= 0) body = body[..q];
        var at = body.LastIndexOf('@');
        string userinfo, host;
        if (at < 0)
        {
            // Старый формат SIP002-до: всё целиком в base64 «method:pass@host:port».
            var whole = B64.TryText(body);
            if (whole == null) return null;
            at = whole.LastIndexOf('@');
            if (at < 0) return null;
            userinfo = whole[..at]; host = whole[(at + 1)..];
        }
        else
        {
            userinfo = body[..at]; host = body[(at + 1)..];
            var d = B64.TryText(userinfo);
            userinfo = d != null && d.Contains(':') ? d : DecUser(userinfo);
        }
        host = host.TrimEnd('/');
        var c = userinfo.IndexOf(':');
        var cc = host.LastIndexOf(':');
        if (c < 0 || cc < 0 || !int.TryParse(host[(cc + 1)..], out var port)) return null;
        var addr = host[..cc].Trim('[', ']');
        return new Node
        {
            Type = "Shadowsocks", Name = name.Length > 0 ? name : addr, Addr = addr, Port = port,
            Method = userinfo[..c], Password = userinfo[(c + 1)..], Security = "none"
        };
    }
}
