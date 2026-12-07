using System.IO.Compression;
using System.Text;
using System.Text.Json.Nodes;
using ZenNitro.Core.Model;

namespace ZenNitro.Core.Parsing;

// Разбор конфигов Amnezia: файлы .conf и ссылки vpn:// (base64url от
// qCompress Qt: 4 байта длины + zlib, внутри JSON с containers[].awg).
public static class AwgParser
{
    private static readonly HashSet<string> WgInterface = new()
    {
        "privatekey", "address", "dns", "mtu", "listenport", "fwmark", "table",
        "preup", "postup", "predown", "postdown", "saveconfig"
    };

    private static List<string> Split(string? s) =>
        (s ?? "").Split(',').Select(x => x.Trim()).Where(x => x.Length > 0).ToList();

    public static AwgProfile? ParseConf(string text, string fallbackName = "Amnezia")
    {
        var section = "";
        var iface = new Dictionary<string, string>();
        var peer = new Dictionary<string, string>();
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#') || line.StartsWith(';')) continue;
            if (line.StartsWith('[')) { section = line.Trim('[', ']').ToLowerInvariant(); continue; }
            var i = line.IndexOf('=');
            if (i < 0) continue;
            var k = line[..i].Trim().ToLowerInvariant();
            var v = line[(i + 1)..].Trim();
            if (section == "interface") iface[k] = v;
            else if (section == "peer") peer[k] = v;
        }
        if (!iface.TryGetValue("privatekey", out var pk)) return null;
        var addr = Split(iface.GetValueOrDefault("address"));
        if (addr.Count == 0) return null;

        var junk = new Dictionary<string, string>();
        foreach (var (k, v) in iface)
            if (!WgInterface.Contains(k) && v.Length > 0) junk[k] = v;

        var ka = peer.GetValueOrDefault("persistentkeepalive") ?? "";
        var allowed = Split(peer.GetValueOrDefault("allowedips"));
        return new AwgProfile
        {
            Name = fallbackName,
            PrivateKey = pk,
            Addresses = addr,
            Dns = Split(iface.GetValueOrDefault("dns")),
            Mtu = int.TryParse(iface.GetValueOrDefault("mtu"), out var mtu) ? mtu : 1280,
            ListenPort = int.TryParse(iface.GetValueOrDefault("listenport"), out var lp) ? lp : 0,
            Junk = junk,
            PeerPublicKey = peer.GetValueOrDefault("publickey") ?? "",
            PresharedKey = peer.GetValueOrDefault("presharedkey") ?? "",
            Endpoint = peer.GetValueOrDefault("endpoint") ?? "",
            AllowedIps = allowed.Count > 0 ? allowed : new List<string> { "0.0.0.0/0", "::/0" },
            Keepalive = int.TryParse(ka.Split('-')[0].Trim(), out var kai) ? kai : 25,
            KeepaliveRange = ka.Contains('-') ? ka.Replace(" ", "") : "",
            Raw = text.Trim()
        };
    }

    public static AwgProfile? ParseLink(string link)
    {
        var raw = B64.TryBytes(link.Trim()["vpn://".Length..]);
        if (raw == null) return null;
        var json = QUncompress(raw) ?? Encoding.UTF8.GetString(raw);
        try { return FromAmneziaJson(JsonNode.Parse(json)?.AsObject()); } catch { return null; }
    }

    private static string? QUncompress(byte[] data)
    {
        if (data.Length < 5) return null;
        try
        {
            using var ms = new MemoryStream(data, 4, data.Length - 4);
            using var z = new ZLibStream(ms, CompressionMode.Decompress);
            using var r = new StreamReader(z, Encoding.UTF8);
            var s = r.ReadToEnd();
            return s.Length == 0 ? null : s;
        }
        catch { return null; }
    }

    public static AwgProfile? FromAmneziaJson(JsonObject? root)
    {
        if (root == null) return null;
        var name = Str(root, "description");
        if (name.Length == 0) name = Str(root, "hostName");
        if (name.Length == 0) name = "Amnezia";
        if (root["containers"] is JsonArray containers)
            foreach (var c in containers.OfType<JsonObject>())
                foreach (var key in new[] { "awg", "wireguard" })
                {
                    if (c[key] is not JsonObject box) continue;
                    var lastRaw = Str(box, "last_config");
                    if (lastRaw.Length == 0) continue;
                    string conf;
                    try { conf = Str(JsonNode.Parse(lastRaw)!.AsObject(), "config"); } catch { conf = lastRaw; }
                    if (conf.Length > 0 && ParseConf(conf, name) is { } p) return p;
                }
        var plain = Str(root, "config");
        return plain.Length > 0 ? ParseConf(plain, name) : null;
    }

    public static AwgProfile? ParseAny(string text, string name = "Amnezia")
    {
        var t = text.Trim();
        if (t.StartsWith("vpn://")) return ParseLink(t);
        if (t.StartsWith('{')) { try { return FromAmneziaJson(JsonNode.Parse(t)?.AsObject()); } catch { return null; } }
        if (t.Contains("[Interface]", StringComparison.OrdinalIgnoreCase)) return ParseConf(t, name);
        return null;
    }

    private static string Str(JsonObject o, string k) =>
        o[k] is JsonValue v && v.TryGetValue<string>(out var s) ? s : "";
}
