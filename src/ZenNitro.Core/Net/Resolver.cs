using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;

namespace ZenNitro.Core.Net;

// DoH-резолвер по IP (RFC 8484, бинарный DNS), мимо туннеля и мимо DNS
// провайдера, который подменяет ответы. Порт core/Resolver.kt.
public static class Resolver
{
    private static readonly ConcurrentDictionary<string, (string ip, DateTime until)> Cache = new();
    public static Func<string> Preferred { get; set; } = () => DnsChoice.List[DnsChoice.Preferred].Url;

    private static readonly HttpClient Doh = NetHttp.Physical(TimeSpan.FromSeconds(5));

    public static void Flush() => Cache.Clear();
    public static int CacheCount => Cache.Count;
    public static IEnumerable<string> CacheDump() => Cache.Select(kv => $"{kv.Key} → {kv.Value.ip} (до {kv.Value.until:HH:mm:ss})");

    public static string? Resolve(string host) => ResolveAsync(host).GetAwaiter().GetResult();

    public static async Task<string?> ResolveAsync(string host, CancellationToken ct = default)
    {
        host = host.Trim().Trim('[', ']').TrimEnd('.');
        if (host.Length == 0) return null;
        if (IPAddress.TryParse(host, out _)) return host;
        if (Cache.TryGetValue(host, out var c) && c.until > DateTime.UtcNow) return c.ip;

        var tried = new List<string>();
        var first = Preferred();
        var order = new List<string>();
        if (first.StartsWith("https://")) order.Add(first);
        foreach (var i in DnsChoice.FallbackOrder.Take(4))
            if (!order.Contains(DnsChoice.List[i].Url)) order.Add(DnsChoice.List[i].Url);
        foreach (var url in order)
        {
            tried.Add(url);
            var r = await QueryAsync(url, host, 1, ct);
            if (r != null)
            {
                Cache[host] = (r.Value.ip, DateTime.UtcNow.AddSeconds(Math.Clamp(r.Value.ttl, 60, 3600)));
                return r.Value.ip;
            }
        }
        // Последняя надежда — системный резолвер (DNS провайдера).
        try
        {
            var a = await Dns.GetHostAddressesAsync(host, AddressFamily.InterNetwork, ct);
            if (a.Length > 0)
            {
                Cache[host] = (a[0].ToString(), DateTime.UtcNow.AddMinutes(5));
                return a[0].ToString();
            }
        }
        catch { }
        return null;
    }

    // Один запрос DoH. type 1 = A, 28 = AAAA.
    public static async Task<(string ip, int ttl)?> QueryAsync(string url, string host, int type, CancellationToken ct = default)
    {
        try
        {
            var q = Build(host, (ushort)type);
            using var req = new HttpRequestMessage(HttpMethod.Post, url) { Content = new ByteArrayContent(q) };
            req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
            req.Headers.Accept.ParseAdd("application/dns-message");
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(4000);
            using var resp = await Doh.SendAsync(req, cts.Token);
            if (!resp.IsSuccessStatusCode) return null;
            var body = await resp.Content.ReadAsByteArrayAsync(cts.Token);
            return ParseFirst(body, (ushort)type);
        }
        catch { return null; }
    }

    // Проверка резолвера: время ответа на запрос example.com, -1 — молчит.
    public static async Task<int> ProbeAsync(string url)
    {
        var t = Environment.TickCount64;
        var r = await QueryAsync(url, "www.google.com", 1);
        return r == null ? -1 : (int)(Environment.TickCount64 - t);
    }

    private static byte[] Build(string host, ushort type)
    {
        var ms = new MemoryStream();
        Span<byte> hdr = stackalloc byte[12];
        hdr.Clear();
        BinaryPrimitives.WriteUInt16BigEndian(hdr, 0);         // id = 0 (кешируемо, RFC 8484)
        hdr[2] = 0x01;                                         // RD
        BinaryPrimitives.WriteUInt16BigEndian(hdr[4..], 1);    // QDCOUNT
        ms.Write(hdr);
        foreach (var label in host.Split('.'))
        {
            string ascii;
            try { ascii = label.Length == 0 ? "" : new System.Globalization.IdnMapping().GetAscii(label); }
            catch (ArgumentException) { ascii = label; }
            var b = System.Text.Encoding.ASCII.GetBytes(ascii);
            ms.WriteByte((byte)b.Length);
            ms.Write(b);
        }
        ms.WriteByte(0);
        Span<byte> tail = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(tail, type);
        BinaryPrimitives.WriteUInt16BigEndian(tail[2..], 1);   // IN
        ms.Write(tail);
        return ms.ToArray();
    }

    private static int SkipName(byte[] m, int p)
    {
        while (p < m.Length)
        {
            var len = m[p];
            if (len == 0) return p + 1;
            if ((len & 0xC0) == 0xC0) return p + 2;
            p += len + 1;
        }
        return p;
    }

    private static (string ip, int ttl)? ParseFirst(byte[] m, ushort want)
    {
        if (m.Length < 12) return null;
        if ((m[3] & 0x0F) != 0) return null;                   // RCODE != NOERROR
        int qd = BinaryPrimitives.ReadUInt16BigEndian(m.AsSpan(4)), an = BinaryPrimitives.ReadUInt16BigEndian(m.AsSpan(6));
        var p = 12;
        for (var i = 0; i < qd; i++) p = SkipName(m, p) + 4;
        for (var i = 0; i < an && p + 10 <= m.Length; i++)
        {
            p = SkipName(m, p);
            if (p + 10 > m.Length) break;
            var type = BinaryPrimitives.ReadUInt16BigEndian(m.AsSpan(p));
            var ttl = (int)BinaryPrimitives.ReadUInt32BigEndian(m.AsSpan(p + 4));
            var rdlen = BinaryPrimitives.ReadUInt16BigEndian(m.AsSpan(p + 8));
            p += 10;
            if (p + rdlen > m.Length) break;
            if (type == want && ((want == 1 && rdlen == 4) || (want == 28 && rdlen == 16)))
                return (new IPAddress(m.AsSpan(p, rdlen)).ToString(), ttl);
            p += rdlen;
        }
        return null;
    }
}
