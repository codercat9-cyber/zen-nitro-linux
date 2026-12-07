using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using ZenNitro.Core.Config;
using ZenNitro.Core.Engines;
using ZenNitro.Core.Model;

namespace ZenNitro.Core.Net;

// Пинги нод и проверка линии — по физической сети, мимо туннеля (порт
// Subscriptions.pingAll + LineProbe.kt в сжатом виде).
public static class Probe
{
    public const long PingHold = 60 * 60_000L;
    private static readonly int[] SidePorts = { 443, 80, 8443, 2087, 2083, 2053, 2096, 8080, 8880, 22 };

    private static async Task<IPEndPoint?> Target(string host, int port)
    {
        var ip = Physical.IsIp(host) ? host.Trim('[', ']') : await Resolver.ResolveAsync(host);
        return ip == null ? null : new IPEndPoint(IPAddress.Parse(ip), port);
    }

    public static async Task<int> TcpPing(string host, int port, int timeoutMs)
    {
        var ep = await Target(host, port);
        if (ep == null) return -1;
        var t = Environment.TickCount64;
        try
        {
            using var s = await Physical.ConnectAsync(ep, timeoutMs);
            return (int)Math.Max(1, Environment.TickCount64 - t);
        }
        catch { return -1; }
    }

    // QUIC «какая версия?» (0x1a2a3a4a): живой сервер обязан ответить Version
    // Negotiation с нашим SCID — доказательство, что UDP доходит.
    public static async Task<int> QuicPing(string host, int port, int timeoutMs)
    {
        var ep = await Target(host, port);
        if (ep == null) return -1;
        var scid = RandomNumberGenerator.GetBytes(8);
        var pkt = RandomNumberGenerator.GetBytes(1200);
        pkt[0] = (byte)(0xc0 | (pkt[0] & 0x0f));
        pkt[1] = 0x1a; pkt[2] = 0x2a; pkt[3] = 0x3a; pkt[4] = 0x4a;
        pkt[5] = 8; pkt[14] = 8;
        Array.Copy(scid, 0, pkt, 15, 8);
        try
        {
            using var s = Physical.Udp(ep.AddressFamily);
            s.Connect(ep);
            var buf = new byte[2048];
            for (var i = 0; i < 2; i++)
            {
                var t = Environment.TickCount64;
                await s.SendAsync(pkt, SocketFlags.None);
                using var cts = new CancellationTokenSource(Math.Max(300, timeoutMs / 2));
                int n;
                try { n = await s.ReceiveAsync(buf, SocketFlags.None, cts.Token); }
                catch (OperationCanceledException) { continue; }
                // VN: старший бит, версия 0, DCID ответа == наш SCID.
                if (n > 14 && (buf[0] & 0x80) != 0 && buf[1] == 0 && buf[2] == 0 && buf[3] == 0 && buf[4] == 0 &&
                    buf[5] == 8 && buf.AsSpan(6, 8).SequenceEqual(scid))
                    return (int)Math.Max(1, Environment.TickCount64 - t);
                return (int)Math.Max(1, Environment.TickCount64 - t);   // ответил хоть чем-то — UDP живой
            }
        }
        catch { }
        return -1;
    }

    public static async Task<int> PingNode(Node n, bool gentle = false)
    {
        var wait = gentle ? 1200 : 2000;
        if (n.Quic())
        {
            var obfs = n.Obfs.Length > 0;   // Salamander не ответит на голый QUIC — не тратим время
            if (!obfs)
            {
                var q = await QuicPing(n.Addr, n.Port, wait);
                if (q > 0) { n.PingExact = true; return q; }
            }
        }
        else
        {
            var ms = await TcpPing(n.Addr, n.Port, wait);
            if (ms > 0) { n.PingExact = true; return ms; }
            if (n.Raw.Length > 0)
                foreach (var (h, p) in XrayConfig.GroupEndpoints(n).Skip(1))
                {
                    var g = await TcpPing(h, p, wait);
                    if (g > 0) { n.PingExact = false; return g; }
                }
            return 999;
        }
        // QUIC-нода молчит — оценка по соседнему TCP-порту того же хоста.
        var ports = gentle || n.SilentTries >= Node.SilentLimit ? SidePorts.Take(2) : SidePorts;
        foreach (var p in ports)
        {
            if (p == n.Port) continue;
            var s = await TcpPing(n.Addr, p, gentle ? 900 : 1500);
            if (s > 0) { n.PingExact = false; return s; }
        }
        return -1;
    }

    public static async Task PingAll(IReadOnlyList<Node> nodes, bool gentle = false, Action<Node>? onEach = null, CancellationToken ct = default)
    {
        using var gate = new SemaphoreSlim(gentle ? 8 : 48);
        var tasks = nodes.Select(async n =>
        {
            await gate.WaitAsync(ct);
            try
            {
                var ms = await PingNode(n, gentle);
                var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                if (ms is > 0 and <= 899) { n.Ping = ms; n.PingAt = now; }
                else if (n.PingAt == 0 || now - n.PingAt > PingHold) n.Ping = ms;
                if (n.Quic()) { if (ms > 0) n.SilentTries = 0; else if (!gentle) n.SilentTries++; }
                onEach?.Invoke(n);
            }
            finally { gate.Release(); }
        });
        await Task.WhenAll(tasks);
    }

    // ----------------------------------------------------- проверка линии
    // Ступени: адрес → TCP/UDP → TLS-приветствие с именем ноды → контроль
    // (ya.ru). В конце машинная строка #DIAG для grep.
    public static async Task<(List<string> lines, string verdict)> Line(Node n)
    {
        var outL = new List<string>();
        var diag = new List<string> { $"ep={n.Addr}:{n.Port}", $"t={(n.Quic() ? "udp" : "tcp")}" };
        var t0 = Environment.TickCount64;
        var ip = Physical.IsIp(n.Addr) ? n.Addr : await Resolver.ResolveAsync(n.Addr);
        var dnsMs = Environment.TickCount64 - t0;
        if (ip == null)
        {
            outL.Add($"1 адрес: {n.Addr} не нашёлся за {dnsMs} мс");
            outL.Add("#DIAG " + string.Join(" ", diag.Append("dns=fail").Append("kind=DNS")));
            return (outL, "Адрес сервера не находится — ни DoH, ни DNS провайдера его не знают");
        }
        outL.Add($"1 адрес: {n.Addr} → {ip} за {dnsMs} мс");
        diag.Add($"ip={ip}");

        string verdict;
        if (n.Quic())
        {
            var q = n.Obfs.Length == 0 ? await QuicPing(ip, n.Port, 3000) : -1;
            outL.Add(q > 0 ? $"2 UDP: QUIC ответил за {q} мс" : n.Obfs.Length > 0 ? "2 UDP: Salamander — голый QUIC не проверить" : "2 UDP: тишина на порту ноды");
            diag.Add($"udp={(q > 0 ? q.ToString() : "silent")}");
            verdict = q > 0 ? "UDP до сервера доходит — линия чистая, дело в ядре/ключах" : "UDP к серверу молчит";
        }
        else
        {
            var tcp = await TcpPing(ip, n.Port, 4000);
            outL.Add(tcp > 0 ? $"2 TCP: соединение за {tcp} мс" : "2 TCP: тишина/сброс на SYN");
            diag.Add($"tcp={(tcp > 0 ? tcp.ToString() : "fail")}");
            if (tcp <= 0) verdict = "TCP до сервера не устанавливается — адрес или порт закрыт для этой сети";
            else if (n.Security == "none") verdict = "TCP есть, TLS у ноды нет — линия чистая";
            else
            {
                var sni = n.Sni.Length > 0 ? n.Sni : n.Host.Length > 0 ? n.Host : n.Addr;
                var tls = await TlsHello(ip, n.Port, sni, 5000);
                outL.Add($"3 TLS ({sni}): {tls.text}");
                diag.Add($"tls={tls.code}");
                if (tls.code != "hello")
                {
                    var neutral = await TlsHello(ip, n.Port, "www.microsoft.com", 5000);
                    outL.Add($"3 TLS (нейтральное имя): {neutral.text}");
                    verdict = neutral.code == "hello" ? "Режут по ИМЕНИ (SNI): с нейтральным именем тот же адрес отвечает" : "TLS к этому адресу режут целиком";
                }
                else verdict = "Линия чистая: TCP и TLS проходят";
            }
        }
        var ctl = await TcpPing("ya.ru", 443, 3000);
        outL.Add(ctl > 0 ? $"5 контроль ya.ru: {ctl} мс" : "5 контроль ya.ru: молчит — лежит сама сеть");
        diag.Add($"ctl={(ctl > 0 ? ctl.ToString() : "fail")}");
        if (ctl <= 0) verdict = "Молчит и разрешённый сайт — лежит или глушится сама сеть, ноду не трогаю";
        var trail = CoreTrail.Snapshot();
        if (trail.Count > 0) { outL.Add("6 ядро:"); outL.AddRange(trail.TakeLast(6).Select(x => "   " + x)); }
        diag.Add("core=" + CoreTrail.Code());
        outL.Add("#DIAG " + string.Join(" ", diag));
        return (outL, verdict);
    }

    private static async Task<(string code, string text)> TlsHello(string ip, int port, string sni, int timeoutMs)
    {
        try
        {
            using var s = await Physical.ConnectAsync(new IPEndPoint(IPAddress.Parse(ip), port), timeoutMs);
            var hello = ClientHello(sni);
            await s.SendAsync(hello, SocketFlags.None);
            var buf = new byte[16];
            using var cts = new CancellationTokenSource(timeoutMs);
            var n = await s.ReceiveAsync(buf, SocketFlags.None, cts.Token);
            if (n == 0) return ("fin", "сервер закрыл соединение (FIN)");
            if (buf[0] == 0x16) return ("hello", "ServerHello получен");
            if (buf[0] == 0x15) return ("alert", $"тревога TLS {buf[5]:x2} {buf[6]:x2}");
            if (buf[0] == (byte)'H') return ("http", "ответ HTTP вместо TLS (заглушка оператора?)");
            return ("other", $"ответ {Convert.ToHexString(buf, 0, Math.Min(n, 8))}");
        }
        catch (OperationCanceledException) { return ("silent", "тишина — ответа нет"); }
        catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionReset) { return ("rst", "сброс (RST)"); }
        catch (Exception e) { return ("error", e.Message); }
    }

    public static byte[] ClientHello(string sni)
    {
        static byte[] U16(int v) => new[] { (byte)(v >> 8), (byte)v };
        var ext = new MemoryStream();
        void Ext(int type, byte[] body) { ext.Write(U16(type)); ext.Write(U16(body.Length)); ext.Write(body); }
        var host = Encoding.ASCII.GetBytes(sni);
        Ext(0x0000, U16(host.Length + 3).Concat(new byte[] { 0 }).Concat(U16(host.Length)).Concat(host).ToArray());
        Ext(0x000a, U16(4).Concat(U16(0x001d)).Concat(U16(0x0017)).ToArray());
        var sig = new[] { 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601 };
        Ext(0x000d, U16(sig.Length * 2).Concat(sig.SelectMany(U16)).ToArray());
        var alpn = new byte[] { 2 }.Concat(Encoding.ASCII.GetBytes("h2")).Concat(new byte[] { 8 }).Concat(Encoding.ASCII.GetBytes("http/1.1")).ToArray();
        Ext(0x0010, U16(alpn.Length).Concat(alpn).ToArray());
        Ext(0x002b, new byte[] { 4 }.Concat(U16(0x0304)).Concat(U16(0x0303)).ToArray());
        Ext(0x002d, new byte[] { 1, 1 });
        Ext(0x0033, U16(36).Concat(U16(0x001d)).Concat(U16(32)).Concat(RandomNumberGenerator.GetBytes(32)).ToArray());
        var ciphers = new[] { 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8 };
        var body = new MemoryStream();
        body.Write(U16(0x0303)); body.Write(RandomNumberGenerator.GetBytes(32));
        body.WriteByte(32); body.Write(RandomNumberGenerator.GetBytes(32));
        body.Write(U16(ciphers.Length * 2)); foreach (var c in ciphers) body.Write(U16(c));
        body.WriteByte(1); body.WriteByte(0);
        var e = ext.ToArray(); body.Write(U16(e.Length)); body.Write(e);
        var b = body.ToArray();
        var hs = new byte[] { 1, 0, (byte)(b.Length >> 8), (byte)b.Length }.Concat(b).ToArray();
        return new byte[] { 0x16, 0x03, 0x01 }.Concat(U16(hs.Length)).Concat(hs).ToArray();
    }
}
