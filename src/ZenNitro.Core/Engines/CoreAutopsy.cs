using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using ZenNitro.Core.Net;

namespace ZenNitro.Core.Engines;

// РАЗБОР ОШИБОК ЯДРА ПО БАЙТАМ — порт Android 3.9.5 CoreAutopsy.kt.
//
// На новую ошибку с адресом (refused / timeout / reset / unreachable / pipe /
// eof / cert) делает быстрый побайтовый разбор мимо туннеля:
//  • чужой адрес: TCP SYN + контроль ya.ru:443 (сравнение RTT ловит поддельный
//    RST от оператора/ТСПУ), при SYN-ACK — TLS ClientHello с hex-дампом;
//  • 127.0.0.1: проверка нашего Xray SOCKS5 приветствием 05 02 00 02;
//  • local / viaProxy / без адреса — понятное объяснение.
// Троттлинг: не чаще раза в 10 мин на ключ, ≤20 в час, по одному за раз.
public static class CoreAutopsy
{
    public static volatile bool Enabled = true;
    public static volatile string NodeHost = "";
    public static volatile string NodeSniName = "";

    // Состояние Xray (подставляется из Tunnel; по умолчанию читает Tunnel.I.Xray).
    public static Func<(int port, bool running, bool respawning, string lastError)> XrayState { get; set; } =
        () => (Tunnel.I.Xray.Port, Tunnel.I.Xray.Running, Tunnel.I.Xray.Respawning, Tunnel.I.Xray.LastError);

    public static Action<string> Sink { get; set; } = s => Journal.Parse(s);

    private static readonly object Gate = new();
    private static readonly Dictionary<string, long> Seen = new();
    private static readonly Queue<long> Hour = new();
    private static volatile bool _busy;

    private static readonly Regex DialRe = new(@"dial (tcp|udp) \[?([0-9a-fA-F.:]+?)\]?:(\d+)", RegexOptions.Compiled);
    private static readonly Regex ArrowRe = new(@"(tcp|udp) \[?([0-9a-fA-F.:]*?)\]?:(\d+)->\[?([0-9a-fA-F.:]+?)\]?:(\d+)", RegexOptions.Compiled);
    private static readonly Regex ViaProxyRe = new(@"using outbound/[^\[ ]*\[proxy\]", RegexOptions.Compiled);
    private static readonly Regex DigitsRe = new(@"\d+", RegexOptions.Compiled);

    private static bool IsLo(string ip) => ip is "127.0.0.1" or "::1";

    public readonly record struct Ends(string Ip, int Port, string SrcIp, int SrcPort);

    public static string? Kind(string t) => t switch
    {
        _ when Regex.IsMatch(t, @"connection refused|actively refused|отверг запрос", RegexOptions.IgnoreCase) => "refused",
        _ when Regex.IsMatch(t, @"i/o timeout|timed out|deadline exceeded", RegexOptions.IgnoreCase) => "timeout",
        _ when Regex.IsMatch(t, @"reset by peer|connection reset|forcibly closed|принудительно разорвано", RegexOptions.IgnoreCase) => "reset",
        _ when Regex.IsMatch(t, @"network is unreachable|no route to host|unreachable network", RegexOptions.IgnoreCase) => "unreachable",
        _ when Regex.IsMatch(t, @"broken pipe", RegexOptions.IgnoreCase) => "pipe",
        _ when Regex.IsMatch(t, @"\bEOF\b", RegexOptions.IgnoreCase) => "eof",
        _ when Regex.IsMatch(t, @"reality verification|certificate|x509", RegexOptions.IgnoreCase) => "cert",
        _ => null
    };

    public static Ends Parse(string text)
    {
        var dm = DialRe.Match(text);
        if (dm.Success)
            return new Ends(dm.Groups[2].Value, int.TryParse(dm.Groups[3].Value, out var dp) ? dp : 0, "", 0);
        var am = ArrowRe.Match(text);
        if (!am.Success) return new Ends("", 0, "", 0);
        return new Ends(
            am.Groups[4].Value, int.TryParse(am.Groups[5].Value, out var p) ? p : 0,
            am.Groups[2].Value, int.TryParse(am.Groups[3].Value, out var sp) ? sp : 0);
    }

    public static void ResetThrottle()
    {
        lock (Gate) { Seen.Clear(); Hour.Clear(); }
    }

    public static void OnError(string text)
    {
        if (!Enabled || string.IsNullOrEmpty(text)) return;
        if (text.StartsWith("⚠") || text.StartsWith("✅") || text.StartsWith("🔬")) return;
        if (CoreNoise.IsBenign(text)) return;
        var k = Kind(text);
        if (k == null) return;

        var local = text.Contains("report handshake success", StringComparison.OrdinalIgnoreCase);
        var viaProxy = ViaProxyRe.IsMatch(text) && !DialRe.IsMatch(text);
        var ends = Parse(text);
        var (xport, _, _, _) = XrayState();
        var loPair = IsLo(ends.Ip) && IsLo(ends.SrcIp);

        var key = local ? $"app:{k}"
            : viaProxy ? $"proxy:{k}"
            : loPair ? $"lo:{(ends.SrcPort == xport ? "xray-in" : ends.Port == xport ? "to-xray" : "other")}:{k}"
            : ends.Ip.Length == 0 ? $"noaddr:{k}:" + DigitsRe.Replace(text, "#")[..Math.Min(60, DigitsRe.Replace(text, "#").Length)]
            : $"{ends.Ip}:{ends.Port}:{k}";

        var now = Environment.TickCount64;
        lock (Gate)
        {
            if ((Seen.TryGetValue(key, out var prev) && prev > now - 600_000L) || _busy) return;
            while (Hour.Count > 0 && now - Hour.Peek() > 3_600_000L) Hour.Dequeue();
            if (Hour.Count >= 20) return;
            Seen[key] = now;
            Hour.Enqueue(now);
            _busy = true;
        }

        _ = Task.Run(async () =>
        {
            try { await RunAutopsyAsync(text, k, ends.Ip, ends.Port, local, loPair ? ends.SrcPort : 0, viaProxy); }
            catch { }
            finally { _busy = false; }
        });
    }

    private static string Says(string k) => k switch
    {
        "refused" => "на наш SYN ответили RST: порт закрыт, либо сброс подделан по пути",
        "timeout" => "на SYN или данные — тишина: пакеты съедены (дроп) или сервер не успел",
        "reset" => "уже открытое соединение сбросили (RST посреди потока)",
        "unreachable" => "у компьютера в эту секунду не было маршрута: сеть пропала или менялась",
        "pipe" => "писали в соединение, которое другой конец уже закрыл",
        "eof" => "другой конец закрыл соединение раньше ответа",
        "cert" => "сервер показал не тот сертификат / Reality не сошлась",
        _ => ""
    };

    private static async Task RunAutopsyAsync(string text, string k, string ip, int port, bool local, int loSrc, bool viaProxy)
    {
        var outL = new List<string>
        {
            $"🔬 разбор ошибки ядра: «{(text.Length > 150 ? text[..150] : text)}»",
            "   это значит: " + (local
                ? "TUN ответил приложению «соединено» только после дозвона, а приложение к тому времени уже закрыло сокет"
                : Says(k))
        };
        var d = new Dictionary<string, string> { ["err"] = k };
        var (xport, _, _, _) = XrayState();
        string verdict;

        if (local)
        {
            d["ep"] = "app";
            verdict = "Это не сеть: приложение бросило соединение раньше, чем ядро дозвонилось до сайта — смотри дозвоны до сервера в следе ядра";
        }
        else if (viaProxy)
        {
            d["ep"] = "proxy";
            verdict = "Это не сайт: соединение к нему шло ЧЕРЕЗ ТУННЕЛЬ и не открылось вовремя — не доставила нода (перегруз или глушат канал)";
        }
        else if (ip.Length == 0)
        {
            d["ep"] = "-";
            verdict = "Адреса в строке нет — разбирать линию не к чему; " +
                      (k == "unreachable" ? "в журнале рядом должна быть смена сети" : "смотри соседние строки ядра");
        }
        else if (loSrc > 0 && loSrc == xport)
            verdict = await XrayInboundAsync(loSrc, port, k, outL, d);
        else if (IsLo(ip) && loSrc > 0 && port != xport)
        {
            d["ep"] = $"127.0.0.1:{loSrc}->{port}";
            verdict = $"Обрыв между ядрами внутри ПК (127.0.0.1:{loSrc} → :{port}), наружу этот сокет не ходит — одна сторона закрыла соединение раньше другой";
        }
        else if (IsLo(ip))
            verdict = await LoopbackAsync(port, outL, d);
        else
            verdict = await RemoteAsync(ip, port, outL, d);

        outL.Add("   #AUTOPSY " + string.Join(" ", d.Select(kv => $"{kv.Key}={kv.Value.Replace(' ', '_')}")));
        outL.Add("   ⇒ " + verdict);
        Sink(string.Join("\n", outL));
    }

    private static async Task<string> XrayInboundAsync(int xport, int peer, string k, List<string> outL, Dictionary<string, string> d)
    {
        var (_, running, respawning, _) = XrayState();
        d["ep"] = $"xray-in:{xport}<-{peer}";
        outL.Add($"   1 127.0.0.1:{xport} — SOCKS нашего Xray; :{peer} — временный порт sing-box, который через него вёл соединение");
        outL.Add($"   2 Xray: процесс {(running ? "жив" : "НЕ жив")}{(respawning ? ", прямо сейчас перезапускается" : "")}");
        d["xray"] = running ? "alive" : "dead";
        var code = await ExchangeAsync("127.0.0.1", xport, new byte[] { 5, 2, 0, 2 }, "SOCKS5 приветствие", outL, "   3 SOCKS", loopback: true);
        d["socks"] = code;
        return code.StartsWith("ok05")
            ? $"Xray жив и отвечает SOCKS5 как положено. Соединение закрыл sing-box — его бросило приложение ({(k == "pipe" ? "Xray ещё писал ответ" : "сброс посреди потока")}). Не сеть и не нода"
            : $"Xray на своём порту SOCKS не отвечает ({code}) — sing-box рвал соединения, потому что Xray завис или упал";
    }

    private static async Task<string> LoopbackAsync(int port, List<string> outL, Dictionary<string, string> d)
    {
        var (xport, running, respawning, lastErr) = XrayState();
        d["ep"] = $"127.0.0.1:{port}";
        var ours = port == xport;
        outL.Add($"   1 127.0.0.1:{port} — {(ours ? "это SOCKS нашего Xray" : $"локальный порт (не Xray: у Xray сейчас {xport})")}");
        outL.Add($"   2 Xray: процесс {(running ? "жив" : "НЕ жив")}{(respawning ? ", прямо сейчас перезапускается" : "")}" +
                 (lastErr.Length > 0 ? $" · последняя ошибка: {(lastErr.Length > 80 ? lastErr[..80] : lastErr)}" : ""));
        d["xray"] = running ? "alive" : "dead";
        var code = await ExchangeAsync("127.0.0.1", port, new byte[] { 5, 2, 0, 2 }, "SOCKS5 приветствие", outL, "   3 SOCKS", loopback: true);
        d["socks"] = code;
        if (!ours) return $"Порт {port} уже не наш Xray — ядро стучалось в старый порт после перезапуска Xray";
        if (code.StartsWith("ok05")) return "Xray отвечает SOCKS5 как положено — ошибка была на миг перезапуска и прошла";
        if (!running) return "Xray упал — sing-box стучится в пустой порт. Сторож поднимет Xray заново";
        return $"Xray жив, но SOCKS не отвечает как надо ({code}) — Xray завис; поможет перезапуск Xray";
    }

    private static async Task<string> RemoteAsync(string ip, int port, List<string> outL, Dictionary<string, string> d)
    {
        d["ep"] = $"{ip}:{port}";
        var (ms, err) = await SynAsync(ip, port, 3500);
        var syn = err == null ? "SYN-ACK" : ErrCode(err);
        outL.Add($"   1 TCP SYN → {ip}:{port} мимо туннеля: {syn} за {ms} мс");
        d["syn"] = $"{syn}:{ms}";

        var yaIp = await Resolver.ResolveAsync("ya.ru") ?? "5.255.255.242";
        var (cms, cerr) = await SynAsync(yaIp, 443, 3000);
        var ctl = cerr == null ? "SYN-ACK" : ErrCode(cerr);
        outL.Add($"   2 контроль ya.ru:443: {ctl} за {cms} мс");
        d["ctl"] = $"{(cerr == null ? "ok" : ctl)}:{cms}";
        outL.Add($"   3 сети: {NetCheck.NetsLine()}");

        if (err == null)
        {
            var sni = await NodeSniAsync(ip);
            if (port != 80 && sni.Length > 0)
            {
                var hello = Probe.ClientHello(sni);
                var code = await ExchangeAsync(ip, port, hello, $"TLS ClientHello ({sni}, {hello.Length} Б)", outL, "   4 TLS", loopback: false);
                d["tls"] = code;
                return code == "hello"
                    ? $"Сейчас {ip}:{port} отвечает и на SYN, и на приветствие TLS — ошибка была мгновенной (провал сети/пересадка). Линия чистая"
                    : $"SYN проходит, а приветствие TLS ({sni}) — нет ({code})";
            }
            return $"Сейчас {ip}:{port} отвечает на SYN за {ms} мс — ошибка была мгновенной (провал сети или перегруз сервера)";
        }

        if (cerr != null) return "Молчит и контроль ya.ru — в эту секунду не возит сама сеть, к серверу претензий нет";
        if (syn == "ECONNREFUSED" && ms * 3 < Math.Max(1, cms) && ms < 15)
            return $"RST пришёл за {ms} мс — втрое быстрее, чем живой ya.ru ({cms} мс): сброс подделан рядом (оператор/ТСПУ), до сервера SYN не дошёл";
        if (syn == "ECONNREFUSED")
            return $"RST за {ms} мс (ya.ru — {cms} мс): порт {port} на сервере закрыт или сервис на нём лежит — это у провайдера ноды";
        if (syn == "ETIMEDOUT")
            return $"SYN до {ip}:{port} без ответа, а ya.ru жив за {cms} мс — адрес режут (дроп по IP/порту) или сервер выключен";
        return $"До {ip}:{port}: {syn} за {ms} мс при живом ya.ru ({cms} мс)";
    }

    private static async Task<(long ms, Exception? err)> SynAsync(string ip, int port, int timeoutMs)
    {
        var t0 = Environment.TickCount64;
        try
        {
            var addr = IPAddress.Parse(ip.Trim('[', ']'));
            using var s = await Physical.ConnectAsync(new IPEndPoint(addr, port), timeoutMs);
            return (Math.Max(1, Environment.TickCount64 - t0), null);
        }
        catch (Exception e) { return (Math.Max(1, Environment.TickCount64 - t0), e); }
    }

    private static async Task<string> ExchangeAsync(string ip, int port, byte[] payload, string label,
        List<string> outL, string prefix, bool loopback)
    {
        var t0 = Environment.TickCount64;
        try
        {
            var ep = new IPEndPoint(IPAddress.Parse(ip.Trim('[', ']')), port);
            using var s = loopback ? new Socket(ep.AddressFamily, SocketType.Stream, ProtocolType.Tcp) : Physical.Tcp(ep.AddressFamily);
            using var cts = new CancellationTokenSource(3500);
            await s.ConnectAsync(ep, cts.Token);
            await s.SendAsync(payload, SocketFlags.None, cts.Token);
            var buf = new byte[64];
            var n = await s.ReceiveAsync(buf, SocketFlags.None, cts.Token);
            var ms = Math.Max(1, Environment.TickCount64 - t0);
            var txHex = Convert.ToHexString(payload, 0, Math.Min(payload.Length, 16)).ToLowerInvariant();
            if (n == 0)
            {
                outL.Add($"{prefix}: {label} ({txHex}…) → FIN (0 Б) за {ms} мс");
                return "fin";
            }
            var rxHex = Convert.ToHexString(buf, 0, Math.Min(n, 24)).ToLowerInvariant();
            outL.Add($"{prefix}: {label} ({txHex}…) → {n} Б ({rxHex}) за {ms} мс");
            if (loopback && n >= 2 && buf[0] == 5) return $"ok05_{buf[1]:x2}";
            if (!loopback && buf[0] == 0x16) return "hello";
            if (!loopback && buf[0] == 0x15) return n >= 7 ? $"alert_{buf[5]:x2}{buf[6]:x2}" : "alert";
            if (!loopback && buf[0] == (byte)'H') return "http";
            return $"bytes_{buf[0]:x2}";
        }
        catch (OperationCanceledException)
        {
            outL.Add($"{prefix}: {label} → тишина (timeout {Environment.TickCount64 - t0} мс)");
            return "timeout";
        }
        catch (Exception e)
        {
            var code = ErrCode(e);
            outL.Add($"{prefix}: {label} → {code} за {Environment.TickCount64 - t0} мс");
            return code;
        }
    }

    private static string ErrCode(Exception e) => e switch
    {
        OperationCanceledException => "ETIMEDOUT",
        SocketException se => se.SocketErrorCode switch
        {
            SocketError.ConnectionRefused => "ECONNREFUSED",
            SocketError.ConnectionReset => "ECONNRESET",
            SocketError.TimedOut => "ETIMEDOUT",
            SocketError.NetworkUnreachable => "ENETUNREACH",
            SocketError.HostUnreachable => "EHOSTUNREACH",
            _ => se.SocketErrorCode.ToString()
        },
        _ => e.GetBaseException().GetType().Name
    };

    private static async Task<string> NodeSniAsync(string ip)
    {
        var h = NodeHost;
        if (h.Length == 0) return "";
        if (ip == h || await Resolver.ResolveAsync(h) == ip)
            return NodeSniName.Length > 0 ? NodeSniName : h;
        return "";
    }
}
