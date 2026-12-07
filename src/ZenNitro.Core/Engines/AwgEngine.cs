using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using ZenNitro.Core.Model;
using ZenNitro.Core.Net;
using ZenNitro.Core.Parsing;

namespace ZenNitro.Core.Engines;

// AmneziaWG на Windows: amneziawg-go.exe поднимает wintun-адаптер и слушает
// UAPI на именованном канале; конфиг кладём тем же UAPI-текстом, что и
// Android (AmneziaCore.buildUapi), адреса/маршруты/DNS — через netsh
// (это и есть «awg-quick» для Windows).
public sealed class AwgEngine : ProcEngine
{
    protected override string Tag => "AWG";
    public const string Build = "v3.1.20261116";
    private string _endpointIp = "";
    private int _physIdx = -1;
    private string _gateway = "";

    private static string PipeName => @"ProtectedPrefix\Administrators\AmneziaWG\" + Physical.AwgName;

    // ------------------------------------------------------------ UAPI
    public static string BuildUapi(AwgProfile p, string? resolvedHost)
    {
        var sb = new StringBuilder();
        sb.Append("private_key=").Append(B64.ToHex(p.PrivateKey)).Append('\n');
        sb.Append("listen_port=").Append(p.ListenPort).Append('\n');
        foreach (var (k, v) in p.Junk)
            if (UapiLine(k, v) is { } line) sb.Append(line).Append('\n');
        sb.Append("replace_peers=true\n");
        if (p.PeerPublicKey.Length > 0) sb.Append("public_key=").Append(B64.ToHex(p.PeerPublicKey)).Append('\n');
        if (p.PresharedKey.Length > 0) sb.Append("preshared_key=").Append(B64.ToHex(p.PresharedKey)).Append('\n');
        var host = resolvedHost ?? p.EndpointHost;
        sb.Append("endpoint=").Append(host.Contains(':') ? $"[{host}]:{p.EndpointPort}" : $"{host}:{p.EndpointPort}").Append('\n');
        var ka = p.KeepaliveRange.Length > 0 ? p.KeepaliveRange : p.Keepalive > 0 ? p.Keepalive.ToString() : "";
        if (ka.Length > 0) sb.Append("persistent_keepalive_interval=").Append(ka).Append('\n');
        sb.Append("replace_allowed_ips=true\n");
        foreach (var ip in p.AllowedIps) sb.Append("allowed_ip=").Append(ip).Append('\n');
        return sb.ToString();
    }

    private static string? UapiLine(string k, string v) => k switch
    {
        "jc" or "jmin" or "jmax" or "s1" or "s2" or "s3" or "s4" or "h1" or "h2" or "h3" or "h4" or "i1" or "i2" or "i3" or "i4" or "i5" => $"{k}={v}",
        "headerprotectionkey" => $"header_protection_key={B64.ToHex(v)}",
        "contentpaddingaddition" => $"content_padding_addition={v.Replace(" ", "")}",
        "rekeyaftertime" => $"rekey_after_time={v.Replace(" ", "")}",
        "rekeytimeout" => $"rekey_timeout={v.Replace(" ", "")}",
        "rejectaftertime" => $"reject_after_time={v.Replace(" ", "")}",
        "keepalivetimeout" => $"keepalive_timeout={v.Replace(" ", "")}",
        "maxhandshakeattempts" => $"max_handshake_attempts={v.Replace(" ", "")}",
        "randomtrailers" => $"random_trailers={Bool(v)}",
        "disablecookies" => $"disable_cookies={Bool(v)}",
        _ => null    // j1..j3/itime — мусор ранних 1.5, ядро v3 их не знает
    };

    private static string Bool(string v) => v.Trim().ToLowerInvariant() is "on" or "1" or "true" or "yes" or "y" or "enabled" ? "true" : "false";

    // Linux: UAPI amneziawg-go — unix-сокет /run/amneziawg/<интерфейс>.sock
    // (каталог от имени пользователя готовит помощник: awg-prep).
    private static string LinuxSock => $"/run/amneziawg/{Physical.AwgName}.sock";

    private static string IpcUnix(string request, int timeoutMs)
    {
        using var s = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        s.ReceiveTimeout = timeoutMs; s.SendTimeout = timeoutMs;
        s.Connect(new UnixDomainSocketEndPoint(LinuxSock));
        s.Send(Encoding.UTF8.GetBytes(request));
        var sb = new StringBuilder();
        var buf = new byte[8192];
        while (true)
        {
            var n = s.Receive(buf);
            if (n <= 0) break;
            sb.Append(Encoding.UTF8.GetString(buf, 0, n));
            if (sb.ToString().Contains("\n\n")) break;
        }
        return sb.ToString();
    }

    private static string Ipc(string request, int timeoutMs = 4000)
    {
        if (!OperatingSystem.IsWindows()) return IpcUnix(request, timeoutMs);
        using var pipe = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut);
        pipe.Connect(timeoutMs);
        var data = Encoding.ASCII.GetBytes(request);
        pipe.Write(data, 0, data.Length);
        pipe.Flush();
        var sb = new StringBuilder();
        var buf = new byte[4096];
        while (true)
        {
            var n = pipe.Read(buf, 0, buf.Length);
            if (n <= 0) break;
            sb.Append(Encoding.ASCII.GetString(buf, 0, n));
            if (sb.ToString().Contains("\n\n")) break;
        }
        return sb.ToString();
    }

    public (long rx, long tx, long handshakeSec) Stats()
    {
        try
        {
            long rx = 0, tx = 0, hs = 0;
            foreach (var line in Ipc("get=1\n\n", 1500).Split('\n'))
            {
                var i = line.IndexOf('=');
                if (i < 0) continue;
                var k = line[..i]; var v = line[(i + 1)..];
                if (k == "rx_bytes") rx += long.TryParse(v, out var a) ? a : 0;
                else if (k == "tx_bytes") tx += long.TryParse(v, out var b) ? b : 0;
                else if (k == "last_handshake_time_sec") hs = long.TryParse(v, out var c) ? c : 0;
            }
            return (rx, tx, hs);
        }
        catch { return (0, 0, 0); }
    }

    private static int Netsh(string args, Action<string>? onLog = null)
    {
        var psi = new ProcessStartInfo("netsh.exe", args)
        { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        using var p = Process.Start(psi)!;
        var o = (p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd()).Trim();
        p.WaitForExit(8000);
        if (p.ExitCode != 0 && onLog != null && o.Length > 0) onLog($"⚠️ netsh {args.Split(' ')[2]}: {o}");
        return p.ExitCode;
    }

    private static (string addr, string mask, int prefix) Cidr4(string cidr)
    {
        var parts = cidr.Split('/');
        var prefix = parts.Length > 1 && int.TryParse(parts[1], out var p) ? p : 32;
        var m = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
        var mask = new IPAddress(BitConverter.GetBytes(IPAddress.HostToNetworkOrder((int)m))).ToString();
        return (parts[0], mask, prefix);
    }

    // ---------------------------------------------------------------- Linux
    // amneziawg-go с CAP_NET_ADMIN (копия из /usr/local/libexec/zen-nitro)
    // поднимает интерфейс zenawg0 от имени пользователя; адреса, маршруты (как
    // wg-quick: таблица 51820 + «not fwmark») и DNS ставит корневой помощник.
    // Собственные пакеты AWG — с меткой: мимо туннеля и сквозь kill switch.
    private bool StartLinux(AwgProfile p, Action<string> onLog)
    {
        var reaped = ReapByName("amneziawg-go");
        if (reaped > 0) onLog($"♻️ Погасил брошенный amneziawg-go ({reaped})");
        if (!File.Exists(Paths.Awg)) { LastError = "нет cores/amneziawg-go"; return false; }
        if (!LinuxRoot.Installed) { LastError = LinuxRoot.SetupHint; return false; }
        _endpointIp = Resolver.Resolve(p.EndpointHost) ?? "";
        if (_endpointIp.Length == 0) { LastError = $"адрес {p.EndpointHost} не найден"; return false; }
        onLog($"🔎 {p.EndpointHost} → {_endpointIp}");

        var prep = LinuxRoot.Run("awg-prep");
        if (!prep.ok) { LastError = "каталог UAPI: " + prep.output; return false; }
        try
        {
            Launch(Paths.Awg, new[] { "-f", Physical.AwgName }, Paths.Cores, line =>
            {
                if (line.Contains("Error") || line.Contains("Failed") || line.Contains("handshake") || line.Contains("started"))
                    onLog("[AWG] " + (line.Length > 200 ? line[..200] : line));
            });
        }
        catch (Exception e) { LastError = e.Message; return false; }

        var ok = false;
        for (var i = 0; i < 40 && !ok; i++)
        {
            if (Proc is { HasExited: true })
            {
                LastError = $"amneziawg-go завершился (код {Proc.ExitCode})" +
                    (Paths.Awg.StartsWith(Paths.LinuxLibexec) ? "" : " — у ядра нет права на TUN: " + LinuxRoot.SetupHint);
                return false;
            }
            try { Ipc("get=1\n\n", 300); ok = true; } catch { Thread.Sleep(150); }
        }
        if (!ok) { LastError = "UAPI amneziawg-go не ответил"; return false; }

        var resp = Ipc("set=1\n" + $"fwmark={Config.SingBoxConfig.LinuxMark}\n" + BuildUapi(p, _endpointIp) + "\n");
        if (!resp.Contains("errno=0")) { LastError = "ядро отвергло конфиг: " + resp.Trim().Replace("\n", " "); return false; }

        var addrs = string.Join(",", p.Addresses.Where(a => a.Length > 0));
        var dns = p.Dns.Where(d => IPAddress.TryParse(d, out _)).ToList();
        if (dns.Count == 0) dns.Add("9.9.9.9");
        var full = p.AllowedIps.Any(x => x.StartsWith("0.0.0.0/0"));
        var routes = full ? "full" : string.Join(",", p.AllowedIps.Where(x => x.Length > 0));
        var up = LinuxRoot.Run("awg-up", Physical.AwgName, p.Mtu.ToString(), addrs, string.Join(",", dns), routes.Length > 0 ? routes : "full");
        if (!up.ok) { LastError = "адреса и маршруты AWG: " + up.output; return false; }

        onLog($"🔐 AWG ({p.Badge()}) поднят: интерфейс {Physical.AwgName}, сервер {_endpointIp}:{p.EndpointPort}");
        return true;
    }

    public bool Start(AwgProfile p, Action<string> onLog)
    {
        Stop();
        if (!OperatingSystem.IsWindows()) return StartLinux(p, onLog);
        var reaped = ReapByName("amneziawg-go.exe");
        if (reaped > 0) onLog($"♻️ Погасил брошенный amneziawg-go ({reaped})");
        if (!File.Exists(Paths.Awg)) { LastError = "нет cores\\amneziawg-go.exe"; return false; }

        // До подъёма: физический интерфейс и шлюз — для маршрута до сервера.
        _physIdx = Physical.IfIndex();
        var nic = Physical.Nic();
        _gateway = nic?.GetIPProperties().GatewayAddresses
            .FirstOrDefault(g => g.Address.AddressFamily == AddressFamily.InterNetwork)?.Address.ToString() ?? "";
        _endpointIp = Resolver.Resolve(p.EndpointHost) ?? "";
        if (_endpointIp.Length == 0) { LastError = $"адрес {p.EndpointHost} не найден"; return false; }
        onLog($"🔎 {p.EndpointHost} → {_endpointIp}");

        try
        {
            Launch(Paths.Awg, new[] { Physical.AwgName }, Paths.Cores, line =>
            {
                if (line.Contains("Error") || line.Contains("Failed") || line.Contains("handshake") || line.Contains("started"))
                    onLog("[AWG] " + (line.Length > 200 ? line[..200] : line));
            });
        }
        catch (Exception e) { LastError = e.Message; return false; }

        // Ждём канал UAPI.
        var ok = false;
        for (var i = 0; i < 40 && !ok; i++)
        {
            if (Proc is { HasExited: true }) { LastError = $"amneziawg-go завершился (код {Proc.ExitCode}) — нужны права администратора"; return false; }
            try { Ipc("get=1\n\n", 300); ok = true; } catch { Thread.Sleep(150); }
        }
        if (!ok) { LastError = "UAPI amneziawg-go не ответил"; return false; }

        var resp = Ipc("set=1\n" + BuildUapi(p, _endpointIp) + "\n");
        if (!resp.Contains("errno=0")) { LastError = "ядро отвергло конфиг: " + resp.Trim().Replace("\n", " "); return false; }

        var tun = Physical.FindByName(Physical.AwgName);
        var tunIdx = tun?.GetIPProperties().GetIPv4Properties()?.Index ?? -1;
        if (tunIdx <= 0) { LastError = "адаптер AWG не появился"; return false; }

        // Адреса.
        var first4 = true;
        foreach (var a in p.Addresses)
        {
            if (a.Contains(':'))
                Netsh($"interface ipv6 add address interface={tunIdx} address={a} store=active", onLog);
            else
            {
                var (addr, mask, _) = Cidr4(a);
                Netsh(first4
                    ? $"interface ipv4 set address name={tunIdx} source=static address={addr} mask={mask} gateway=none store=active"
                    : $"interface ipv4 add address name={tunIdx} address={addr} mask={mask} store=active", onLog);
                first4 = false;
            }
        }
        Netsh($"interface ipv4 set subinterface {tunIdx} mtu={p.Mtu} store=active", onLog);
        Netsh($"interface ipv4 set interface {tunIdx} metric=5", onLog);

        // Маршрут до сервера — мимо туннеля, через шлюз провайдера.
        if (_physIdx > 0 && _gateway.Length > 0 && !_endpointIp.Contains(':'))
            Netsh($"interface ipv4 add route {_endpointIp}/32 interface={_physIdx} nexthop={_gateway} metric=1 store=active", onLog);

        // Весь трафик — в туннель двумя половинками (не трогаем 0.0.0.0/0 провайдера).
        var full4 = p.AllowedIps.Any(x => x.StartsWith("0.0.0.0/0"));
        if (full4)
        {
            Netsh($"interface ipv4 add route 0.0.0.0/1 interface={tunIdx} metric=5 store=active", onLog);
            Netsh($"interface ipv4 add route 128.0.0.0/1 interface={tunIdx} metric=5 store=active", onLog);
        }
        else
            foreach (var r in p.AllowedIps.Where(x => !x.Contains(':')))
                Netsh($"interface ipv4 add route {r} interface={tunIdx} metric=5 store=active", onLog);
        if (p.Addresses.Any(a => a.Contains(':')) && p.AllowedIps.Any(x => x.StartsWith("::/0")))
        {
            Netsh($"interface ipv6 add route ::/1 interface={tunIdx} metric=5 store=active", onLog);
            Netsh($"interface ipv6 add route 8000::/1 interface={tunIdx} metric=5 store=active", onLog);
        }

        // DNS профиля (или наш Quad9) на интерфейс туннеля.
        var dns = p.Dns.Where(d => IPAddress.TryParse(d, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork).ToList();
        if (dns.Count == 0) dns.Add("9.9.9.9");
        Netsh($"interface ipv4 set dnsservers name={tunIdx} source=static address={dns[0]} register=none validate=no", onLog);
        foreach (var d in dns.Skip(1)) Netsh($"interface ipv4 add dnsservers name={tunIdx} address={d} validate=no", onLog);

        onLog($"🔐 AWG ({p.Badge()}) поднят: адаптер {Physical.AwgName} #{tunIdx}, сервер {_endpointIp}:{p.EndpointPort}");
        return true;
    }

    // Рукопожатие было за последние 3 минуты — канал жив.
    public bool HandshakeFresh()
    {
        var (_, _, hs) = Stats();
        return hs > 0 && DateTimeOffset.UtcNow.ToUnixTimeSeconds() - hs < 180;
    }

    public new void Stop()
    {
        base.Stop();
        if (!OperatingSystem.IsWindows())
        {
            // Правила и таблица 51820 — снять, интерфейс уходит вместе с ядром.
            if (_endpointIp.Length > 0) LinuxRoot.Run("awg-down", Physical.AwgName);
            _endpointIp = "";
            return;
        }
        if (_endpointIp.Length > 0 && _physIdx > 0 && !_endpointIp.Contains(':'))
            Netsh($"interface ipv4 delete route {_endpointIp}/32 interface={_physIdx} store=active");
        _endpointIp = "";
    }
}
