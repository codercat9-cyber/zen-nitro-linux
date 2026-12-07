using ZenNitro.Core.Net;

namespace ZenNitro.Core.Engines;

// DPI-щит на Windows — zapret2 (winws2 + Lua поверх WinDivert), а не ByeDPI:
// режет пакеты на уровне драйвера, SOCKS-цепочка не нужна. Пресеты — те же
// шесть, что на Android, переложенные на функции zapret-antidpi.lua.
public sealed class ZapretEngine : ProcEngine
{
    protected override string Tag => "zapret2";

    public sealed record Preset(string Name, string Hint);

    public static readonly IReadOnlyList<Preset> Presets = new[]
    {
        new Preset("Бронебойная (авто)", "сама перебирает три стратегии по провалам (circular)"),
        new Preset("Классическая (split SNI)", "режет приветствие посреди имени сайта"),
        new Preset("Агрессивная (fake+split)", "фейковое приветствие + разбор вразнобой"),
        new Preset("Мульти-сплит", "пять разрезов по ключевым точкам приветствия"),
        new Preset("Мягкая (split method)", "один разрез, минимум вмешательства"),
        new Preset("Максимальная (fake TTL)", "фейки с подобранным TTL до ТСПУ + QUIC"),
    };

    private static string Lua(string f) => "@" + System.IO.Path.Combine(Paths.ZapretDir, "lua", f);

    // Аргументы winws2. ifIdx > 0 — только физический интерфейс (иначе щит
    // покорёжит пакеты внутри нашего же TUN). excludeIp — адрес VPN-сервера,
    // когда человек НЕ просил пускать ноду через щит.
    public static List<string> Args(int preset, int ifIdx, string excludeIp)
    {
        var a = new List<string>
        {
            "--wf-tcp-out=80,443",
            "--wf-udp-out=443",
            "--lua-init=" + Lua("zapret-lib.lua"),
            "--lua-init=" + Lua("zapret-antidpi.lua"),
        };
        if (preset == 0) a.Add("--lua-init=" + Lua("zapret-auto.lua"));
        if (ifIdx > 0) a.Add($"--wf-iface={ifIdx}");
        if (excludeIp.Length > 0 && System.Net.IPAddress.TryParse(excludeIp, out var ip) &&
            ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            a.Add($"--wf-raw-filter=ip.DstAddr!={excludeIp} and ip.SrcAddr!={excludeIp}");

        const string fool = "ip_autottl=-2,3-20:ip6_autottl=-2,3-20";
        switch (preset)
        {
            case 0:
                a.AddRange(new[]
                {
                    "--filter-tcp=80,443", "--filter-l7=http,tls",
                    "--out-range=-s34228",
                    "--in-range=-s5556", "--lua-desync=circular:fails=3",
                    "--in-range=x",
                    "--payload=tls_client_hello",
                    "--lua-desync=multisplit:pos=1,midsld:strategy=1",
                    "--lua-desync=fake:blob=fake_default_tls:tcp_md5:repeats=6:strategy=2",
                    "--lua-desync=multidisorder:pos=midsld:strategy=2",
                    $"--lua-desync=fake:blob=fake_default_tls:{fool}:repeats=6:tls_mod=rnd,dupsid,sni=www.google.com:strategy=3",
                    $"--lua-desync=fakedsplit:pos=midsld:{fool}:strategy=3",
                    "--payload=http_req",
                    "--lua-desync=multisplit:pos=method+2:strategy=1",
                    "--lua-desync=fake:blob=fake_default_http:tcp_md5:strategy=2",
                    "--lua-desync=multisplit:pos=host+1:strategy=2",
                    $"--lua-desync=fakedsplit:pos=host+1:{fool}:strategy=3",
                });
                break;
            case 1:
                a.AddRange(new[]
                {
                    "--filter-tcp=80,443", "--filter-l7=http,tls", "--out-range=-d10",
                    "--payload=tls_client_hello", "--lua-desync=multisplit:pos=1,midsld",
                    "--payload=http_req", "--lua-desync=multisplit:pos=method+2",
                });
                break;
            case 2:
                a.AddRange(new[]
                {
                    "--filter-tcp=80,443", "--filter-l7=http,tls", "--out-range=-d10",
                    "--payload=tls_client_hello",
                    "--lua-desync=fake:blob=fake_default_tls:tcp_md5:repeats=6:tls_mod=rnd,dupsid",
                    "--lua-desync=multidisorder:pos=1,midsld",
                    "--payload=http_req",
                    "--lua-desync=fake:blob=fake_default_http:tcp_md5",
                    "--lua-desync=fakedsplit:pos=host+1:tcp_md5",
                });
                break;
            case 3:
                a.AddRange(new[]
                {
                    "--filter-tcp=80,443", "--filter-l7=http,tls", "--out-range=-d10",
                    "--payload=tls_client_hello", "--lua-desync=multisplit:pos=1,sniext+1,host+1,midsld,endhost-1",
                    "--payload=http_req", "--lua-desync=multisplit:pos=method+2,host+1,midsld",
                });
                break;
            case 4:
                a.AddRange(new[]
                {
                    "--filter-tcp=80,443", "--filter-l7=http,tls", "--out-range=-d10",
                    "--payload=tls_client_hello", "--lua-desync=multisplit:pos=2",
                    "--payload=http_req", "--lua-desync=multisplit:pos=method+2",
                });
                break;
            default:
                a.AddRange(new[]
                {
                    "--filter-tcp=80,443", "--filter-l7=http,tls", "--out-range=-d10",
                    "--payload=tls_client_hello",
                    $"--lua-desync=fake:blob=fake_default_tls:{fool}:repeats=6:tls_mod=rnd,dupsid,sni=www.google.com",
                    $"--lua-desync=fakedsplit:pos=midsld:{fool}",
                    "--payload=http_req",
                    $"--lua-desync=fake:blob=fake_default_http:{fool}",
                    $"--lua-desync=fakedsplit:pos=host+1:{fool}",
                });
                break;
        }
        // QUIC (YouTube и Google стучатся по UDP/443) — у всех, кроме «мягкой».
        if (preset != 4)
            a.AddRange(new[]
            {
                "--new", "--filter-udp=443", "--filter-l7=quic",
                "--payload=quic_initial", "--lua-desync=fake:blob=fake_default_quic:repeats=6"
            });
        return a;
    }

    // Linux: щит поднимает корневой помощник (nfqws2 + NFQUEUE), здесь только флаг.
    private bool _linuxOn;
    public new bool Running => OperatingSystem.IsWindows() ? base.Running : _linuxOn;

    private static bool SystemShieldActive()
    {
        try
        {
            using var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("systemctl", "is-active --quiet zen-nfqws.service") { UseShellExecute = false })!;
            p.WaitForExit(3000);
            return p.ExitCode == 0;
        }
        catch { return false; }
    }

    private bool StartLinux(int preset, int ifIdx, string excludeIp, Action<string> onLog)
    {
        // Свой системный щит владельца (служба zen-nfqws, NFQUEUE 200) уже
        // режет пакеты — второй слой поверх только испортит десинхронизацию.
        if (SystemShieldActive())
        {
            onLog("🛡 Щит: работает системная служба zen-nfqws — свой не поднимаю, чтобы не резать дважды");
            _linuxOn = false;
            return true;
        }
        var nic = System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
            .FirstOrDefault(n => n.GetIPProperties().GetIPv4Properties()?.Index == ifIdx);
        var name = nic?.Name ?? Physical.Nic()?.Name ?? "";
        if (name.Length == 0) { LastError = "не нашёл физический интерфейс для щита"; return false; }
        var p = Math.Clamp(preset, 0, Presets.Count - 1);
        var (ok, output) = excludeIp.Length > 0 && !excludeIp.Contains(':')
            ? LinuxRoot.Run("shield-on", p.ToString(), name, excludeIp)
            : LinuxRoot.Run("shield-on", p.ToString(), name);
        if (!ok) { LastError = output; return false; }
        _linuxOn = true;
        onLog($"🛡 Щит zapret2: {Presets[p].Name} · интерфейс {name}" + (excludeIp.Length > 0 ? $" · нода {excludeIp} мимо щита" : ""));
        return true;
    }

    public new void Stop()
    {
        if (!OperatingSystem.IsWindows())
        {
            if (_linuxOn) LinuxRoot.Run("shield-off");
            _linuxOn = false;
            return;
        }
        base.Stop();
    }

    public bool Start(int preset, int ifIdx, string excludeIp, Action<string> onLog)
    {
        Stop();
        if (!OperatingSystem.IsWindows()) return StartLinux(preset, ifIdx, excludeIp, onLog);
        var reaped = ReapByName("winws2.exe");
        if (reaped > 0) onLog($"♻️ Погасил брошенный winws2 ({reaped})");
        if (!File.Exists(Paths.Winws2)) { LastError = "нет cores\\zapret2\\winws2.exe"; return false; }
        var args = Args(preset, ifIdx, excludeIp);
        try
        {
            Launch(Paths.Winws2, args, Paths.ZapretDir, line => onLog("[zapret2] " + (line.Length > 200 ? line[..200] : line)));
        }
        catch (Exception e) { LastError = e.Message; return false; }
        // WinDivert открывается за доли секунды; если winws2 упал — значит
        // нет прав администратора, драйвер заблокирован или занят фильтр.
        Thread.Sleep(1200);
        if (Proc is { HasExited: true })
        {
            LastError = $"winws2 завершился (код {Proc.ExitCode}) — нужны права администратора, или драйвер WinDivert заблокирован антивирусом";
            return false;
        }
        onLog($"🛡 Щит zapret2: {Presets[Math.Clamp(preset, 0, Presets.Count - 1)].Name}" +
              (ifIdx > 0 ? $" · интерфейс {ifIdx}" : "") + (excludeIp.Length > 0 ? $" · нода {excludeIp} мимо щита" : ""));
        return true;
    }

    // Проверка аргументов без перехвата (winws2 --dry-run).
    public static (bool ok, string output) DryRun(int preset)
    {
        try
        {
            // Linux: пресеты живут в корневом помощнике (от пользователя туда идёт
            // только номер) — проверяем ровно их: shield-check N <cores/zapret2>.
            var linux = !OperatingSystem.IsWindows();
            if (linux)
            {
                var h = new System.Diagnostics.ProcessStartInfo("bash") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
                foreach (var a in new[] { System.IO.Path.Combine(Paths.Root, "linux", "zen-nitro-helper.sh"), "shield-check", preset.ToString(), Paths.ZapretDir }) h.ArgumentList.Add(a);
                using var hp = System.Diagnostics.Process.Start(h)!;
                var ho = hp.StandardOutput.ReadToEnd() + hp.StandardError.ReadToEnd();
                hp.WaitForExit(15000);
                return (hp.ExitCode == 0, ho.Trim());
            }
            var psi = new System.Diagnostics.ProcessStartInfo(linux ? System.IO.Path.Combine(Paths.ZapretDir, "nfqws2") : Paths.Winws2)
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
                WorkingDirectory = Paths.ZapretDir
            };
            psi.ArgumentList.Add("--dry-run");
            foreach (var x in Args(preset, 0, ""))
                if (!linux || !x.StartsWith("--wf-")) psi.ArgumentList.Add(x);
            using var p = System.Diagnostics.Process.Start(psi)!;
            var o = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit(10000);
            return (p.ExitCode == 0, o.Trim());
        }
        catch (Exception e) { return (false, e.Message); }
    }
}
