using System.Diagnostics;
using System.Runtime.InteropServices;

namespace ZenNitro.Core.Engines;

// «Выбить чужих VPN» (идея и списки — из сборки Жмини, по мотивам cleanup.c).
// Чужой клиент с TUN дерётся с нашим за маршруты, а его брошенный прокси
// оставляет Windows без сети. Сначала скан (показываем, что нашли), потом —
// по подтверждению — завершение. Исправлено против исходника:
//   • имя сверяется ЦЕЛИКОМ (или «имя-что-то»), а не подстрокой: «hola»,
//     «gost», «squid» внутри чужих имён больше не ловятся;
//   • наши ядра (всё из папки cores) и наш процесс не трогаются никогда —
//     исходник искал «xray», «sing-box», «amnezia» и убил бы свой же туннель.
public static class VpnCleaner
{
    private static readonly string[] Rogues =
    {
        "openvpn", "openvpn-gui", "wireguard", "wgcli", "tunnelblick",
        "amneziavpn", "amneziawg", "karing", "karingservice", "clash", "clash-verge", "clash-verge-service", "mihomo",
        "v2ray", "v2rayn", "xray", "sing-box", "singbox", "hiddify", "hiddifycli", "nekoray", "nekobox", "tun2socks",
        "proxifier", "shadowsocks", "ss-local", "ssr-local", "outline", "outline-client",
        "warp-svc", "cloudflare warp", "softether", "vpnclient", "openconnect",
        "windscribe", "protonvpn", "nordvpn", "expressvpn", "surfshark",
        "mullvad", "mullvad-daemon", "psiphon3", "lantern", "tunnelbear", "hotspotshield",
        "pia-client", "pia-service", "cyberghost", "hola", "browsec",
        "goodbyedpi", "winws", "winws2", "byedpi", "ciadpi", "spoofdpi", "greenteaproxy",
        "3proxy", "privoxy", "squid", "tinyproxy", "gost", "happ", "streisand", "incy"
    };

    private static readonly HashSet<string> NeverTouch = new(StringComparer.OrdinalIgnoreCase)
    {
        "zennitro", "zennitro.check",
        "msmpeng", "nissrv", "securityhealthservice", "smartscreen", "mpdefendercoreservice",
        "avp", "avpui", "kavfs", "klnagent", "ekrn", "egui", "avastsvc", "avastui", "avgsvc", "avgui",
        "bdagent", "bdservicehost", "vsserv", "nortonsecurity", "nsservice", "mcshield", "masvc",
        "dwengine", "spideragent", "savservice", "csfalconservice", "sentinelagent", "cylancesvc", "tmbmsrv",
        "mbamservice", "cbdefense",
        "system", "smss", "csrss", "wininit", "winlogon", "services", "lsass", "svchost", "fontdrvhost",
        "dwm", "explorer", "audiodg", "spoolsv", "taskhostw", "sihost", "ctfmon", "runtimebroker", "dllhost",
        "conhost", "wudfhost", "memory compression", "registry", "idle",
        "antigravity", "powershell", "pwsh", "cmd", "windowsterminal", "wt", "code", "devenv", "claude",
        // Linux: удалённый доступ владельца и его системный щит — не чужие VPN.
        "yggdrasil", "nfqws", "nfqws2", "tpws", "systemd", "networkmanager", "systemd-resolved"
    };

    public sealed record Rogue(int Pid, string Name, string Path);

    private static bool Matches(string proc)
    {
        var p = proc.ToLowerInvariant();
        return Rogues.Any(r => p == r || p.StartsWith(r + "-") || p.StartsWith(r + "_") || p.StartsWith(r + "."));
    }

    public static List<Rogue> Scan()
    {
        var res = new List<Rogue>();
        var me = Environment.ProcessId;
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                if (p.Id == me || p.Id <= 4 || NeverTouch.Contains(p.ProcessName) || !Matches(p.ProcessName)) continue;
                var path = "";
                try { path = p.MainModule?.FileName ?? ""; } catch { }
                if (path.StartsWith(Paths.Cores, StringComparison.OrdinalIgnoreCase) ||
                    path.StartsWith(Paths.LinuxLibexec, StringComparison.Ordinal)) continue;          // наши ядра
                if (ParentPid(p.Id) == me) continue;                                               // наши дети
                res.Add(new Rogue(p.Id, p.ProcessName + (OperatingSystem.IsWindows() ? ".exe" : ""), path));
            }
            catch { }
            finally { p.Dispose(); }
        }
        return res;
    }

    public static (List<string> killed, List<string> denied) Kill(IEnumerable<Rogue> rogues)
    {
        var killed = new List<string>();
        var denied = new List<string>();
        foreach (var r in rogues)
        {
            try
            {
                using var p = Process.GetProcessById(r.Pid);
                if (!p.ProcessName.Equals(Path.GetFileNameWithoutExtension(r.Name), StringComparison.OrdinalIgnoreCase)) continue;   // PID уже чужой
                p.Kill(true);
                p.WaitForExit(2000);
                killed.Add($"{r.Name} (PID {r.Pid})");
            }
            catch (ArgumentException) { }   // уже завершился сам
            catch { denied.Add($"{r.Name} (PID {r.Pid})"); }
        }
        return (killed, denied);
    }

    public static void FlushDns()
    {
        if (!OperatingSystem.IsWindows()) { LinuxRoot.Run("dns-flush"); return; }   // systemd-resolved
        try { DnsFlushResolverCache(); } catch { }
    }

    private static int ParentPid(int pid)
    {
        if (!OperatingSystem.IsWindows())
        {
            // /proc/<pid>/stat: «pid (имя) состояние ppid …» — имя может содержать пробелы.
            try
            {
                var st = File.ReadAllText($"/proc/{pid}/stat");
                var rest = st[(st.LastIndexOf(')') + 2)..].Split(' ');
                return int.TryParse(rest[1], out var pp) ? pp : -1;
            }
            catch { return -1; }
        }
        try
        {
            var pbi = new PROCESS_BASIC_INFORMATION();
            using var p = Process.GetProcessById(pid);
            return NtQueryInformationProcess(p.Handle, 0, ref pbi, Marshal.SizeOf(pbi), out _) == 0 ? (int)pbi.InheritedFromUniqueProcessId : -1;
        }
        catch { return -1; }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_BASIC_INFORMATION
    {
        public IntPtr ExitStatus, PebBaseAddress, AffinityMask, BasePriority, UniqueProcessId, InheritedFromUniqueProcessId;
    }

    [DllImport("ntdll.dll")] private static extern int NtQueryInformationProcess(IntPtr h, int cls, ref PROCESS_BASIC_INFORMATION pbi, int len, out int ret);
    [DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache")] private static extern bool DnsFlushResolverCache();
}
