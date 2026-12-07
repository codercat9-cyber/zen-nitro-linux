using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace ZenNitro.Core.Engines;

// Общий жизненный цикл внешнего ядра: запуск без окна, перекачка вывода в
// журнал, ожидание готовности SOCKS/порта, гашение. Дети приписаны к Job
// Object — умрут вместе с приложением.
public abstract class ProcEngine
{
    protected Process? Proc;
    public string LastError { get; protected set; } = "";
    public bool Running => Proc is { HasExited: false };

    protected abstract string Tag { get; }

    protected Process Launch(string exe, IEnumerable<string> args, string? workDir = null, Action<string>? onLine = null)
    {
        var psi = new ProcessStartInfo
        {
            FileName = exe,
            WorkingDirectory = workDir ?? System.IO.Path.GetDirectoryName(exe) ?? Paths.Root,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        var p = new Process { StartInfo = psi, EnableRaisingEvents = true };
        p.OutputDataReceived += (_, e) => { if (e.Data != null) Pump(e.Data, onLine); };
        p.ErrorDataReceived += (_, e) => { if (e.Data != null) Pump(e.Data, onLine); };
        p.Start();
        ProcessJob.Shared.Add(p);
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();
        Proc = p;
        return p;
    }

    private void Pump(string line, Action<string>? onLine)
    {
        if (line.Length == 0) return;
        CoreTrail.Feed(line);
        onLine?.Invoke(line);
    }

    protected static bool SocksAlive(int port, int timeoutMs = 400)
    {
        try
        {
            using var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            var ar = s.BeginConnect(IPAddress.Loopback, port, null, null);
            return ar.AsyncWaitHandle.WaitOne(timeoutMs) && s.Connected;
        }
        catch { return false; }
    }

    protected bool WaitPort(int port, int tries, int stepMs, Action<string>? onLine)
    {
        for (var i = 0; i < tries; i++)
        {
            var p = Proc;
            if (p == null) { LastError = $"{Tag}: остановлен"; return false; }   // нажали «Отключить» — не досиживаем
            if (p.HasExited) { LastError = $"{Tag} завершился (код {p.ExitCode})"; return false; }
            if (SocksAlive(port)) return true;
            Thread.Sleep(stepMs);
        }
        LastError = $"{Tag}: порт {port} не ответил";
        return false;
    }

    // Сначала мягко (Ctrl+C → ядро само снимает TUN-адаптер, маршруты и
    // WinDivert), и только если не ушло — Kill. Жёсткий Kill оставлял
    // «призрак» wintun с тем же именем, и следующий подъём падал на
    // «create adapter: Cannot create a file when that file already exists»
    // (журнал 20.11.2026: каждый переподъём TUN после первого).
    public void Stop()
    {
        var p = Proc;
        Proc = null;
        if (p == null) return;
        try
        {
            if (!p.HasExited && !Graceful(p, 4000))
            {
                p.Kill(true);
                p.WaitForExit(2500);
            }
        }
        catch { }
        finally { p.Dispose(); }
    }

    private static readonly object ConsoleLock = new();

    // Ctrl+C в скрытую консоль дочернего процесса (CreateNoWindow даёт ему
    // консоль без окна). Пока посылаем, сами Ctrl+C игнорируем; флаг
    // наследуется детьми, поэтому снимаем его сразу после доставки.
    public static bool Graceful(Process p, int waitMs)
    {
        // Linux: SIGINT — тот же «Ctrl+C»: sing-box снимает TUN, маршруты и
        // правила nftables сам; потом SIGTERM, и только потом Kill (у вызывающего).
        if (!OperatingSystem.IsWindows())
        {
            try
            {
                if (SysKill(p.Id, 2) == 0 && p.WaitForExit(waitMs)) return true;
                return SysKill(p.Id, 15) == 0 && p.WaitForExit(Math.Max(500, waitMs / 2));
            }
            catch { return false; }
        }
        lock (ConsoleLock)
        {
            var attached = false;
            var hadConsole = GetConsoleWindow() != IntPtr.Zero;   // консольный хост (Check) — вернём ему консоль
            try
            {
                FreeConsole();
                if (!AttachConsole((uint)p.Id)) return false;
                attached = true;
                SetConsoleCtrlHandler(IntPtr.Zero, true);
                if (!GenerateConsoleCtrlEvent(0, 0)) return false;   // CTRL_C_EVENT всем на этой консоли
                return p.WaitForExit(waitMs);
            }
            catch { return false; }
            finally
            {
                if (attached) FreeConsole();
                SetConsoleCtrlHandler(IntPtr.Zero, false);
                if (hadConsole) AttachConsole(unchecked((uint)-1));   // ATTACH_PARENT_PROCESS
            }
        }
    }

    [System.Runtime.InteropServices.DllImport("libc", EntryPoint = "kill", SetLastError = true)] private static extern int SysKill(int pid, int sig);
    [System.Runtime.InteropServices.DllImport("kernel32.dll")] private static extern IntPtr GetConsoleWindow();

    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)] private static extern bool AttachConsole(uint pid);
    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)] private static extern bool FreeConsole();
    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)] private static extern bool SetConsoleCtrlHandler(IntPtr handler, bool add);
    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)] private static extern bool GenerateConsoleCtrlEvent(uint ev, uint group);

    // Погасить брошенные экземпляры этого ядра (сироты от прошлого запуска) —
    // тоже сначала мягко: сирота держит адаптер, который надо отпустить.
    protected static int ReapByName(string exeName)
    {
        var n = 0;
        foreach (var p in Process.GetProcessesByName(System.IO.Path.GetFileNameWithoutExtension(exeName)))
        {
            try
            {
                var path = p.MainModule?.FileName ?? "";
                if (path.StartsWith(Paths.Cores, StringComparison.OrdinalIgnoreCase) ||
                    path.StartsWith(Paths.LinuxLibexec, StringComparison.Ordinal))
                {
                    if (!Graceful(p, 3000)) { p.Kill(true); p.WaitForExit(1500); }
                    n++;
                }
            }
            catch { }
            finally { p.Dispose(); }
        }
        return n;
    }
}
