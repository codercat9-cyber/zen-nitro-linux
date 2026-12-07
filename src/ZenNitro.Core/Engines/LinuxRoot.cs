using System.Diagnostics;
using System.Text;

namespace ZenNitro.Core.Engines;

// Корневой помощник Linux (linux/zen-nitro-helper.sh): kill switch на nftables,
// адреса и маршруты AmneziaWG, DNS. Ставится разовой настройкой
// (linux/zen-nitro-setup.sh) с владельцем root; sudoers разрешает без пароля
// только его. Здесь — вызов через `sudo -n`: пароль не спрашивается никогда,
// нет настройки — честная ошибка с подсказкой, а не зависший диалог.
public static class LinuxRoot
{
    public const string SetupHint =
        "нужна разовая настройка прав: pkexec bash \"<папка ZEN NITRO>/linux/zen-nitro-setup.sh\" \"<папка ZEN NITRO>\"";

    public static bool Installed => !OperatingSystem.IsWindows() && File.Exists(Paths.LinuxHelper);

    // Ядро с правами на TUN — копия из /usr/local/libexec/zen-nitro.
    public static bool CoresCapped => !OperatingSystem.IsWindows() &&
        File.Exists(System.IO.Path.Combine(Paths.LinuxLibexec, "sing-box"));

    public static (bool ok, string output) Run(params string[] args)
    {
        if (!Installed) return (false, SetupHint);
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "sudo",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8,
            };
            psi.ArgumentList.Add("-n");
            psi.ArgumentList.Add(Paths.LinuxHelper);
            foreach (var a in args) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi)!;
            var outTask = p.StandardOutput.ReadToEndAsync();
            var errTask = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(15000)) { try { p.Kill(true); } catch { } return (false, "помощник не ответил за 15 с"); }
            var text = (outTask.Result + errTask.Result).Trim();
            if (p.ExitCode != 0 && text.Contains("password", StringComparison.OrdinalIgnoreCase))
                text = "sudo просит пароль — " + SetupHint;
            return (p.ExitCode == 0, text);
        }
        catch (Exception e) { return (false, e.Message); }
    }
}
