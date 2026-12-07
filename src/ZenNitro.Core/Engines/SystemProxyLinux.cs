using System.Diagnostics;
using System.Text;

namespace ZenNitro.Core.Engines;

// Системный прокси на Linux — то, что на Windows делают реестр и WinINet:
//   • GNOME (gsettings org.gnome.system.proxy) — браузеры, Telegram, всё на GTK;
//   • переменные HTTP_PROXY/HTTPS_PROXY/ALL_PROXY/NO_PROXY — файлом
//     ~/.config/environment.d/90-zen-nitro-proxy.conf (systemd подхватит в
//     новых сеансах; терминалам — `set -a; . <файл>`).
// Чужие настройки не затираем насовсем: прежний режим запоминаем и возвращаем.
internal static class SystemProxyLinux
{
    private static string? _savedMode;
    private static string EnvFile => System.IO.Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".config", "environment.d", "90-zen-nitro-proxy.conf");

    private static string Gs(params string[] args)
    {
        try
        {
            var psi = new ProcessStartInfo("gsettings") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (var a in args) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi)!;
            var o = p.StandardOutput.ReadToEnd().Trim();
            p.WaitForExit(4000);
            return o;
        }
        catch { return ""; }
    }

    private static string Unquote(string s) => s.Trim().Trim('\'');

    public static void WriteEnv(string url)
    {
        try
        {
            Directory.CreateDirectory(System.IO.Path.GetDirectoryName(EnvFile)!);
            var sb = new StringBuilder("# ZEN NITRO: прокси для новых программ (снимается при отключении)\n");
            foreach (var n in new[] { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy" })
                sb.Append(n).Append('=').Append(url).Append('\n');
            sb.Append("NO_PROXY=").Append(SystemProxy.NoProxy).Append('\n');
            sb.Append("no_proxy=").Append(SystemProxy.NoProxy).Append('\n');
            File.WriteAllText(EnvFile, sb.ToString());
        }
        catch { }
    }

    public static void RemoveEnv(string? onlyIf = null)
    {
        try
        {
            if (!File.Exists(EnvFile)) return;
            if (onlyIf != null && !File.ReadAllText(EnvFile).Contains(onlyIf)) return;
            File.Delete(EnvFile);
        }
        catch { }
    }

    public static void Set(string hostPort)
    {
        var i = hostPort.LastIndexOf(':');
        var host = i > 0 ? hostPort[..i] : "127.0.0.1";
        var port = i > 0 ? hostPort[(i + 1)..] : "2080";
        _savedMode ??= Unquote(Gs("get", "org.gnome.system.proxy", "mode"));
        foreach (var kind in new[] { "http", "https", "socks" })
        {
            Gs("set", $"org.gnome.system.proxy.{kind}", "host", host);
            Gs("set", $"org.gnome.system.proxy.{kind}", "port", port);
        }
        Gs("set", "org.gnome.system.proxy", "ignore-hosts",
            "['localhost', '127.0.0.0/8', '::1', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '*.local']");
        Gs("set", "org.gnome.system.proxy", "mode", "manual");
    }

    public static void Clear()
    {
        Gs("set", "org.gnome.system.proxy", "mode", _savedMode is { Length: > 0 } m && m != "manual" ? m : "none");
        _savedMode = null;
    }

    // Прокси GNOME смотрит на мёртвый локальный порт (наш упал, чужой закрыли) — снять.
    public static string? HealDead(int keepPort)
    {
        try
        {
            if (Unquote(Gs("get", "org.gnome.system.proxy", "mode")) != "manual") return null;
            var host = Unquote(Gs("get", "org.gnome.system.proxy.http", "host"));
            if (!int.TryParse(Gs("get", "org.gnome.system.proxy.http", "port"), out var port) || port == keepPort) return null;
            if (host is not ("127.0.0.1" or "localhost" or "::1") || SystemProxy.Alive(host, port)) return null;
            Gs("set", "org.gnome.system.proxy", "mode", "none");
            return $"системный прокси {host}:{port}";
        }
        catch { return null; }
    }
}
