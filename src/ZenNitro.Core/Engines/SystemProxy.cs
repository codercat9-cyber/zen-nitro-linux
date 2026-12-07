using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace ZenNitro.Core.Engines;

// Системный прокси Windows (WinINet) и, по желанию, переменные HTTP_PROXY /
// HTTPS_PROXY / ALL_PROXY для консольных программ и IDE (Antigravity, git,
// node) — ставим и снимаем сами: ядро гасится, и без нас прокси остался бы
// висеть в никуда. Прежнее значение запоминаем и возвращаем.
public static class SystemProxy
{
    private const string Key = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private static readonly string[] EnvNames = { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY" };
    private static (int enable, string server, string bypass)? _saved;
    private static string _envValue = "";

    public static bool Active { get; private set; }

    // Связка, с которой Antigravity заработал на Zen Nitro (её нашёл DeepSeek):
    // прокси на порт Karing 3067 и NO_PROXY для своих же локальных соединений —
    // без него IDE гнала в прокси и RPC к своему языковому серверу на 127.0.0.1.
    public const string CompatUrl = "http://127.0.0.1:3067";
    public const string NoProxy = "localhost,127.0.0.1,::1,169.254.0.0/16,*.local";

    // Переменные окружения пользователя. .NET сам рассылает WM_SETTINGCHANGE —
    // новые процессы (Antigravity, терминал) подхватят; уже запущенные — нет.
    public static void SetEnv(string url)
    {
        if (!OperatingSystem.IsWindows()) { SystemProxyLinux.WriteEnv(url); _envValue = url; return; }
        foreach (var n in EnvNames)
            try { Environment.SetEnvironmentVariable(n, url, EnvironmentVariableTarget.User); } catch { }
        try
        {
            var cur = Environment.GetEnvironmentVariable("NO_PROXY", EnvironmentVariableTarget.User) ?? "";
            var have = cur.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
            foreach (var x in NoProxy.Split(',')) if (!have.Contains(x, StringComparer.OrdinalIgnoreCase)) have.Add(x);
            var merged = string.Join(",", have);
            if (merged != cur) Environment.SetEnvironmentVariable("NO_PROXY", merged, EnvironmentVariableTarget.User);
        }
        catch { }
        _envValue = url;
    }

    // Снять наши переменные (только если там всё ещё наше значение).
    public static void ClearEnv(string url)
    {
        if (!OperatingSystem.IsWindows()) { SystemProxyLinux.RemoveEnv(url); if (_envValue == url) _envValue = ""; return; }
        foreach (var n in EnvNames)
            try
            {
                if (Environment.GetEnvironmentVariable(n, EnvironmentVariableTarget.User) == url)
                    Environment.SetEnvironmentVariable(n, null, EnvironmentVariableTarget.User);
            }
            catch { }
        if (_envValue == url) _envValue = "";
    }

    public static void Set(string hostPort, bool env)
    {
        if (!OperatingSystem.IsWindows())
        {
            SystemProxyLinux.Set(hostPort);
            if (env) { _envValue = "http://" + hostPort; SystemProxyLinux.WriteEnv(_envValue); }
            Active = true;
            return;
        }
        using var k = Registry.CurrentUser.OpenSubKey(Key, true);
        if (k == null) return;
        _saved ??= ((int)(k.GetValue("ProxyEnable") ?? 0), (string)(k.GetValue("ProxyServer") ?? ""), (string)(k.GetValue("ProxyOverride") ?? ""));
        k.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
        k.SetValue("ProxyServer", hostPort, RegistryValueKind.String);
        k.SetValue("ProxyOverride",
            "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;" +
            "172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>", RegistryValueKind.String);
        Refresh();
        if (env)
        {
            _envValue = "http://" + hostPort;
            foreach (var n in EnvNames)
                try { Environment.SetEnvironmentVariable(n, _envValue, EnvironmentVariableTarget.User); } catch { }
        }
        Active = true;
    }

    public static void Clear()
    {
        if (!Active && _saved == null && _envValue.Length == 0) return;
        if (!OperatingSystem.IsWindows())
        {
            if (Active) SystemProxyLinux.Clear();
            if (_envValue.Length > 0 && _envValue != CompatUrl) SystemProxyLinux.RemoveEnv(_envValue);
            _envValue = ""; Active = false;
            return;
        }
        using var k = Registry.CurrentUser.OpenSubKey(Key, true);
        if (k != null && _saved != null)
        {
            var s = _saved.Value;
            k.SetValue("ProxyEnable", s.enable, RegistryValueKind.DWord);
            if (s.server.Length > 0) k.SetValue("ProxyServer", s.server); else k.DeleteValue("ProxyServer", false);
            if (s.bypass.Length > 0) k.SetValue("ProxyOverride", s.bypass); else k.DeleteValue("ProxyOverride", false);
        }
        // Переменные снимаем, только если там всё ещё наше значение — чужие не
        // трогаем. Связку на 3067 оставляем: она постоянная, как была с Karing.
        if (_envValue.Length > 0 && _envValue != CompatUrl) ClearEnv(_envValue);
        _saved = null;
        Active = false;
        Refresh();
    }

    // Если прошлый запуск упал с поднятым прокси на наш порт — снять.
    public static void HealStale(int port)
    {
        if (!OperatingSystem.IsWindows()) { SystemProxyLinux.HealDead(0); return; }
        using var k = Registry.CurrentUser.OpenSubKey(Key, true);
        if (k == null) return;
        var server = (string)(k.GetValue("ProxyServer") ?? "");
        if ((int)(k.GetValue("ProxyEnable") ?? 0) == 1 && server == $"127.0.0.1:{port}" && !Alive("127.0.0.1", port))
        {
            k.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
            Refresh();
        }
    }

    // Автолечение (из сборки Жмини): системный прокси или переменные окружения
    // смотрят на МЁРТВЫЙ локальный порт (чужой VPN закрыли, наш упал) — весь
    // браузер и IDE без сети. Снимаем ровно такие: живые и удалённые не трогаем.
    // keepPort — наш управляемый порт (3067 со связкой для Antigravity): его
    // переменные не трогаем, даже пока туннель выключен.
    public static string? HealAnyDead(int keepPort = 0)
    {
        if (!OperatingSystem.IsWindows()) return SystemProxyLinux.HealDead(keepPort);
        var healed = new List<string>();
        try
        {
            using var k = Registry.CurrentUser.OpenSubKey(Key, true);
            if (k != null && (int)(k.GetValue("ProxyEnable") ?? 0) == 1)
            {
                var server = (string)(k.GetValue("ProxyServer") ?? "");
                foreach (var part in server.Split(';'))
                {
                    var s = part.Contains('=') ? part[(part.IndexOf('=') + 1)..] : part;
                    var colon = s.LastIndexOf(':');
                    if (colon <= 0 || !int.TryParse(s[(colon + 1)..], out var port)) continue;
                    var host = s[..colon].Trim();
                    if (host is not ("127.0.0.1" or "localhost" or "::1") || Alive(host, port)) continue;
                    k.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                    Refresh();
                    healed.Add($"системный прокси {host}:{port}");
                    break;
                }
            }
        }
        catch { }
        foreach (var n in EnvNames.Concat(EnvNames.Select(e => e.ToLowerInvariant())))
        {
            try
            {
                var val = Environment.GetEnvironmentVariable(n, EnvironmentVariableTarget.User);
                if (string.IsNullOrEmpty(val) || !(val.Contains("127.0.0.1") || val.Contains("localhost"))) continue;
                var uri = new Uri(val.Contains("://") ? val : "http://" + val);
                if (uri.Port == keepPort || Alive(uri.Host, uri.Port)) continue;
                Environment.SetEnvironmentVariable(n, null, EnvironmentVariableTarget.User);
                Environment.SetEnvironmentVariable(n, null, EnvironmentVariableTarget.Process);
                healed.Add($"{n}={val}");
            }
            catch { }
        }
        return healed.Count == 0 ? null : string.Join(", ", healed);
    }

    public static bool Alive(string host, int port, int timeoutMs = 350)
    {
        try
        {
            using var tcp = new TcpClient();
            var ar = tcp.BeginConnect(host, port, null, null);
            if (!ar.AsyncWaitHandle.WaitOne(timeoutMs)) return false;
            tcp.EndConnect(ar);
            return true;
        }
        catch { return false; }
    }

    public static void Refresh()
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0);  // INTERNET_OPTION_SETTINGS_CHANGED
            InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0);  // INTERNET_OPTION_REFRESH
        }
        catch { }
    }

    [DllImport("wininet.dll", SetLastError = true)]
    private static extern bool InternetSetOption(IntPtr h, int option, IntPtr buffer, int len);
}
