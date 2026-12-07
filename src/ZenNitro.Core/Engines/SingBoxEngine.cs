using System.Text.Json.Nodes;

namespace ZenNitro.Core.Engines;

// sing-box.exe run -c config.json -D workdir. Держит TUN, маршрутизацию, DNS,
// Clash API. Безвредный шум ядра (CoreNoise) не красит журнал красным.
public sealed class SingBoxEngine : ProcEngine
{
    protected override string Tag => "sing-box";
    public ClashApi Clash { get; } = new();
    public string LastFatal { get; private set; } = "";
    public JsonObject? LastConfig { get; private set; }

    private static readonly System.Text.RegularExpressions.Regex Noise =
        new(@"^\+\d{4} \S+ \S+ |\[\d+ \d+m?s\] |:\d{2,5}\b|connection to \S+", System.Text.RegularExpressions.RegexOptions.Compiled);
    private readonly object _dedupe = new();
    private string _lastSig = "";
    private long _lastSigAt;
    private int _dup;

    public bool GhostAdapter => LastFatal.Contains("create adapter") || LastFatal.Contains("open existing adapter");
    public bool Ipv6Refused => LastFatal.Contains("set ipv6 address");

    public bool Start(JsonObject config, Action<string> onLog)
    {
        Stop();
        LastFatal = "";
        LastConfig = (JsonObject)config.DeepClone();
        var reaped = ReapByName("sing-box.exe");
        if (reaped > 0) onLog($"♻️ Погасил брошенный sing-box ({reaped})");
        Directory.CreateDirectory(Paths.Run);
        var cfg = System.IO.Path.Combine(Paths.Run, "singbox.json");
        File.WriteAllText(cfg, config.ToJsonString(Parsing.J.Pretty));
        try
        {
            Launch(Paths.SingBox, new[] { "run", "-c", cfg, "-D", Paths.Run, "--disable-color" }, Paths.Run, line =>
            {
                if (line.Contains("FATAL")) LastFatal = line;
                if (CoreNoise.IsBenign(line)) return;
                if (!(line.Contains("ERROR") || line.Contains("FATAL") || line.Contains(" WARN ") ||
                      line.Contains("started") || line.Contains("clash-api"))) return;
                var sig = Noise.Replace(line, "");
                var now = Environment.TickCount64;
                lock (_dedupe)
                {
                    if (sig == _lastSig && now - _lastSigAt < 5000) { _dup++; return; }
                    if (_dup > 0) onLog($"[sing-box] … ещё {_dup} таких же");
                    _lastSig = sig; _lastSigAt = now; _dup = 0;
                }
                onLog("[sing-box] " + (line.Length > 220 ? line[..220] : line));
            });
        }
        catch (Exception e) { LastError = e.Message; return false; }

        var deadline = Environment.TickCount64 + 30_000;
        while (Environment.TickCount64 < deadline)
        {
            var p = Proc;
            if (p == null) { LastError = "sing-box: остановлен"; return false; }
            if (p.HasExited) { LastError = $"sing-box завершился (код {p.ExitCode})"; return false; }
            if (Clash.AliveAsync().GetAwaiter().GetResult()) return true;
            Thread.Sleep(250);
        }
        LastError = "sing-box запущен, но Clash API молчит 30 с";
        return false;
    }

    public string Version()
    {
        try
        {
            var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(Paths.SingBox, "version")
            { RedirectStandardOutput = true, UseShellExecute = false, CreateNoWindow = true })!;
            var o = p.StandardOutput.ReadToEnd(); p.WaitForExit();
            var m = System.Text.RegularExpressions.Regex.Match(o, @"version ([0-9.]+)");
            return m.Success ? m.Groups[1].Value : "?";
        }
        catch { return "?"; }
    }

    public static (bool ok, string output) Check(string configJson)
    {
        try
        {
            Directory.CreateDirectory(Paths.Run);
            var cfg = System.IO.Path.Combine(Paths.Run, "check.json");
            File.WriteAllText(cfg, configJson);
            var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(Paths.SingBox, $"check -c \"{cfg}\"")
            { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true })!;
            var o = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit(10000);
            return (p.ExitCode == 0, o.Trim());
        }
        catch (Exception e) { return (false, e.Message); }
    }
}
