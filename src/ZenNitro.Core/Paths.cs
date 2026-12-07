namespace ZenNitro.Core;

// Портабельная раскладка: всё рядом с exe.
//   cores\   — sing-box, xray, amneziawg-go, wintun, zapret2\
//   rules\   — локальные .srs (geosite-ru, geoip-ru, geosite-ads)
//   data\    — settings.json, nodes.json, awg.json, журнал, рабочие конфиги
public static class Paths
{
    public static string Root { get; private set; } = Detect();

    private static string Detect()
    {
        var dir = AppContext.BaseDirectory;
        // Из папки сборки (src\…\bin\…) поднимаемся до корня, где лежит cores\.
        var d = new DirectoryInfo(dir);
        for (var i = 0; i < 7 && d != null; i++, d = d.Parent)
            if (Directory.Exists(System.IO.Path.Combine(d.FullName, "cores"))) return d.FullName;
        return dir.TrimEnd('\\', '/');
    }

    public static void Override(string root) => Root = root;

    // Отдельная папка данных (для сквозных тестов — не трогать настройки человека).
    public static string? DataOverride { get; set; }

    public static string Cores => System.IO.Path.Combine(Root, "cores");
    public static string Rules => System.IO.Path.Combine(Root, "rules");
    public static string Data => DataOverride ?? System.IO.Path.Combine(Root, "data");
    public static string Run => System.IO.Path.Combine(Data, "run");
    public static string JournalDir => System.IO.Path.Combine(Data, "journal");
    public static string SettingsFile => System.IO.Path.Combine(Data, "settings.json");
    public static string NodesFile => System.IO.Path.Combine(Data, "nodes.json");
    public static string AwgFile => System.IO.Path.Combine(Data, "awg.json");
    public static string DeviceFile => System.IO.Path.Combine(Data, "device.id");

    // На Windows ядра — *.exe в cores\. На Linux — без расширения; ядрам, которым
    // нужен TUN (sing-box, amneziawg-go), разовая настройка (linux/zen-nitro-setup.sh)
    // кладёт копии с правом CAP_NET_ADMIN в /usr/local/libexec/zen-nitro — берём их.
    private static string Exe(string name) => OperatingSystem.IsWindows() ? name + ".exe" : name;
    public const string LinuxLibexec = "/usr/local/libexec/zen-nitro";
    private static string Capped(string name)
    {
        if (!OperatingSystem.IsWindows())
        {
            var c = System.IO.Path.Combine(LinuxLibexec, name);
            if (File.Exists(c)) return c;
        }
        return System.IO.Path.Combine(Cores, Exe(name));
    }
    public static string SingBox => Capped("sing-box");
    public static string Xray => System.IO.Path.Combine(Cores, Exe("xray"));
    public static string Awg => Capped("amneziawg-go");
    public static string ZapretDir => System.IO.Path.Combine(Cores, "zapret2");
    public static string Winws2 => System.IO.Path.Combine(ZapretDir, "winws2.exe");
    // Корневой помощник Linux (kill switch, адреса AWG, DNS) — только через sudo -n.
    public static string LinuxHelper => System.IO.Path.Combine(LinuxLibexec, "zen-nitro-helper.sh");

    public static void Ensure()
    {
        Directory.CreateDirectory(Data);
        Directory.CreateDirectory(Run);
        Directory.CreateDirectory(JournalDir);
    }
}
