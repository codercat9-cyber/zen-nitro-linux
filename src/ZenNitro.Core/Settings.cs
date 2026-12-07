using System.Security.Cryptography;
using System.Text.Json;
using ZenNitro.Core.Model;

namespace ZenNitro.Core;

// Настройки — JSON рядом с exe (data\settings.json). Имена и умолчания —
// как в Android Prefs.kt.
public sealed class Settings
{
    public const int ProxyPort = 2080;
    public const int TitleMin = 16, TitleMax = 40;

    // Режим работы
    public bool VpnOn { get; set; } = true;
    public bool DpiOn { get; set; }
    public int DpiStrat { get; set; }
    public bool ChainDpi { get; set; }                 // пускать трафик ноды через щит
    public int Engine { get; set; }                    // 0 — sing-box + Xray, 1 — Amnezia (AWG)
    public string CoreChoice { get; set; } = "auto";   // auto | singbox | xray
    public string TunnelMode { get; set; } = "tun";    // tun | tun+proxy | proxy

    // Выбор
    public string SelKey { get; set; } = "";
    public int SelAwg { get; set; }

    // Броня и соединение
    public bool Armor { get; set; } = true;
    public bool AntiMl { get; set; } = true;           // случайный keepalive, Reality без нарезки, xmux лимит рукопожатий
    public bool Reroll { get; set; } = true;           // tcpUserTimeout=12000 против зависаний в тишине ТСПУ
    public bool MuxOn { get; set; }
    public bool FragOn { get; set; } = true;
    public bool BlockQuic { get; set; } = true;
    public string TunStack { get; set; } = "auto";     // auto | gvisor | system | mixed
    public string TlsFpChoice { get; set; } = "light"; // light | ios | chrome | firefox

    // Hysteria2
    public bool HyBoost { get; set; } = true;
    public int HyDown { get; set; } = 100;
    public int HyUp { get; set; } = 20;

    // Белые списки
    public bool WlMode { get; set; }
    public string WlDomain { get; set; } = "sun9-1.userapi.com";

    // Сеть
    public bool LanProxy { get; set; }
    public string LanUser { get; set; } = "zen";
    public string LanPass { get; set; } = "";
    public bool LocalAuth { get; set; } = true;
    public string LocalUser { get; set; } = "zen_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(3)).ToLowerInvariant();
    public string LocalPass { get; set; } = NewSecret();
    public bool SystemProxy { get; set; }              // только по явному выбору: WinINet не умеет пароль

    // Туннель через телефон по USB/Wi-Fi (Engine == 2)
    public string PhoneHost { get; set; } = "192.168.42.129";
    public int PhonePort { get; set; } = 2080;
    public string PhoneUser { get; set; } = "zen";
    public string PhonePass { get; set; } = "";

    // DNS
    public int DnsProv { get; set; } = DnsChoice.Preferred;
    public string DnsCustom { get; set; } = "";
    public string AutoDns { get; set; } = "";
    public bool AutoFlush { get; set; } = true;
    public bool FakeIp { get; set; }                   // по умолчанию выкл. (см. замер 3.9.2)

    // Защита и маршрутизация
    public bool Geo { get; set; }                      // РУ мимо туннеля — только по явному согласию
    public bool AdBlock { get; set; } = true;          // блокировка рекламы (geosite-ads.srs)
    public List<string> BypassApps { get; set; } = new();
    public List<string> UserBlock { get; set; } = new();
    public List<string> UserProxy { get; set; } = new();
    public List<string> UserDirect { get; set; } = new();
    public bool KillSwitch { get; set; }
    public bool Ipv6 { get; set; }
    public bool AutoRe { get; set; } = true;
    public bool AutoSwitchNode { get; set; }

    // WARP (Cloudflare) на выходе ноды
    public bool WarpAll { get; set; }
    public bool WarpAi { get; set; }
    public bool WarpAuto { get; set; } = true;          // сам включать WARP, если ИИ режут регион выхода

    // ZEN NEURO, мозг сторожа и разбор ошибок ядра
    public bool NeuroOn { get; set; } = true;
    public bool SmartWatch { get; set; } = true;        // Thompson sampling (WatchBrain), когда Нейро выключена
    public bool AutopsyOn { get; set; } = true;         // побайтовый разбор ошибок ядра (CoreAutopsy)
    public string ShaperMode { get; set; } = "auto";    // шейпер формы пакетов (Neuro/Shaper): off | advise | auto
    public List<string> PqNodes { get; set; } = new();  // ноды (адрес:порт), чей сервер REALITY требует постквантовое приветствие

    // Совместимость (из боевой сборки Жмини)
    public bool Compat3067 { get; set; } = true;        // вход 127.0.0.1:3067 для программ, настроенных под Karing
    public bool ProxyEnv { get; set; } = true;          // HTTP_PROXY/HTTPS_PROXY/ALL_PROXY для консоли и IDE

    // Внешний вид
    public string ThemeId { get; set; } = "neon";
    public string TitleText { get; set; } = "";
    public int TitleFont { get; set; }
    public int TitleSize { get; set; } = 30;

    // Приложение
    public bool Autostart { get; set; }
    public bool StartMinimized { get; set; }
    public bool CloseToTray { get; set; } = true;
    // Релизы своей системы: Windows — zen-nitro-windows, Linux — zen-nitro-linux
    // (раньше по ошибке смотрели в релизы Android-репозитория zen-nitro).
    public const string OldUpdUrl = "https://api.github.com/repos/codercat9-cyber/zen-nitro/releases/latest";
    public static string DefaultUpdUrl => "https://api.github.com/repos/codercat9-cyber/zen-nitro-" +
        (OperatingSystem.IsWindows() ? "windows" : "linux") + "/releases/latest";
    public string UpdUrl { get; set; } = DefaultUpdUrl;

    // Подписки и свои ссылки
    public List<Subscription> Subs { get; set; } = new();
    public List<string> ManualLinks { get; set; } = new();
    public List<string> WlLinks { get; set; } = new();
    public List<string> HiddenNodes { get; set; } = new();
    public Dictionary<string, List<string>> NodeLabels { get; set; } = new();

    public static string NewSecret() =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(12)).Replace('+', 'x').Replace('/', 'y').TrimEnd('=');

    public string DohUrl()
    {
        if (DnsProv == DnsChoice.Custom && DnsCustom.StartsWith("https://")) return DnsCustom;
        if (DnsProv == DnsChoice.System) return "local";
        if (DnsProv == DnsChoice.Auto && AutoDns.Length > 0) return DnsChoice.ToIp(AutoDns);
        var i = DnsProv >= 0 && DnsProv < DnsChoice.List.Count ? DnsProv : DnsChoice.Preferred;
        return DnsChoice.List[i].Url;
    }

    // Мимо туннеля — только живучий резолвер (Quad9 по IP), либо системный.
    public string DirectDohUrl() => DnsProv == DnsChoice.System ? "local" : DnsChoice.List[DnsChoice.Preferred].Url;

    private static readonly JsonSerializerOptions Opt = new() { WriteIndented = true, PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    public static Settings Load()
    {
        try
        {
            if (File.Exists(Paths.SettingsFile))
            {
                var s = JsonSerializer.Deserialize<Settings>(File.ReadAllText(Paths.SettingsFile), Opt) ?? new Settings();
                if (s.UpdUrl == OldUpdUrl || s.UpdUrl.Length == 0) s.UpdUrl = DefaultUpdUrl;
                return s;
            }
        }
        catch (Exception e) { Journal.Warn($"Настройки не прочитались ({e.Message}) — беру умолчания"); }
        return new Settings();
    }

    private readonly object _lock = new();

    public void Save()
    {
        lock (_lock)
        {
            Directory.CreateDirectory(Paths.Data);
            var tmp = Paths.SettingsFile + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(this, Opt));
            File.Move(tmp, Paths.SettingsFile, true);
        }
    }
}
