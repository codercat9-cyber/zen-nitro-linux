using System.Text.Json;
using ZenNitro.Core.Model;

namespace ZenNitro.Core.Neuro;

// Что нейросеть может сделать с линией.
public enum Remedy
{
    Wait,               // ничего: всплеск, само пройдёт
    RespawnXray,        // перезапустить Xray на том же порту — туннель не рвём
    SwitchCore,         // переподнять ноду другим ядром (sing-box ↔ Xray)
    ToggleFrag,         // включить/выключить нарезку ClientHello и переподнять
    NextShieldPreset,   // сменить стратегию щита zapret2 на ходу
    // Слот 5 был NextNode («уйти на другую ноду»). 06.12.2026 оператор: нейросеть
    // ноды НЕ ДЁРГАЕТ — только улучшает настройки и пересобирает пакеты на лету.
    // Номер слота сохранён: у обученной сети 8 выходов, сохранённая модель грузится.
    ReshapePackets,     // пересобрать пакеты: броня (шум, Reality целым, keepalive вразнобой) вкл/выкл + новый поток
    WarpExit,           // пустить выход через WARP (ИИ и сайты режут дата-центр ноды)
    Reconnect           // полный переподъём
}

// Одна секунда линии — то, что видит сторож.
// Frozen16k — соединения, вставшие на 14–24 КБ (поведенческая блокировка
// ТСПУ: «подключено, а данные не идут»); ResetsPerMin — инжекты RST.
public sealed record LineSample(
    int RttMs, bool ProbeOk, int ProbeFails, long DownBps, long UpBps, int Connections,
    int Dials, int Opens, double SessionMin, int Frozen16k = 0, int ResetsPerMin = 0);

// Контекст подключения: что за сеть, нода, ядро и режимы.
public sealed record LineContext(
    string NetKind, Node? Node, AwgProfile? Awg, bool ViaXray, bool DpiOn, bool FragOn, bool Armor, bool Warp,
    bool CanRespawnXray, bool CanSwitchCore, bool CanReshape, bool CanWarp);

// ZEN NEURO — нейросеть на линии.
//
// Две маленькие сети, обе учатся прямо на этом компьютере, на исходах
// собственных решений (внешних сервисов нет, телеметрия никуда не уходит):
//   • политика (MLP 31→24→8): по признакам линии оценивает ожидаемую пользу
//     каждого из восьми лечений; выбираем лучшее среди допустимых;
//   • нода (MLP 26→16→1): вероятность, что нода поднимется в этой сети.
//
// Пока опыта мало, оценки сети смешиваются с правилами каскада Android
// (априорные веса), доля сети растёт с числом обученных примеров — честнее,
// чем выдавать необученную сеть за умную.
public sealed class ZenNeuro
{
    public const int Features = 31;
    public const int NodeFeatures = 26;
    public const int Actions = 8;
    private const int Replay = 600;

    public Mlp Policy { get; set; } = new(Features, 24, Actions, 2026);
    public Mlp NodeNet { get; set; } = new(NodeFeatures, 16, 1, 1122);
    public List<Exp> Memory { get; set; } = new();
    public long Decisions { get; set; }
    public long Helped { get; set; }
    public long NodeAttempts { get; set; }
    // 2 — с 06.12.2026: слот 5 = ReshapePackets (был NextNode); старый опыт слота 5 выброшен.
    public int? Schema { get; set; }

    public sealed class Exp
    {
        public double[] X { get; set; } = Array.Empty<double>();
        public int A { get; set; }
        public double R { get; set; }
    }

    // ---------------------------------------------------------------- состояние
    private double _rttBase = -1, _rttVar;
    private double _downBase;
    private int _stallSec, _rttHigh;
    private readonly Queue<LineSample> _window = new();
    private (double[] x, Remedy a, DateTime at, int failsAt)? _pending;
    private DateTime _cooldownUntil = DateTime.MinValue;
    private readonly Random _rnd = new();

    public double Confidence => Math.Min(1.0, Memory.Count / 200.0);
    public string LastThought { get; private set; } = "";

    public static string File => System.IO.Path.Combine(Paths.Data, "neuro.json");

    public static ZenNeuro Load()
    {
        try
        {
            if (System.IO.File.Exists(File))
            {
                var n = JsonSerializer.Deserialize<ZenNeuro>(System.IO.File.ReadAllText(File));
                if (n != null && n.Policy.Valid && n.Policy.In == Features && n.NodeNet.Valid && n.NodeNet.In == NodeFeatures)
                {
                    // Опыт «другая нода» к пересборке пакетов отношения не имеет — забываем его.
                    if ((n.Schema ?? 0) < 2) { n.Memory.RemoveAll(e => e.A == (int)Remedy.ReshapePackets); n.Schema = 2; }
                    return n;
                }
            }
        }
        catch { }
        return new ZenNeuro { Schema = 2 };
    }

    private readonly object _lock = new();

    public void Save()
    {
        lock (_lock)
        {
            try
            {
                Directory.CreateDirectory(Paths.Data);
                var tmp = File + ".tmp";
                System.IO.File.WriteAllText(tmp, JsonSerializer.Serialize(this));
                System.IO.File.Move(tmp, File, true);
            }
            catch { }
        }
    }

    public void ResetSession()
    {
        _rttBase = -1; _rttVar = 0; _downBase = 0; _stallSec = 0; _rttHigh = 0;
        _window.Clear(); _pending = null; _cooldownUntil = DateTime.Now.AddSeconds(15);
    }

    // ---------------------------------------------------------------- признаки
    private static readonly string[] Families = { "reality", "vlesstls", "xhttp", "vmess", "hy2", "tuic", "trojan", "ss", "awg" };

    public static string Family(Node? n, AwgProfile? awg)
    {
        if (awg != null) return "awg";
        if (n == null) return "";
        return n.Type switch
        {
            "VLESS" when n.Transport is "xhttp" or "splithttp" => "xhttp",
            "VLESS" when n.Pbk.Length > 0 => "reality",
            "VLESS" => "vlesstls",
            "VMess" => "vmess",
            "Hysteria2" => "hy2",
            "TUIC" => "tuic",
            "Trojan" => "trojan",
            "Shadowsocks" => "ss",
            _ => ""
        };
    }

    private static void Net(List<double> f, string kind)
    {
        f.Add(kind == "Ethernet" ? 1 : 0);
        f.Add(kind == "Wi-Fi" ? 1 : 0);
        f.Add(kind is not ("Ethernet" or "Wi-Fi") ? 1 : 0);
    }

    private static void Fam(List<double> f, string fam) { foreach (var x in Families) f.Add(x == fam ? 1 : 0); }

    private static void Hour(List<double> f)
    {
        var h = DateTime.Now.Hour + DateTime.Now.Minute / 60.0;
        f.Add(Math.Sin(h / 24 * 2 * Math.PI));
        f.Add(Math.Cos(h / 24 * 2 * Math.PI));
    }

    private double[] Vector(LineContext c, LineSample s)
    {
        var f = new List<double>(Features);
        Net(f, c.NetKind);                                                      // 3
        Fam(f, Family(c.Node, c.Awg));                                          // 9
        f.Add(c.ViaXray ? 1 : 0);
        f.Add(c.Node?.Quic() == true ? 1 : 0);
        f.Add(c.DpiOn ? 1 : 0);
        f.Add(c.FragOn ? 1 : 0);
        f.Add(c.Armor ? 1 : 0);
        f.Add(c.Warp ? 1 : 0);                                                  // 6
        Hour(f);                                                                // 2
        f.Add(s.RttMs > 0 ? Math.Min(s.RttMs / 1000.0, 3) : 3);
        f.Add(_rttBase > 0 && s.RttMs > 0 ? Math.Min(s.RttMs / _rttBase, 8) / 8 : 1);
        f.Add(Math.Log10(1 + s.DownBps) / 7);
        f.Add(Math.Log10(1 + s.UpBps) / 7);
        f.Add(Math.Min(_stallSec / 30.0, 1));
        f.Add(Math.Min(s.ProbeFails / 3.0, 1));
        f.Add(s.Dials > 0 ? Math.Min((double)s.Opens / s.Dials, 1) : 1);
        f.Add(Math.Min(s.Dials / 50.0, 1));
        f.Add(Math.Min(s.SessionMin / 60.0, 1));                               // 9
        f.Add(Math.Min(s.Frozen16k / 5.0, 1));                                 // сигнатуры ТСПУ
        f.Add(Math.Min(s.ResetsPerMin / 20.0, 1));                             // 2
        return f.ToArray();                                                     // = 31
    }

    public double[] NodeVector(string netKind, Node n)
    {
        var f = new List<double>(NodeFeatures);
        Net(f, netKind);                                                        // 3
        Fam(f, Family(n, null));                                                // 9
        f.Add(n.Quic() ? 1 : 0);
        f.Add(n.Raw.Length > 0 ? 1 : 0);
        f.Add(n.Wl || n.WlLike() ? 1 : 0);
        f.Add(n.Ping is > 0 and < 900 ? n.Ping / 900.0 : 1);
        f.Add(n.PingExact ? 1 : 0);
        f.Add(n.LastOkAt > 0 ? Math.Exp(-(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - n.LastOkAt) / 86_400_000.0) : 0);
        f.Add(n.Gone ? 1 : 0);
        f.Add(Math.Min(n.SilentTries / 3.0, 1));
        f.Add(n.Security == "none" ? 1 : 0);
        f.Add(n.Pbk.Length > 0 ? 1 : 0);
        f.Add(n.Transport is "grpc" ? 1 : 0);
        f.Add(n.Transport is "ws" or "httpupgrade" ? 1 : 0);
        Hour(f);                                                                // 2
        return f.ToArray();                                                     // = 26
    }

    // ---------------------------------------------------------------- линия
    // Раз в секунду. Возвращает лечение, если линия больна и пора решать.
    public Remedy? Tick(LineContext c, LineSample s, Action<string> log)
    {
        _window.Enqueue(s);
        while (_window.Count > 60) _window.Dequeue();

        // База RTT и потока — скользящие средние, пока линия здорова.
        if (s.ProbeOk && s.RttMs > 0)
        {
            if (_rttBase < 0) _rttBase = s.RttMs;
            var d = s.RttMs - _rttBase;
            if (s.RttMs < _rttBase * 3) { _rttBase += 0.1 * d; _rttVar = 0.9 * _rttVar + 0.1 * d * d; }
            _rttHigh = s.RttMs > Math.Max(3 * _rttBase, _rttBase + 400) ? _rttHigh + 1 : 0;
        }
        if (s.DownBps > 0) _downBase = 0.95 * _downBase + 0.05 * s.DownBps;
        // «Поток встал»: соединения есть, раньше качало, а сейчас почти ноль.
        _stallSec = s.Connections > 0 && _downBase > 50_000 && s.DownBps < _downBase * 0.02 ? _stallSec + 1 : 0;

        // Оценка прошлого решения: через 20 с смотрим, что стало с линией.
        if (_pending is { } p && (DateTime.Now - p.at).TotalSeconds >= 20)
        {
            var healthy = s.ProbeOk && _stallSec == 0 && _rttHigh == 0;
            var r = healthy ? 1.0 : s.ProbeOk ? 0.2 : -0.7;
            r -= p.a switch { Remedy.Reconnect => 0.15, Remedy.ReshapePackets => 0.05, Remedy.SwitchCore => 0.1, _ => 0 };
            Learn(p.x, (int)p.a, r);
            if (healthy) Helped++;
            log($"🧠 Нейро: «{Name(p.a)}» {(healthy ? "помогло" : s.ProbeOk ? "частично" : "не помогло")} · награда {r:+0.00;-0.00} · опыт {Memory.Count}");
            _pending = null;
        }

        var sick = s.ProbeFails > 0 || _stallSec >= 10 || _rttHigh >= 2 || s.Frozen16k >= 2 || s.ResetsPerMin >= 15;
        if (!sick || _pending != null || DateTime.Now < _cooldownUntil) return null;

        var x = Vector(c, s);
        var q = Policy.Forward(x);
        var prior = Prior(c, s);
        var conf = Confidence;
        var allowed = Allowed(c);
        var eps = 0.03 + 0.1 * (1 - conf);
        Remedy pick;
        if (_rnd.NextDouble() < eps)
            pick = allowed[_rnd.Next(allowed.Count)];
        else
            pick = allowed.OrderByDescending(a => conf * q[(int)a] + (1 - conf) * prior[(int)a]).First();

        var why = s.ProbeFails > 0 ? $"канал молчит ({s.ProbeFails}/3)"
                : s.Frozen16k >= 2 ? $"ТСПУ: {s.Frozen16k} соединений встали на 16–20 КБ"
                : s.ResetsPerMin >= 15 ? $"ТСПУ: {s.ResetsPerMin} сбросов RST за минуту"
                : _stallSec >= 10 ? $"поток встал {_stallSec} с при {s.Connections} соединениях"
                : $"RTT {s.RttMs} мс при базе {(int)_rttBase}";
        var score = conf * q[(int)pick] + (1 - conf) * prior[(int)pick];
        LastThought = $"{why} → «{Name(pick)}»";
        log($"🧠 Нейро: {why} → «{Name(pick)}» (оценка {score:0.00}, доверие сети {conf:P0})");
        Decisions++;
        _pending = (x, pick, DateTime.Now, s.ProbeFails);
        _cooldownUntil = DateTime.Now.AddSeconds(pick == Remedy.Wait ? 10 : 25);
        if (pick != Remedy.Wait) { _stallSec = 0; _rttHigh = 0; }
        return pick;
    }

    // Обучение и выбор без таймеров — для проверок и офлайн-дообучения.
    public void Teach(LineContext c, LineSample s, Remedy a, double reward) => Learn(Vector(c, s), (int)a, reward, save: false);

    // Лучшее лечение по ОДНОЙ сети (без правил и без случайности).
    public Remedy Rank(LineContext c, LineSample s)
    {
        var q = Policy.Forward(Vector(c, s));
        return Allowed(c).OrderByDescending(a => q[(int)a]).First();
    }

    private static List<Remedy> Allowed(LineContext c)
    {
        var l = new List<Remedy> { Remedy.Wait, Remedy.Reconnect };
        if (c.CanRespawnXray) l.Add(Remedy.RespawnXray);
        if (c.CanSwitchCore) l.Add(Remedy.SwitchCore);
        if (c.ViaXray) l.Add(Remedy.ToggleFrag);
        if (c.DpiOn) l.Add(Remedy.NextShieldPreset);
        if (c.CanReshape) l.Add(Remedy.ReshapePackets);
        if (c.CanWarp && !c.Warp) l.Add(Remedy.WarpExit);
        return l;
    }

    // Правила каскада Android как априорная оценка (пока сеть мало видела).
    private double[] Prior(LineContext c, LineSample s)
    {
        var p = new double[Actions];
        p[(int)Remedy.Wait] = _rttHigh > 0 && s.ProbeFails == 0 && _stallSec == 0 ? 0.45 : 0.05;
        p[(int)Remedy.Reconnect] = 0.2 + 0.1 * s.ProbeFails;
        if (c.CanRespawnXray) p[(int)Remedy.RespawnXray] = s.ProbeFails > 0 || _stallSec > 0 ? 0.55 : 0.2;
        if (c.CanSwitchCore) p[(int)Remedy.SwitchCore] = s.ProbeFails >= 2 ? 0.45 : 0.15;
        if (c.ViaXray) p[(int)Remedy.ToggleFrag] = s.Dials > 5 && s.Opens == 0 ? 0.5 : 0.1;
        if (c.DpiOn) p[(int)Remedy.NextShieldPreset] = c.Node == null || _stallSec > 0 ? 0.35 : 0.1;
        if (c.CanReshape) p[(int)Remedy.ReshapePackets] = s.Dials > 5 && s.Opens == 0 ? 0.4 : 0.1;
        if (c.CanWarp) p[(int)Remedy.WarpExit] = 0.05;
        // Заморозка 16–20 КБ — блокировка по объёму: нарезка не спасает, нужен
        // свежий поток или другой протокол (QUIC/XHTTP с ротацией).
        if (s.Frozen16k >= 2)
        {
            p[(int)Remedy.Reconnect] = Math.Max(p[(int)Remedy.Reconnect], 0.35);
            if (c.CanSwitchCore) p[(int)Remedy.SwitchCore] = Math.Max(p[(int)Remedy.SwitchCore], 0.4);
            if (c.CanReshape) p[(int)Remedy.ReshapePackets] = Math.Max(p[(int)Remedy.ReshapePackets], 0.45);
        }
        // Поток RST — инжект сбросов по сигнатуре приветствия: нарезка и щит.
        if (s.ResetsPerMin >= 15)
        {
            if (c.ViaXray) p[(int)Remedy.ToggleFrag] = Math.Max(p[(int)Remedy.ToggleFrag], 0.5);
            if (c.DpiOn) p[(int)Remedy.NextShieldPreset] = Math.Max(p[(int)Remedy.NextShieldPreset], 0.45);
        }
        return p;
    }

    private void Learn(double[] x, int a, double r, bool save = true)
    {
        lock (_lock)
        {
            Memory.Add(new Exp { X = x, A = a, R = r });
            if (Memory.Count > Replay) Memory.RemoveAt(0);
            Policy.Train(x, a, r, 0.05);
            // Повтор опыта: несколько старых примеров — чтобы сеть не забывала прошлое.
            for (var i = 0; i < Math.Min(8, Memory.Count); i++)
            {
                var e = Memory[_rnd.Next(Memory.Count)];
                Policy.Train(e.X, e.A, e.R, 0.02);
            }
        }
        if (save) Save();
    }

    // ---------------------------------------------------------------- ноды
    public double NodeChance(string netKind, Node n) => Mlp.Sigmoid(NodeNet.Forward(NodeVector(netKind, n))[0]);

    public void NodeOutcome(string netKind, Node n, bool ok)
    {
        lock (_lock)
        {
            var x = NodeVector(netKind, n);
            NodeNet.Train(x, 0, ok ? 1 : 0, 0.08, logistic: true);
            NodeAttempts++;
        }
        Save();
    }

    // RankNodes (порядок нод по нейросети) убран 06.12.2026: нейросеть ноды не
    // выбирает. Порядок каскада — по правилам, см. Tunnel.RankByRules.

    public static string Name(Remedy r) => r switch
    {
        Remedy.Wait => "подождать",
        Remedy.RespawnXray => "перезапуск Xray без разрыва",
        Remedy.SwitchCore => "другое ядро",
        Remedy.ToggleFrag => "переключить нарезку приветствия",
        Remedy.NextShieldPreset => "другая стратегия щита",
        Remedy.ReshapePackets => "пересобрать пакеты (шейпер)",
        Remedy.WarpExit => "выход через WARP",
        Remedy.Reconnect => "полный переподъём",
        _ => r.ToString()
    };

    public string Stats() =>
        $"решений {Decisions}, помогло {Helped} ({(Decisions > 0 ? (double)Helped / Decisions : 0):P0}), опыт {Memory.Count}/{Replay}, доверие сети {Confidence:P0}, попыток нод {NodeAttempts}";

    public void Reset()
    {
        Policy = new Mlp(Features, 24, Actions, 2026);
        NodeNet = new Mlp(NodeFeatures, 16, 1, 1122);
        Memory.Clear(); Decisions = 0; Helped = 0; NodeAttempts = 0;
        ResetSession();
        Save();
    }
}
