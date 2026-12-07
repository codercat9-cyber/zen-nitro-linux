using System.Text.Json;

namespace ZenNitro.Core.Neuro;

// МОЗГ СТОРОЖА — контекстный бандит (Thompson Sampling по Beta-распределениям),
// порт Android 3.9.5 WatchBrain.kt.
//
// Жёсткие рамки (мозг их не обходит):
//  • ноду НИКОГДА не меняет (такого действия у него нет вовсе);
//  • переподъём (Rebuild) — не чаще раза в 10 мин;
//  • ждать (Wait) — не больше 2 раз подряд;
//  • 12 промахов подряд — засыпает до первого живого канала.
public sealed class WatchBrain
{
    public enum Act
    {
        Wait,       // ничего не рвём
        Reset,      // сброс соединений ядра (DELETE /connections)
        Respawn,    // встряска: сброс + перезапуск Xray без разрыва TUN
        Rebuild     // полный переподъём туннеля (не чаще раза в 10 мин)
    }

    public sealed record Pick(string Ctx, Act Action, string Why);

    private static readonly Dictionary<string, Dictionary<Act, (int s, int n)>> PriorTable = new()
    {
        ["IP"] = new() { [Act.Wait] = (1, 4), [Act.Reset] = (1, 8), [Act.Respawn] = (1, 119), [Act.Rebuild] = (0, 20) },
        ["NET"] = new() { [Act.Wait] = (1, 4), [Act.Reset] = (1, 8), [Act.Respawn] = (8, 23), [Act.Rebuild] = (0, 4) },
        ["UDP"] = new() { [Act.Wait] = (1, 5), [Act.Reset] = (1, 8), [Act.Respawn] = (3, 17), [Act.Rebuild] = (0, 10) },
        ["-"] = new() { [Act.Wait] = (1, 6), [Act.Reset] = (1, 8), [Act.Respawn] = (2, 50), [Act.Rebuild] = (0, 90) }
    };

    private const double PriorWeight = 20.0;
    public const long RebuildCooldownMs = 10 * 60_000L;

    public Dictionary<string, Dictionary<string, int[]>> Stats { get; set; } = new();

    private (Pick pick, long at)? _pending;
    private int _waits;
    private int _misses;
    private long _lastRebuildAt;
    private readonly object _lock = new();

    public bool Asleep { get; private set; }
    public bool HasPending => _pending != null || Asleep;
    public bool RebuildAllowed => _lastRebuildAt == 0 || Environment.TickCount64 - _lastRebuildAt >= RebuildCooldownMs;

    public static string FilePath => System.IO.Path.Combine(Paths.Data, "watchbrain.json");

    public static string Ctx(string kind, string netKind, bool udp) =>
        $"{(string.IsNullOrEmpty(kind) ? "-" : kind)}|{(netKind == "Ethernet" ? "eth" : netKind == "Wi-Fi" ? "wifi" : "other")}|{(udp ? "udp" : "tcp")}";

    public static string Word(Act a) => a switch
    {
        Act.Wait => "жду",
        Act.Reset => "сброс соединений ядра",
        Act.Respawn => "встряска: сброс + перезапуск Xray",
        Act.Rebuild => "переподъём туннеля",
        _ => a.ToString()
    };

    private static double Cost(Act a) => a switch
    {
        Act.Wait => 1.0,
        Act.Reset => 1.0,
        Act.Respawn => 0.95,
        Act.Rebuild => 0.6,
        _ => 1.0
    };

    public static WatchBrain Load()
    {
        try
        {
            if (File.Exists(FilePath))
            {
                var wb = JsonSerializer.Deserialize<WatchBrain>(File.ReadAllText(FilePath));
                if (wb != null) return wb;
            }
        }
        catch { }
        return new WatchBrain();
    }

    public void Save()
    {
        lock (_lock)
        {
            try
            {
                Directory.CreateDirectory(Paths.Data);
                var tmp = FilePath + ".tmp";
                File.WriteAllText(tmp, JsonSerializer.Serialize(this));
                File.Move(tmp, FilePath, true);
            }
            catch { }
        }
    }

    private (int s, int n) Seen(string ctx, Act a)
    {
        if (Stats.TryGetValue(ctx, out var map) && map.TryGetValue(a.ToString(), out var pair) && pair.Length >= 2)
            return (pair[0], pair[1]);
        return (0, 0);
    }

    private static (double a, double b) Prior(string ctx, Act act)
    {
        var kind = ctx.Split('|')[0];
        var tbl = PriorTable.TryGetValue(kind, out var t) ? t : PriorTable["-"];
        var (s, n) = tbl.TryGetValue(act, out var v) ? v : (1, 5);
        var w = n > 0 ? Math.Min(1.0, PriorWeight / n) : 1.0;
        return (1.0 + s * w, 1.0 + (n - s) * w);
    }

    // Beta(alpha, beta) через метод Марсальи–Цанга для Gamma.
    public static double SampleBeta(double alpha, double beta, Random rnd)
    {
        var x = SampleGamma(alpha, rnd);
        var y = SampleGamma(beta, rnd);
        return (x + y) <= 0 ? 0.5 : x / (x + y);
    }

    private static double SampleGamma(double shape, Random rnd)
    {
        if (shape < 1.0)
            return SampleGamma(shape + 1.0, rnd) * Math.Pow(Math.Max(1e-12, rnd.NextDouble()), 1.0 / shape);
        var d = shape - 1.0 / 3.0;
        var c = 1.0 / Math.Sqrt(9.0 * d);
        while (true)
        {
            double x, v;
            do
            {
                // Box-Muller N(0,1)
                var u1 = Math.Max(1e-12, rnd.NextDouble());
                var u2 = rnd.NextDouble();
                x = Math.Sqrt(-2.0 * Math.Log(u1)) * Math.Cos(2.0 * Math.PI * u2);
                v = 1.0 + c * x;
            } while (v <= 0);
            v = v * v * v;
            var u = rnd.NextDouble();
            if (u < 1.0 - 0.0331 * x * x * x * x) return d * v;
            if (Math.Log(Math.Max(1e-12, u)) < 0.5 * x * x + d * (1.0 - v + Math.Log(v))) return d * v;
        }
    }

    public Pick PickFrom(string ctx, bool rebuildOk, bool canRespawn, int waitsSoFar, Random rnd)
    {
        var acts = Enum.GetValues<Act>().Where(a =>
            (a != Act.Rebuild || rebuildOk) &&
            (a != Act.Wait || waitsSoFar < 2) &&
            (a != Act.Respawn || canRespawn)).ToList();

        var scored = acts.Select(a =>
        {
            var (pa, pb) = Prior(ctx, a);
            var (s, n) = Seen(ctx, a);
            var draw = SampleBeta(pa + s, pb + Math.Max(0, n - s), rnd);
            var mean = (pa + s) / (pa + pb + n);
            return (act: a, score: draw * Cost(a), mean);
        }).ToList();

        var best = scored.OrderByDescending(x => x.score).First();
        var why = $"ситуация {ctx} · " + string.Join(", ",
            scored.OrderByDescending(x => x.mean).Select(x => $"{x.act.ToString().ToLowerInvariant()} {(int)(x.mean * 100)}%"));
        return new Pick(ctx, best.act, why);
    }

    public Pick? Choose(bool enabled, string ctx, bool canRespawn, Random? rnd = null, bool persist = true)
    {
        if (!enabled || Asleep) return null;
        rnd ??= Random.Shared;
        lock (_lock)
        {
            SettleLocked(false, persist);
            if (Asleep) return null;
            var pick = PickFrom(ctx, RebuildAllowed, canRespawn, _waits, rnd);
            _waits = pick.Action == Act.Wait ? _waits + 1 : 0;
            if (pick.Action == Act.Rebuild) _lastRebuildAt = Environment.TickCount64;
            _pending = (pick, Environment.TickCount64);
            return pick;
        }
    }

    public void Recovered(bool persist = true)
    {
        lock (_lock)
        {
            if (_pending is { } pd)
                SettleLocked(Environment.TickCount64 - pd.at <= 90_000L, persist);
            _waits = 0;
            _misses = 0;
            if (Asleep)
            {
                Asleep = false;
                Journal.Event("🧠 канал ожил — мозг сторожа снова в деле");
            }
        }
    }

    private void SettleLocked(bool ok, bool persist)
    {
        if (_pending is not { } pd) return;
        _pending = null;
        RecordLocked(pd.pick.Ctx, pd.pick.Action, ok);
        if (ok) _misses = 0;
        else if (++_misses >= 12 && !Asleep)
        {
            Asleep = true;
            Journal.Warn("🧠 мозг сторожа: 12 промахов подряд — засыпаю до первого живого канала");
        }
        if (persist) Save();
    }

    public void Record(string ctx, Act a, bool ok, bool persist = false)
    {
        lock (_lock)
        {
            RecordLocked(ctx, a, ok);
            if (persist) Save();
        }
    }

    private void RecordLocked(string ctx, Act a, bool ok)
    {
        if (!Stats.TryGetValue(ctx, out var map)) { map = new Dictionary<string, int[]>(); Stats[ctx] = map; }
        var key = a.ToString();
        if (!map.TryGetValue(key, out var pair) || pair.Length < 2) pair = new[] { 0, 0 };
        pair[0] += ok ? 1 : 0;
        pair[1] += 1;
        map[key] = pair;
    }

    public void Forget()
    {
        lock (_lock)
        {
            Stats.Clear();
            _pending = null;
            _waits = 0;
            _misses = 0;
            _lastRebuildAt = 0;
            Asleep = false;
        }
        Save();
    }

    public List<string> Summary(bool enabled)
    {
        var outL = new List<string>
        {
            $"🧠 мозг сторожа (WatchBrain): {(!enabled ? "выключен" : Asleep ? "спит (12 промахов)" : "работает")}"
        };
        lock (_lock)
        {
            if (Stats.Count == 0)
            {
                outL.Add("   опыта пока нет — опора на стартовые веса из Android 3.9.5");
                return outL;
            }
            foreach (var k in Stats.Keys.OrderBy(x => x))
            {
                var parts = Enum.GetValues<Act>()
                    .Select(a => (a, p: Seen(k, a)))
                    .Where(x => x.p.n > 0)
                    .Select(x => $"{x.a.ToString().ToLowerInvariant()} {x.p.s}/{x.p.n}");
                outL.Add($"   {k}: {string.Join(" · ", parts)}");
            }
        }
        return outL;
    }
}
