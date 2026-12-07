using System.Collections.Concurrent;
using System.Text.RegularExpressions;

namespace ZenNitro.Core.Engines;

// След ядра для разбора обрыва: последние жалобы, счёт дозвонов/открытий,
// счётчик RST в минуту. Безвредный шум (CoreNoise) в след не пускаем;
// реальные ошибки отдаём в CoreAutopsy.
public static class CoreTrail
{
    private static readonly ConcurrentQueue<string> Lines = new();
    private static int _dial, _open;
    private const int Keep = 40;

    private static readonly Regex Dial = new(@"dial|connecting to", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex Open = new(@"tunneling request|accepted|connection established", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex Bad = new(@"\[Warning\]|\[Error\]|failed|rejected|refused|timeout|reset", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex Rst = new(@"reset by peer|connection reset|forcibly closed|принудительно разорвано", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly ConcurrentQueue<long> Resets = new();

    // Сколько сбросов (RST) ядро видело за последнюю минуту — сигнатура
    // ТСПУ «рвёт соединения инжектом RST».
    public static int ResetsPerMinute()
    {
        var edge = Environment.TickCount64 - 60_000;
        while (Resets.TryPeek(out var t) && t < edge) Resets.TryDequeue(out _);
        return Resets.Count;
    }

    public static void Feed(string line)
    {
        if (Dial.IsMatch(line)) Interlocked.Increment(ref _dial);
        if (Open.IsMatch(line)) Interlocked.Increment(ref _open);
        if (CoreNoise.IsBenign(line)) return;
        if (Rst.IsMatch(line)) { Resets.Enqueue(Environment.TickCount64); while (Resets.Count > 500) Resets.TryDequeue(out _); }
        if (!Bad.IsMatch(line)) return;
        var clean = line.Length > 200 ? line[..200] : line;
        Lines.Enqueue(clean);
        while (Lines.Count > Keep) Lines.TryDequeue(out _);
        CoreAutopsy.OnError(clean);
    }

    public static void Reset() { while (Lines.TryDequeue(out _)) { } _dial = 0; _open = 0; }
    public static (int dials, int opens) Counters() => (_dial, _open);
    public static List<string> Snapshot() => Lines.ToList();
    public static string Code() => $"dial={_dial}/open={_open}";
}
