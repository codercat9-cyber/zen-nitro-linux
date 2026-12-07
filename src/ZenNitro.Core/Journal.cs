using System.Collections.Concurrent;
using System.Text;

namespace ZenNitro.Core;

public enum LogKind { Event, Error, Warn, Parse, Core, Ok }

public sealed record LogLine(long No, DateTime At, LogKind Kind, string Text)
{
    public override string ToString() => $"{At:HH:mm:ss} {Text}";
}

// Чёрный ящик: тот же формат блоков, что на Android (┌── … └── ✔/✖), чтобы
// журналы обеих платформ разбирались одним инструментом. Пишет на диск
// (data\journal\zen-ГГГГ-ММ-ДД.log) и держит хвост в памяти для экрана.
public static class Journal
{
    private const int Keep = 6000;
    private static readonly LinkedList<LogLine> Lines = new();
    private static readonly object Lock = new();
    private static readonly BlockingCollection<string> Disk = new(new ConcurrentQueue<string>(), 20000);
    private static long _no;
    private static Thread? _writer;

    public static event Action<LogLine>? Added;
    public static event Action? Cleared;

    public static string CurrentFile => System.IO.Path.Combine(Paths.JournalDir, $"zen-{DateTime.Now:yyyy-MM-dd}.log");

    public static void Start()
    {
        if (_writer != null) return;
        Paths.Ensure();
        _writer = new Thread(() =>
        {
            foreach (var s in Disk.GetConsumingEnumerable())
            {
                try { File.AppendAllText(CurrentFile, s + Environment.NewLine, Encoding.UTF8); } catch { }
            }
        }) { IsBackground = true, Name = "journal" };
        _writer.Start();
    }

    public static LogKind Guess(string t)
    {
        if (Engines.CoreNoise.IsBenign(t)) return LogKind.Core;
        if (t.Contains('❌') || t.Contains('✖') || t.Contains("[Error]") || t.Contains("ERROR") || t.Contains("FATAL")) return LogKind.Error;
        if (t.Contains("⚠") || t.Contains("[Warning]") || t.Contains("WARN")) return LogKind.Warn;
        if (t.Contains('✅') || t.Contains('✔')) return LogKind.Ok;
        if (t.StartsWith("[sing-box]") || t.StartsWith("[Xray]") || t.StartsWith("[AWG]") || t.StartsWith("[zapret2]")) return LogKind.Core;
        if (t.Contains("🩺") || t.Contains("🧪") || t.Contains("🔬") || t.Contains("🛡") || t.Contains("#DIAG") || t.Contains("#AUTOPSY") || t.StartsWith("1 ") || t.Contains("🔎")) return LogKind.Parse;
        return LogKind.Event;
    }

    public static void Log(string text, LogKind? kind = null)
    {
        foreach (var part in text.Replace("\r", "").Split('\n'))
        {
            var l = new LogLine(Interlocked.Increment(ref _no), DateTime.Now, kind ?? Guess(part), part);
            lock (Lock)
            {
                Lines.AddLast(l);
                while (Lines.Count > Keep) Lines.RemoveFirst();
            }
            Disk.TryAdd($"{l.At:yyyy-MM-dd HH:mm:ss.fff} {part}");
            Added?.Invoke(l);
        }
    }

    public static void Event(string t) => Log(t, LogKind.Event);
    public static void Ok(string t) => Log(t, LogKind.Ok);
    public static void Warn(string t) => Log(t.StartsWith("⚠") ? t : "⚠️ " + t, LogKind.Warn);
    public static void Error(string t) => Log(t.StartsWith("❌") ? t : "❌ " + t, LogKind.Error);
    public static void Core(string t) => Log(t, LogKind.Core);
    public static void Parse(string t) => Log(t, LogKind.Parse);

    public static Block Begin(string title) => new(title);

    public static LogLine[] Snapshot()
    {
        lock (Lock) return Lines.ToArray();
    }

    public static void Clear()
    {
        lock (Lock) Lines.Clear();
        Cleared?.Invoke();
    }

    public static IEnumerable<string> Tail(int n)
    {
        lock (Lock) return Lines.Skip(Math.Max(0, Lines.Count - n)).Select(l => l.ToString()).ToArray();
    }

    // Блок попытки: ┌── заголовок, │ строки, └── ✔/✖ итог.
    public sealed class Block
    {
        private readonly DateTime _t0 = DateTime.Now;
        private bool _closed;
        public Block(string title) => Log("┌── " + title, LogKind.Event);
        public void Line(string t, LogKind? k = null) => Log("│ " + t, k ?? Guess(t));
        public void End(bool ok, string t)
        {
            if (_closed) return;
            _closed = true;
            var ms = (int)(DateTime.Now - _t0).TotalMilliseconds;
            Log($"└── {(ok ? "✔" : "✖")} {t} · {ms} мс", ok ? LogKind.Ok : LogKind.Error);
        }
    }
}
