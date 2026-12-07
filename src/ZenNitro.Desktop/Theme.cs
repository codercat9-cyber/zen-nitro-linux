using Avalonia;
using Avalonia.Media;

namespace ZenNitro.Desktop;

// Восемь тёмных тем слепка (раздел 2.1) — те же, что в Windows и Android.
// Роли: Bg, Card, Divider, Accent (покой), Accent2 (подключено), Gray. Меняются
// на лету: всё в окне берёт кисти через DynamicResource.
public static class Skin
{
    public sealed record T(string Id, string Name, string About, string Bg, string Card, string Divider, string Accent, string Accent2, string Gray);

    public static readonly IReadOnlyList<T> All = new[]
    {
        new T("neon", "Неон", "чёрный, бирюза и алый", "#000000", "#131316", "#1F1F23", "#00FFCC", "#FF2A4B", "#8E8E93"),
        new T("forest", "Лес", "хвоя и тёплый коралл", "#0D1411", "#15201B", "#223029", "#8FE3B0", "#FF8A7A", "#8FA39A"),
        new T("lavender", "Лаванда", "сиреневый вечер", "#121019", "#1B1824", "#2A2536", "#B7A6FF", "#FF9EC4", "#9A93AD"),
        new T("ocean", "Океан", "глубина и закат", "#0A111C", "#111B2A", "#1E2B3E", "#7CC8FF", "#FF8F8F", "#8A9AB0"),
        new T("peach", "Персик", "тёплый и мягкий", "#15110F", "#201915", "#30261F", "#FFB98A", "#FF7F8E", "#A69A90"),
        new T("sakura", "Сакура", "розовый и мёд", "#150F13", "#20171D", "#30222B", "#F5A9C8", "#FFD39A", "#A8939E"),
        new T("moss", "Мох", "спокойная зелень", "#111412", "#1A1E1B", "#272D29", "#C2D9A5", "#E8A87C", "#979F97"),
        new T("graphite", "Графит", "строгий серый", "#101113", "#191B1F", "#26292F", "#A9D6C9", "#E6A4A4", "#9097A0"),
    };

    public static T Current { get; private set; } = All[0];

    public static Color C(string hex) => Color.Parse(hex);
    public static Color A(Color c, double alpha) => Color.FromArgb((byte)(alpha * 255), c.R, c.G, c.B);

    public static void Apply(string id)
    {
        var t = All.FirstOrDefault(x => x.Id == id) ?? All[0];
        Current = t;
        var r = Application.Current!.Resources;
        void Set(string key, Color c) { r[key] = new SolidColorBrush(c); r[key + "Color"] = c; }
        var accent = C(t.Accent); var accent2 = C(t.Accent2);
        Set("Bg", C(t.Bg));
        Set("Card", C(t.Card));
        Set("Divider", C(t.Divider));
        Set("Accent", accent);
        Set("Accent2", accent2);
        Set("Gray", C(t.Gray));
        Set("AccentSoft", A(accent, 0.14));
        Set("AccentSel", A(accent, 0.18));
        Set("AccentBorder", A(accent, 0.35));
        Set("Accent2Soft", A(accent2, 0.28));
        Set("Text", C("#FFFFFF"));
        Set("Warn", C("#E87A3A"));
        Set("Amber", C("#E8B23A"));
        Set("Err", C("#E0483C"));
        Set("ErrSoft", A(C("#E0483C"), 0.12));
        Set("Handle", C("#3A3A3F"));
        Set("Dim", C("#CC000000"));
        Set("LogBg", C("#07080A"));
        Set("TermBg", C("#040506"));
        Set("TrackOff", C("#1C1D22"));
        Set("LineNo", C("#3A3D44"));
        Set("LogErr", C("#FF5A6E"));
        Set("LogWarn", C("#FFB347"));
        Set("LogParse", C("#B39DFF"));
        Set("LogEvent", C("#CFE9E4"));
        Set("TermAnswer", C("#9EF7E0"));
        Set("TermHint", C("#8FA8A3"));
        // Акцент Fluent (выделение текста, курсор, ползунки) — под тему.
        r["SystemAccentColor"] = accent;
    }

    public static IBrush B(string key) => (IBrush)Application.Current!.Resources[key]!;
    public static Color Col(string key) => (Color)Application.Current!.Resources[key + "Color"]!;

    public static readonly (string name, FontFamily family)[] Fonts =
    {
        ("Готика", new FontFamily("avares://ZenNitro/Assets/Fonts#Pirata One")),
        ("Готика тяжёлая", new FontFamily("avares://ZenNitro/Assets/Fonts#UnifrakturCook")),
        ("Обычный", new FontFamily("Inter, Noto Sans, DejaVu Sans")),
        ("С засечками", new FontFamily("Noto Serif, DejaVu Serif, Liberation Serif")),
        ("Печатная машинка", new FontFamily("DejaVu Sans Mono, Liberation Mono, Noto Sans Mono")),
    };
}
