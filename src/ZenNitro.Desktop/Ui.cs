using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;

namespace ZenNitro.Desktop;

// Компоненты слепка (раздел 10) — те же, что в Windows-версии (ZenNitro.App/Ui.cs):
// SetGroup, SetCard, ToggleRow, ChoiceRow, ModeOption, CopyRow. Собираются кодом,
// чтобы все плитки были одинаковые. Кисти — динамические ресурсы темы (Skin.Apply),
// оформление — классы стилей (Styles.axaml).
public static class Ui
{
    // Значки — Material Icons Round (как в Android). Код вызывающих писался под
    // Segoe Fluent Icons Windows-версии — переводим глифы таблицей.
    public static readonly FontFamily Icons = new("avares://ZenNitro/Assets/Fonts#Material Icons Round");
    public static readonly FontFamily Mono = new("DejaVu Sans Mono, Liberation Mono, Noto Sans Mono, monospace");

    private static readonly Dictionary<char, char> SegoeToMaterial = new()
    {
        [''] = '', [''] = '', [''] = '', [''] = '', [''] = '',
        [''] = '', [''] = '', [''] = '', [''] = '', [''] = '',
        [''] = '', [''] = '', [''] = '', [''] = '', [''] = '',
        [''] = '', [''] = '', [''] = '', [''] = '', [''] = '',
        [''] = '', [''] = '', [''] = '', [''] = '', [''] = '',
        [''] = '', [''] = '', [''] = '', [''] = '', [''] = '',
        [''] = '', [''] = '', [''] = '',
    };

    public static string G(string segoe) =>
        new(segoe.Select(c => SegoeToMaterial.TryGetValue(c, out var m) ? m : c).ToArray());

    private static readonly HashSet<string> OpenCards = new();

    public static readonly Cursor Hand = new(StandardCursorType.Hand);

    // Клик левой / правой кнопкой (аналог MouseLeftButtonUp / MouseRightButtonUp).
    public static T Tap<T>(this T c, Action a) where T : Control
    {
        c.Cursor = Hand;
        c.PointerReleased += (_, e) => { if (e.InitialPressMouseButton == MouseButton.Left) a(); };
        return c;
    }

    public static T RightTap<T>(this T c, Action a) where T : Control
    {
        c.PointerReleased += (_, e) => { if (e.InitialPressMouseButton == MouseButton.Right) a(); };
        return c;
    }

    public static string Val(this TextBox t) => t.Text ?? "";

    // Кисть из темы, которая сменится вместе с темой (DynamicResource кодом).
    public static T Dyn<T>(this T c, AvaloniaProperty p, string key) where T : Control
    {
        c.Bind(p, c.GetResourceObservable(key));
        return c;
    }

    public static TextBlock Text(string s, double size = 14, string brush = "Text", bool bold = false, bool wrap = true)
    {
        var t = new TextBlock { Text = s, FontSize = size, TextWrapping = wrap ? TextWrapping.Wrap : TextWrapping.NoWrap };
        if (bold) t.FontWeight = FontWeight.SemiBold;
        return t.Dyn(TextBlock.ForegroundProperty, brush);
    }

    public static TextBlock Hint(string s) { var t = Text(s, 12, "Gray"); t.Margin = new Thickness(0, 2, 0, 6); return t; }

    public static Control Group(string title)
    {
        var t = Text(title, 11, "Gray", wrap: false);
        t.FontWeight = FontWeight.Bold;
        t.Margin = new Thickness(4, 18, 0, 6);
        return t;
    }

    public static TextBlock Icon(string glyph, double size = 20, string brush = "Accent") =>
        new TextBlock { Text = G(glyph), FontFamily = Icons, FontSize = size, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center }
            .Dyn(TextBlock.ForegroundProperty, brush);

    // Плитка: шапка (значок 36 в квадрате с подложкой accent 14 %, заголовок 15
    // полужирный + подпись 12, стрелка ▾), раскрывается по нажатию.
    public static Border Card(string id, string glyph, string title, string subtitle, Func<Control> body, bool openByDefault = false)
    {
        var border = new Border { CornerRadius = new CornerRadius(16), BorderThickness = new Thickness(1), Margin = new Thickness(0, 0, 0, 8) }
            .Dyn(Border.BackgroundProperty, "Card").Dyn(Border.BorderBrushProperty, "Divider");
        var root = new StackPanel();
        var head = new Grid { Margin = new Thickness(12), Background = Brushes.Transparent, Cursor = new Cursor(StandardCursorType.Hand) };
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        head.ColumnDefinitions.Add(new ColumnDefinition());
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var iconBox = new Border { Width = 36, Height = 36, CornerRadius = new CornerRadius(10), Margin = new Thickness(0, 0, 12, 0) }
            .Dyn(Border.BackgroundProperty, "AccentSoft");
        iconBox.Child = Icon(glyph);
        head.Children.Add(iconBox);
        var titles = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        titles.Children.Add(Text(title, 15, bold: true));
        if (subtitle.Length > 0) titles.Children.Add(Text(subtitle, 12, "Gray"));
        Grid.SetColumn(titles, 1);
        head.Children.Add(titles);
        var arrow = Icon("", 18, "Gray");
        arrow.RenderTransformOrigin = RelativePoint.Center;
        Grid.SetColumn(arrow, 2);
        head.Children.Add(arrow);
        root.Children.Add(head);

        var content = new Border { BorderThickness = new Thickness(0, 1, 0, 0), Padding = new Thickness(14, 10, 14, 14) }
            .Dyn(Border.BorderBrushProperty, "Divider");
        root.Children.Add(content);
        border.Child = root;

        void SetOpen(bool open)
        {
            if (open)
            {
                OpenCards.Add(id);
                content.Child = body();
                content.IsVisible = true;
                arrow.RenderTransform = new RotateTransform(180);
                border.Dyn(Border.BorderBrushProperty, "AccentBorder");
            }
            else
            {
                OpenCards.Remove(id);
                content.Child = null;
                content.IsVisible = false;
                arrow.RenderTransform = null;
                border.Dyn(Border.BorderBrushProperty, "Divider");
            }
        }
        if (openByDefault && !OpenCards.Contains("!" + id)) OpenCards.Add(id);
        SetOpen(OpenCards.Contains(id));
        head.PointerReleased += (_, e) =>
        {
            if (e.InitialPressMouseButton != MouseButton.Left) return;
            var open = !OpenCards.Contains(id);
            if (!open) OpenCards.Add("!" + id); else OpenCards.Remove("!" + id);
            SetOpen(open);
        };
        return border;
    }

    // Переключатель на всю ширину: «Название — пояснение» → две строки.
    public static Control Toggle(string label, bool value, Action<bool> onChange)
    {
        var g = new Grid { Margin = new Thickness(0, 6, 0, 6), Background = Brushes.Transparent, Cursor = new Cursor(StandardCursorType.Hand) };
        g.ColumnDefinitions.Add(new ColumnDefinition());
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var parts = label.Split(" — ", 2);
        var sp = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 10, 0) };
        sp.Children.Add(Text(parts[0], 14));
        if (parts.Length > 1) sp.Children.Add(Text(parts[1], 12, "Gray"));
        g.Children.Add(sp);
        var sw = new CheckBox { IsChecked = value, VerticalAlignment = VerticalAlignment.Center };
        sw.Classes.Add("zen");
        sw.IsCheckedChanged += (_, _) => onChange(sw.IsChecked == true);
        Grid.SetColumn(sw, 1);
        g.Children.Add(sw);
        sp.PointerReleased += (_, _) => sw.IsChecked = sw.IsChecked != true;
        return g;
    }

    // Выбор чипами: название 14, ниже чипы всех вариантов (перенос строки).
    public static Control Choice(string label, IReadOnlyList<(string key, string text)> options, string current, Action<string> onChange)
    {
        var sp = new StackPanel { Margin = new Thickness(0, 6, 0, 6) };
        if (label.Length > 0) sp.Children.Add(Text(label, 14));
        var wrap = new WrapPanel { Margin = new Thickness(0, 4, 0, 0) };
        var chips = new List<ToggleButton>();
        foreach (var (key, text) in options)
        {
            var chip = new ToggleButton { Content = text, IsChecked = key == current, Tag = key };
            chip.Classes.Add("chip");
            chip.Click += (_, _) =>
            {
                foreach (var c in chips) c.IsChecked = c == chip;
                onChange(key);
            };
            chips.Add(chip);
            wrap.Children.Add(chip);
        }
        sp.Children.Add(wrap);
        return sp;
    }

    public static RadioButton Mode(string group, string title, string hint, bool isChecked, Action onPick)
    {
        var sp = new StackPanel();
        sp.Children.Add(Text(title, 14, bold: true));
        sp.Children.Add(Text(hint, 12, "Gray"));
        var rb = new RadioButton { GroupName = group, IsChecked = isChecked, Content = sp, HorizontalAlignment = HorizontalAlignment.Stretch };
        rb.Classes.Add("mode");
        rb.IsCheckedChanged += (_, _) => { if (rb.IsChecked == true) onPick(); };
        return rb;
    }

    public static Button Btn(string text, Action onClick, bool ghost = false)
    {
        var b = new Button { Content = text };
        b.Classes.Add(ghost ? "ghost" : "accent");
        b.Click += (_, _) => onClick();
        return b;
    }

    public static Button Pill(string text, Action onClick)
    {
        var b = new Button { Content = text };
        b.Classes.Add("pill");
        b.Click += (_, _) => onClick();
        return b;
    }

    public static TextBox Field(string hint, string value = "", bool mono = false)
    {
        var t = new TextBox { Watermark = hint, Text = value, Tag = hint };
        t.Classes.Add("field");
        if (mono) t.FontFamily = Mono;
        return t;
    }

    public static WrapPanel Row(params Control[] items)
    {
        var w = new WrapPanel { Margin = new Thickness(0, 2, 0, 2) };
        foreach (var i in items) w.Children.Add(i);
        return w;
    }

    public static StackPanel Stack(params Control[] items)
    {
        var s = new StackPanel();
        foreach (var i in items) s.Children.Add(i);
        return s;
    }

    // Строка с копированием: подпись 72 gray 13, значение моно 14, «глаз» и «копировать».
    public static Control CopyRow(string label, string value, bool secret = false)
    {
        var g = new Grid { Margin = new Thickness(0, 3, 0, 3) };
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(72) });
        g.ColumnDefinitions.Add(new ColumnDefinition());
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var l = Text(label, 13, "Gray"); l.VerticalAlignment = VerticalAlignment.Center;
        g.Children.Add(l);
        var shown = !secret;
        var v = Text(secret ? new string('•', Math.Min(12, value.Length)) : value, 14, wrap: false);
        v.FontFamily = Mono; v.VerticalAlignment = VerticalAlignment.Center; v.TextTrimming = TextTrimming.CharacterEllipsis;
        Grid.SetColumn(v, 1); g.Children.Add(v);
        if (secret)
        {
            var eye = IconButton("", () => { shown = !shown; v.Text = shown ? value : new string('•', Math.Min(12, value.Length)); });
            Grid.SetColumn(eye, 2); g.Children.Add(eye);
        }
        var copy = IconButton("", () => Copy(value));
        Grid.SetColumn(copy, 3); g.Children.Add(copy);
        return g;
    }

    public static void Copy(string value)
    {
        try { _ = App.Main?.Clipboard?.SetTextAsync(value); } catch { }
    }

    public static Button IconButton(string glyph, Action onClick, string tip = "")
    {
        var b = new Button { Content = G(glyph), FontFamily = Icons };
        b.Classes.Add("icon");
        if (tip.Length > 0) ToolTip.SetTip(b, tip);
        b.Click += (_, _) => onClick();
        return b;
    }

    public static Color PingColor(int ms) => ms switch
    {
        > 0 and <= 150 => Skin.Col("Accent"),
        > 150 and < 400 => Skin.C("#E8B23A"),
        >= 400 and < 900 => Skin.C("#E87A3A"),
        _ => Skin.C("#E0483C")
    };
}
