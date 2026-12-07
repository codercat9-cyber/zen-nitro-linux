using System.Collections.ObjectModel;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Controls.Templates;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using ZenNitro.Core;

namespace ZenNitro.Desktop;

// Третья вкладка: журнал (фильтры, поиск, цвет по виду строки) и терминал «zen>».
public partial class MainWindow
{
    private readonly ObservableCollection<LogLine> _shown = new();
    private readonly List<LogLine> _all = new();
    private readonly Queue<LogLine> _pending = new();
    private LogKind? _filter;
    private readonly Dictionary<string, ToggleButton> _filterChips = new();
    private readonly List<string> _history = new();
    private int _histPos = -1;
    private DispatcherTimer? _logTimer;

    private void InitJournal()
    {
        LogList.ItemsSource = _shown;
        LogList.ItemTemplate = LogTemplate();
        foreach (var l in Journal.Snapshot()) _all.Add(l);
        Journal.Added += l => { lock (_pending) _pending.Enqueue(l); };
        Journal.Cleared += () => Dispatcher.UIThread.Post(() => { _all.Clear(); ApplyLogFilter(); });
        // Пачками раз в 250 мс — журнал ядра может сыпать сотни строк в секунду.
        _logTimer = new DispatcherTimer(TimeSpan.FromMilliseconds(250), DispatcherPriority.Background, (_, _) => FlushLog());
        _logTimer.Start();

        foreach (var (key, title) in new[] { ("all", "Все"), ("Error", "Ошибки"), ("Warn", "Предупр."), ("Parse", "Разбор"), ("Core", "Ядро"), ("Event", "События") })
        {
            var chip = new ToggleButton { IsChecked = key == "all", Tag = key, Padding = new Thickness(10, 6, 10, 6), Content = title };
            chip.Classes.Add("chip");
            chip.Click += (_, _) =>
            {
                foreach (var c in _filterChips.Values) c.IsChecked = c == chip;
                _filter = key == "all" ? null : Enum.Parse<LogKind>(key);
                ApplyLogFilter();
            };
            _filterChips[key] = chip;
            LogFilters.Children.Add(chip);
        }
        foreach (var q in Terminal.Quick)
        {
            var chip = new Button { Content = q, FontFamily = Ui.Mono, Margin = new Thickness(0, 3, 6, 3) };
            chip.Classes.Add("pill");
            chip.Click += async (_, _) => await RunTerm(q);
            TermQuick.Children.Add(chip);
        }
        TermOut.Text = "ZEN NITRO · терминал. help — список команд, helpzen — подробно.\n";
        ApplyLogFilter();
    }

    // Строка: номер (моно 10, тусклый) + время и текст (11, цвет по виду).
    // Контейнеры переиспользуются — содержимое берём из DataContext.
    private static IDataTemplate LogTemplate() => new FuncDataTemplate<LogLine>((_, _) =>
    {
        var no = new TextBlock { FontFamily = Ui.Mono, FontSize = 10, Width = 40, Margin = new Thickness(0, 1, 6, 0) }.Dyn(TextBlock.ForegroundProperty, "LineNo");
        var text = new TextBlock { FontSize = 11, TextWrapping = TextWrapping.Wrap };
        var dp = new DockPanel();
        DockPanel.SetDock(no, Dock.Left);
        dp.Children.Add(no);
        dp.Children.Add(text);
        dp.DataContextChanged += (_, _) =>
        {
            if (dp.DataContext is not LogLine l) return;
            no.Text = l.No.ToString();
            text.Text = $"{l.At:HH:mm:ss}  {l.Text}";
            text.Foreground = Skin.B(l.Kind switch
            {
                LogKind.Error => "LogErr",
                LogKind.Warn => "LogWarn",
                LogKind.Parse => "LogParse",
                LogKind.Core => "Gray",
                LogKind.Ok => "Accent",
                _ => "LogEvent"
            });
        };
        return dp;
    }, true);

    private bool Match(LogLine l) =>
        (_filter == null || l.Kind == _filter || (_filter == LogKind.Event && l.Kind == LogKind.Ok)) &&
        (LogSearch.Val().Length == 0 || l.Text.Contains(LogSearch.Val(), StringComparison.OrdinalIgnoreCase));

    private void FlushLog()
    {
        List<LogLine> batch;
        lock (_pending)
        {
            if (_pending.Count == 0) return;
            batch = _pending.ToList();
            _pending.Clear();
        }
        var atEnd = IsLogAtEnd();
        foreach (var l in batch)
        {
            _all.Add(l);
            if (Match(l)) _shown.Add(l);
        }
        if (_all.Count > 6000) _all.RemoveRange(0, _all.Count - 6000);
        while (_shown.Count > 4000) _shown.RemoveAt(0);
        UpdateCounters();
        if (atEnd && LogPanel.IsVisible) ScrollLogToEnd();
    }

    private bool IsLogAtEnd()
    {
        if (LogList.Scroll is not { } sc) return true;
        return sc.Offset.Y >= sc.Extent.Height - sc.Viewport.Height - 2;
    }

    private void ScrollLogToEnd()
    {
        if (_shown.Count > 0) LogList.ScrollIntoView(_shown.Count - 1);
    }

    private void ApplyLogFilter()
    {
        _shown.Clear();
        foreach (var l in _all.Where(Match).TakeLast(4000)) _shown.Add(l);
        UpdateCounters();
        ScrollLogToEnd();
    }

    private void UpdateCounters()
    {
        LogCount.Text = $"{_shown.Count} из {_all.Count} строк";
        var counts = _all.GroupBy(l => l.Kind).ToDictionary(g => g.Key, g => g.Count());
        string N(LogKind k) => counts.TryGetValue(k, out var n) ? $" {n}" : "";
        _filterChips["all"].Content = $"Все {_all.Count}";
        _filterChips["Error"].Content = "Ошибки" + N(LogKind.Error);
        _filterChips["Warn"].Content = "Предупр." + N(LogKind.Warn);
        _filterChips["Parse"].Content = "Разбор" + N(LogKind.Parse);
        _filterChips["Core"].Content = "Ядро" + N(LogKind.Core);
        _filterChips["Event"].Content = "События" + (counts.GetValueOrDefault(LogKind.Event) + counts.GetValueOrDefault(LogKind.Ok) is var e and > 0 ? $" {e}" : "");
    }

    private void OnLogFilter(object? sender, TextChangedEventArgs e) { if (_filterChips.Count > 0) ApplyLogFilter(); }

    private void OnLogCopy(object? sender, RoutedEventArgs e)
    {
        var sel = LogList.SelectedItems?.OfType<LogLine>().ToList() ?? new();
        var src = sel.Count > 1 ? sel.OrderBy(l => l.No) : _shown.AsEnumerable();
        Ui.Copy(string.Join("\n", src.Select(l => $"{l.At:HH:mm:ss} {l.Text}")));
        Toast("Скопировано в буфер");
    }

    private void OnLogFile(object? sender, RoutedEventArgs e) { if (File.Exists(Journal.CurrentFile)) App.OpenPath(Journal.CurrentFile); }
    private void OnLogFolder(object? sender, RoutedEventArgs e) => App.OpenPath(Paths.JournalDir);
    private void OnCrashes(object? sender, RoutedEventArgs e)
    {
        var f = Path.Combine(Paths.JournalDir, "crash.log");
        ShowText("Журнал падений", File.Exists(f) ? File.ReadAllText(f) : "Падений не было.");
    }
    private void OnLogClear(object? sender, RoutedEventArgs e) => Journal.Clear();

    private async void OnNetCheck(object? sender, RoutedEventArgs e)
    {
        var sb = new System.Text.StringBuilder();
        var nc = await Core.Net.NetCheck.CheckAsync(2500);
        sb.AppendLine("Сеть: " + Core.Net.Physical.Describe() + (nc.Alive ? " · жива ✓" : " · НЕ ОТВЕЧАЕТ"));
        sb.AppendLine("Адаптеры: " + Core.Net.NetCheck.NetsLine());
        if (nc.Tries.Count > 0) sb.AppendLine("Пробы: " + nc.Line());
        if (nc.SwitchedAdapter) sb.AppendLine("🔀 Выбран рабочий адаптер: " + nc.SwitchedTo);
        sb.AppendLine();
        foreach (var (name, host) in new[] { ("ya.ru (разрешённое)", "ya.ru"), ("vk.com (разрешённое)", "vk.com"), ("google.com (заграничное)", "www.google.com"), ("youtube.com (заграничное)", "www.youtube.com"), ("cloudflare (заграничное)", "1.1.1.1") })
        {
            var ms = await Core.Net.Probe.TcpPing(host, 443, 3000);
            sb.AppendLine($"{name,-28} {(ms > 0 ? ms + " мс" : "молчит")}");
        }
        sb.AppendLine("\nЕсли разрешённое отвечает, а заграничное молчит — похоже на белые списки: включите «Обход белых списков» и аварийные ноды.");
        Journal.Parse("🧾 Опрос сети:\n" + sb.ToString().TrimEnd());
        ShowText("Опрос сети", sb.ToString());
    }

    private async void OnAudit(object? sender, RoutedEventArgs e)
    {
        var res = await T.AuditAsync();
        var text = string.Join("\n", res.Lines);
        Journal.Parse(text);
        ShowText("Самопроверка на утечки (audit)", text);
    }

    private async void OnLeaks(object? sender, RoutedEventArgs e) => ShowText("Проверка утечек", string.Join("\n", await T.LeaksAsync()));

    // ------------------------------------------------------------ терминал
    private void OnSegLog(object? sender, RoutedEventArgs e) { SegLog.IsChecked = true; SegTerm.IsChecked = false; JournalView.IsVisible = true; TermView.IsVisible = false; }
    private void OnSegTerm(object? sender, RoutedEventArgs e) { SegLog.IsChecked = false; SegTerm.IsChecked = true; JournalView.IsVisible = false; TermView.IsVisible = true; TermIn.Focus(); }

    private async void OnTermKey(object? sender, KeyEventArgs e)
    {
        if (e.Key is Key.Enter or Key.Return) { e.Handled = true; await RunTerm(TermIn.Val()); }
        else if (e.Key == Key.Up) { e.Handled = true; OnTermHistory(this, new RoutedEventArgs()); }
    }

    private async void OnTermRun(object? sender, RoutedEventArgs e) => await RunTerm(TermIn.Val());

    private void OnTermHistory(object? sender, RoutedEventArgs e)
    {
        if (_history.Count == 0) return;
        _histPos = _histPos <= 0 ? _history.Count - 1 : _histPos - 1;
        TermIn.Text = _history[_histPos];
        TermIn.CaretIndex = TermIn.Val().Length;
    }

    private void TermAppend(string s)
    {
        var t = (TermOut.Text ?? "") + s;
        // Держим последние ~200 тыс. знаков — длинный вывод не тормозит окно.
        if (t.Length > 200_000) t = t[^150_000..];
        TermOut.Text = t;
    }

    private async Task RunTerm(string cmd)
    {
        cmd = cmd.Trim();
        if (cmd.Length == 0) return;
        _history.Remove(cmd); _history.Add(cmd); _histPos = -1;
        TermIn.Text = "";
        TermAppend($"\nzen> {cmd}\n");
        string res;
        try { res = await Terminal.Run(cmd); } catch (Exception ex) { res = "ошибка: " + ex.Message; }
        if (res == "\f") TermOut.Text = "";
        else TermAppend(res + "\n");
        TermScroll.ScrollToEnd();
    }

    private void OnTermCopy(object? sender, RoutedEventArgs e) => Ui.Copy(TermOut.Text ?? "");
    private void OnTermToLog(object? sender, RoutedEventArgs e) { Journal.Parse("⌨️ Терминал:\n" + (TermOut.Text ?? "").Trim()); Toast("Вывод терминала — в журнале"); }
    private void OnTermClear(object? sender, RoutedEventArgs e) => TermOut.Text = "";
}
