using System.Diagnostics;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using Avalonia.VisualTree;
using ZenNitro.Core;
using ZenNitro.Core.Engines;
using ZenNitro.Core.Model;
using ZenNitro.Core.Net;

namespace ZenNitro.Desktop;

// Шторки снизу: серверы, метки, AWG, режимы, надпись, «мимо туннеля», текст,
// разовая настройка прав Linux. Порт MainWindow.Sheets.cs Windows-версии.
public partial class MainWindow
{
    private bool _serversOpen;
    private bool _showDead = true;
    private readonly HashSet<string> _openShelves = new();
    private string _serversStatus = "";

    private double H => Bounds.Height > 0 ? Bounds.Height : Height;

    private void OpenSheet(Control content, double heightShare = 0)
    {
        SheetContent.Content = content;
        Sheet.Height = heightShare > 0 ? H * heightShare : double.NaN;
        Sheet.MaxHeight = H * 0.92;
        Overlay.IsVisible = true;
    }

    public void CloseSheet()
    {
        Overlay.IsVisible = false;
        SheetContent.Content = null;
        _serversOpen = false;
    }

    private void OnOverlayDim(object? sender, PointerReleasedEventArgs e) => CloseSheet();

    // ------------------------------------------------------------ серверы
    private StackPanel? _serversList;
    private TextBlock? _serversHead;

    private void ShowServers()
    {
        _serversOpen = true;
        var root = new DockPanel();
        var head = new DockPanel { Margin = new Thickness(0, 0, 0, 6) };
        var pills = new StackPanel { Orientation = Orientation.Horizontal };
        var pingBtn = Ui.Pill("пинг", () => { });
        pingBtn.Click += async (_, _) =>
        {
            var list = T.Visible.Where(n => !n.Gone).ToList();
            var done = 0;
            pingBtn.Content = $"пинг 0/{list.Count}";
            await Probe.PingAll(list, false, _ => Dispatcher.UIThread.Post(() => pingBtn.Content = $"пинг {++done}/{list.Count}"));
            T.SaveNodes();
            pingBtn.Content = "пинг";
        };
        var checkBtn = Ui.Pill("проверка", () => { });
        checkBtn.Click += async (_, _) =>
        {
            var n = T.Active ?? T.Selected;
            if (n == null) return;
            checkBtn.Content = "проверяю…";
            var b = Journal.Begin($"🩺 Проверка линии · {n.Name}");
            var (lines, verdict) = await Probe.Line(n);
            foreach (var l in lines) b.Line(l, LogKind.Parse);
            b.End(!verdict.StartsWith("TCP до") && !verdict.Contains("режут") && !verdict.Contains("молчит"), verdict);
            checkBtn.Content = "проверка";
            ShowText("Проверка линии · " + n.Name, string.Join("\n", lines) + "\n\n➜ " + verdict);
        };
        var updBtn = Ui.Pill("обновить", () => { });
        updBtn.Click += async (_, _) => { updBtn.Content = "обновляю…"; await T.RefreshSubsAsync(); updBtn.Content = "обновить"; _serversStatus = $"обновлено: {T.Nodes.Count} серверов · {DateTime.Now:HH:mm}"; RenderServers(); };
        pills.Children.Add(pingBtn); pills.Children.Add(checkBtn); pills.Children.Add(updBtn);
        DockPanel.SetDock(pills, Dock.Right);
        head.Children.Add(pills);
        head.Children.Add(Ui.Text("Серверы", 17, bold: true));
        DockPanel.SetDock(head, Dock.Top);
        root.Children.Add(head);
        _serversHead = Ui.Text("", 12, "Gray");
        DockPanel.SetDock(_serversHead, Dock.Top);
        root.Children.Add(_serversHead);
        var sv = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        _serversList = new StackPanel();
        sv.Content = _serversList;
        root.Children.Add(sv);
        var sel = T.Selected;
        if (sel != null) _openShelves.Add(sel.Sub);
        RenderServers();
        OpenSheet(root, 0.82);
    }

    private void RenderServers()
    {
        if (_serversList == null || _serversHead == null) return;
        _serversList.Children.Clear();
        var all = T.Nodes;
        var hidden = all.Count(n => T.S.HiddenNodes.Contains(n.Key));
        var visible = T.Visible.ToList();
        var dead = visible.Where(n => n.Ping == 999 || (n.Quic() && n.SilentTries >= Node.SilentLimit && n.LastOkAt == 0)).ToList();
        var status = new StackPanel();
        if (_serversStatus.Length > 0) status.Children.Add(Ui.Text(_serversStatus, 12, "Gray"));
        var line = new WrapPanel();
        var showAll = Ui.Text($"всего {visible.Count} · {(_showDead ? "показать только рабочие" : "показать все")}", 12, "Gray")
            .Tap(() => { _showDead = !_showDead; RenderServers(); });
        showAll.Margin = new Thickness(0, 0, 14, 0);
        line.Children.Add(showAll);
        if (dead.Count > 0)
        {
            var kill = Ui.Text($"✕ убрать мёртвые: {dead.Count}", 12, "Err");
            kill.Margin = new Thickness(0, 0, 14, 0);
            var armed = false;
            kill.Tap(() =>
            {
                if (!armed) { armed = true; kill.Text = $"✕ точно убрать {dead.Count}? ещё раз"; return; }
                foreach (var n in dead) if (!T.S.HiddenNodes.Contains(n.Key)) T.S.HiddenNodes.Add(n.Key);
                T.S.Save(); RenderServers(); RefreshHome();
            });
            line.Children.Add(kill);
        }
        if (hidden > 0)
            line.Children.Add(Ui.Text($"вернуть убранные: {hidden}", 12, "Accent")
                .Tap(() => { T.S.HiddenNodes.Clear(); T.S.Save(); RenderServers(); }));
        status.Children.Add(line);
        _serversHead.Text = "";
        _serversList.Children.Add(status);

        if (visible.Count == 0)
        {
            _serversList.Children.Add(Ui.Hint("Серверов нет. Добавьте подписку: ＋ в шапке (из буфера) или Настройки → Подписки и конфиги."));
            return;
        }
        var selKey = T.S.SelKey;
        foreach (var shelf in visible.GroupBy(n => n.Sub.Length > 0 ? n.Sub : "Без подписки"))
        {
            var nodes = shelf.Where(n => _showDead || !dead.Contains(n)).ToList();
            var alive = shelf.Count(n => n.Ping is > 0 and < 900 || n.LastOkAt > 0);
            var hasSel = shelf.Any(n => n.Key == selKey);
            var open = _openShelves.Contains(shelf.Key);
            var url = T.S.Subs.FirstOrDefault(s => s.Name == shelf.Key)?.Url ?? "";
            if (url.Length > 0 && Subscriptions.Stubs.TryGetValue(url, out var stub))
                _serversList.Children.Add(new TextBlock { Text = $"⚠ {stub} — ноды ниже старые", Foreground = Skin.B("Warn"), FontSize = 12, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(4, 8, 4, 0) });
            var hdr = new DockPanel { Margin = new Thickness(0, 10, 0, 4), Background = Brushes.Transparent };
            var right = Ui.Text($"{(hasSel ? "выбран · " : "")}{alive} / {shelf.Count()}", 12, "Gray", wrap: false);
            DockPanel.SetDock(right, Dock.Right);
            hdr.Children.Add(right);
            hdr.Children.Add(Ui.Text($"{(open ? "▾" : "▸")}  {shelf.Key}", 14, bold: true, wrap: false));
            var key = shelf.Key;
            hdr.Tap(() => { if (!_openShelves.Remove(key)) _openShelves.Add(key); RenderServers(); });
            _serversList.Children.Add(hdr);
            if (!open) continue;
            foreach (var n in nodes) _serversList.Children.Add(NodeRow(n, n.Key == selKey));
        }
    }

    private Control NodeRow(Node n, bool selected)
    {
        var b = new Border { CornerRadius = new CornerRadius(12), Padding = new Thickness(12, 8, 6, 8), Margin = new Thickness(0, 2, 0, 2) };
        if (selected) b.Dyn(Border.BackgroundProperty, "AccentSel");
        else b.Background = Brushes.Transparent;
        var g = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto,Auto") };
        var left = new StackPanel();
        var name = Ui.Text(n.Name, 16);
        name.MaxHeight = 19 * 3; name.LineHeight = 19;
        left.Children.Add(name);
        var details = new List<string> { n.Badge(), n.Addr };
        if (n.Raw.Length > 0) details.Insert(0, "⚖ группа");
        if (n.Wl) details.Add("АВАРИЙНАЯ");
        else if (n.WhitelistNative()) details.Add($"маскируется под {(n.Sni.Length > 0 ? n.Sni : n.Host)}");
        else if (n.Frontable() && T.S.WlMode) details.Add("прикрытие возможно");
        if (n.Gone) details.Add("нет в свежей выдаче");
        if (n.Quic() && n.SilentTries > 0 && n.Ping <= 0) details.Add($"молчит {n.SilentTries}-й замер");
        if (!n.Supported()) details.Add("транспорт не поддерживается");
        left.Children.Add(Ui.Text(string.Join(" · ", details), 12, "Gray"));
        g.Children.Add(left);
        var ping = new TextBlock { Text = n.PingText(), FontSize = 13, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(8, 0, 4, 0) };
        ping.Foreground = new SolidColorBrush(n.Ping is > 0 and < 900 ? Ui.PingColor(n.Ping) : n.LastOkAt > 0 ? Skin.Col("Accent") : n.PingText() == "…" ? Skin.Col("Gray") : Skin.C("#E0483C"));
        Grid.SetColumn(ping, 1);
        g.Children.Add(ping);
        var x = new Button { Content = "✕", Margin = new Thickness(2, 0, 0, 0) };
        x.Classes.Add("x");
        ToolTip.SetTip(x, "Убрать ноду");
        x.Click += (_, e) =>
        {
            e.Handled = true;
            if (!T.S.HiddenNodes.Contains(n.Key)) T.S.HiddenNodes.Add(n.Key);
            T.S.Save(); RenderServers();
        };
        Grid.SetColumn(x, 2);
        g.Children.Add(x);
        b.Child = g;
        b.Cursor = Ui.Hand;
        b.PointerReleased += (_, e) =>
        {
            if ((e.Source as Visual)?.FindAncestorOfType<Button>(includeSelf: true) != null) return;
            if (e.InitialPressMouseButton == MouseButton.Right) { ShowLabels(n); return; }
            if (e.InitialPressMouseButton != MouseButton.Left) return;
            T.Select(n);
            RenderServers(); RefreshHome();
            Toast(T.On ? $"Переключаюсь на «{n.Name}»" : $"Выбрана «{n.Name}»");
        };
        return b;
    }

    // Метки ноды («🤖 AI», «🎬 Видео», «🎮 Игры») — ставит человек (правый клик).
    private void ShowLabels(Node n)
    {
        var all = new[] { "🤖 AI", "🎬 Видео", "🎮 Игры", "🏦 Банки", "⚡ Быстрая", "🛟 Запасная" };
        T.S.NodeLabels.TryGetValue(n.Name, out var cur);
        cur ??= new List<string>();
        var wrap = new WrapPanel();
        foreach (var l in all)
        {
            var chip = new ToggleButton { Content = l, IsChecked = cur.Contains(l) };
            chip.Classes.Add("chip");
            chip.Click += (_, _) =>
            {
                if (chip.IsChecked == true) { if (!cur.Contains(l)) cur.Add(l); } else cur.Remove(l);
                T.S.NodeLabels[n.Name] = cur;
                if (cur.Count == 0) T.S.NodeLabels.Remove(n.Name);
                T.S.Save(); RefreshHome();
            };
            wrap.Children.Add(chip);
        }
        OpenSheet(Ui.Stack(Ui.Text("Метки · " + n.Name, 17, bold: true), Ui.Hint("Метки видны на главной под именем ноды."), wrap,
            Ui.Row(Ui.Btn("ГОТОВО", () => { if (_serversList != null) ShowServers(); else CloseSheet(); }))));
    }

    // ------------------------------------------------------------ AWG
    private void ShowAwgPicker()
    {
        var sp = new StackPanel();
        sp.Children.Add(Ui.Text("Профили AmneziaWG", 17, bold: true));
        if (T.Awg.Count == 0) sp.Children.Add(Ui.Hint("Профилей нет: скопируйте .conf или vpn:// и нажмите ＋ в шапке."));
        for (var i = 0; i < T.Awg.Count; i++)
        {
            var p = T.Awg[i];
            var idx = i;
            sp.Children.Add(Ui.Mode("awg", p.Name, $"{p.Badge()} · {p.EndpointHost}:{p.EndpointPort}" + (p.Ping > 0 ? $" · {p.Ping} мс" : ""), i == T.S.SelAwg, () => { T.SelectAwg(idx); RefreshHome(); }));
        }
        sp.Children.Add(Ui.Row(Ui.Btn("ГОТОВО", CloseSheet)));
        OpenSheet(new ScrollViewer { Content = sp, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
    }

    // ------------------------------------------------------------ режимы
    private void ShowModes()
    {
        var s = T.S;
        var sp = new StackPanel();
        sp.Children.Add(Ui.Text("Режимы", 17, bold: true));
        sp.Children.Add(Ui.Group("ЯДРО ТУННЕЛЯ"));
        sp.Children.Add(Ui.Choice("", new[] { ("auto", "Авто"), ("singbox", "sing-box"), ("xray", "Xray") }, s.CoreChoice, v =>
        {
            s.CoreChoice = v; s.Save();
            if (T.On) _ = T.ReconnectAsync("смена ядра");
        }));
        sp.Children.Add(Ui.Hint("Авто выбирает по транспорту ноды: XHTTP и mKCP — только Xray."));
        sp.Children.Add(Ui.Group("КАК ПОДНИМАТЬ НОДУ"));
        void Pick(string m) { s.TunnelMode = m; s.Save(); if (T.On) _ = T.ReconnectAsync("смена режима"); RefreshHome(); }
        sp.Children.Add(Ui.Mode("tm", "TUN + прокси", "весь компьютер через туннель, рядом SOCKS5/HTTP на 127.0.0.1:2080", s.TunnelMode == "tun+proxy", () => Pick("tun+proxy")));
        sp.Children.Add(Ui.Mode("tm", "Только TUN", "весь компьютер через туннель (TUN-интерфейс ядра Linux), без локального прокси", s.TunnelMode == "tun", () => Pick("tun")));
        sp.Children.Add(Ui.Mode("tm", "Только прокси", "без TUN: системный прокси GNOME/KDE или ручная настройка программ", s.TunnelMode == "proxy", () => Pick("proxy")));
        sp.Children.Add(Ui.Group("ЧТО ВКЛЮЧЕНО"));
        sp.Children.Add(Ui.Toggle("VPN — сервер из списка, меняет IP", s.VpnOn, v => { s.VpnOn = v || !s.DpiOn; s.Save(); RefreshHome(); }));
        sp.Children.Add(Ui.Toggle("DPI-щит zapret2 — обход без VPN (nfqws2 через NFQUEUE)", s.DpiOn, v => { s.DpiOn = v; if (!v && !s.VpnOn) s.VpnOn = true; s.Save(); RefreshHome(); }));
        sp.Children.Add(Ui.Row(Ui.Btn("ГОТОВО", CloseSheet)));
        OpenSheet(new ScrollViewer { Content = sp, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
    }

    // ------------------------------------------------------------ надпись
    private void ShowTitleDialog()
    {
        var s = T.S;
        var sp = new StackPanel();
        sp.Children.Add(Ui.Text("Надпись сверху", 17, bold: true));
        sp.Children.Add(Ui.Group("ШРИФТ"));
        var rows = new List<Border>();
        for (var i = 0; i < Skin.Fonts.Length; i++)
        {
            var (fname, family) = Skin.Fonts[i];
            var idx = i;
            var row = new Border { CornerRadius = new CornerRadius(12), Padding = new Thickness(12, 6, 12, 6), Margin = new Thickness(0, 2, 0, 2), Background = Brushes.Transparent };
            var dp = new DockPanel();
            var lbl = Ui.Text(fname, 12, "Gray", wrap: false); lbl.VerticalAlignment = VerticalAlignment.Center;
            DockPanel.SetDock(lbl, Dock.Right); dp.Children.Add(lbl);
            dp.Children.Add(new TextBlock { Text = s.TitleText.Length > 0 ? s.TitleText : "ZEN NITRO", FontFamily = family, FontSize = 24, Foreground = Skin.B("Accent2") });
            row.Child = dp;
            rows.Add(row);
            row.Tap(() =>
            {
                s.TitleFont = idx; s.Save(); ApplyTitle();
                foreach (var r in rows) r.Background = Brushes.Transparent;
                row.Dyn(Border.BackgroundProperty, "Accent2Soft");
            });
            if (i == s.TitleFont) row.Dyn(Border.BackgroundProperty, "Accent2Soft");
            sp.Children.Add(row);
        }
        sp.Children.Add(Ui.Group("РАЗМЕР"));
        var slider = new Slider { Minimum = Settings.TitleMin, Maximum = Settings.TitleMax, Value = s.TitleSize, IsSnapToTickEnabled = true, TickFrequency = 1 };
        slider.PropertyChanged += (_, e) => { if (e.Property == RangeBase.ValueProperty) { s.TitleSize = (int)slider.Value; ApplyTitle(); } };
        sp.Children.Add(slider);
        sp.Children.Add(Ui.Group("СВОЙ ТЕКСТ"));
        var field = Ui.Field("ZEN NITRO", s.TitleText);
        field.MaxLength = 24;
        field.TextChanged += (_, _) => { s.TitleText = field.Val().Trim(); ApplyTitle(); };
        sp.Children.Add(field);
        sp.Children.Add(Ui.Row(
            Ui.Btn("СБРОСИТЬ", () => { s.TitleText = ""; s.TitleFont = 0; s.TitleSize = 30; s.Save(); ApplyTitle(); CloseSheet(); }, ghost: true),
            Ui.Btn("ГОТОВО", () => { s.Save(); CloseSheet(); })));
        OpenSheet(new ScrollViewer { Content = sp, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
    }

    // ------------------------------------------------------------ мимо туннеля
    // sing-box на Linux сверяет process_name с именем исполняемого файла
    // (/proc/PID/exe) — показываем именно его, а не обрезанный comm.
    private static readonly string[] RuApps =
    {
        "yandex_browser", "1cv8", "1cv8c", "1cestart", "kesl", "vkteams"
    };

    private static List<string> UserExeNames()
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        try
        {
            foreach (var d in Directory.EnumerateDirectories("/proc"))
            {
                if (!int.TryParse(Path.GetFileName(d), out _)) continue;
                try
                {
                    var target = new FileInfo(Path.Combine(d, "exe")).LinkTarget;
                    if (string.IsNullOrEmpty(target) || target.StartsWith("/usr/lib/systemd") || target.StartsWith(Paths.LinuxLibexec)) continue;
                    var n = Path.GetFileName(target).Replace(" (deleted)", "");
                    if (n.Length > 1) names.Add(n);
                }
                catch { /* чужие процессы (root) не читаются — их и не надо */ }
            }
        }
        catch { }
        return names.ToList();
    }

    private void ShowApps()
    {
        var s = T.S;
        var sp = new StackPanel();
        sp.Children.Add(Ui.Text("Мимо туннеля", 17, bold: true));
        sp.Children.Add(Ui.Hint("Отмеченные программы ходят в интернет напрямую — банк и госуслуги видят обычное подключение (правило process_name в sing-box: имя исполняемого файла)."));
        var procs = UserExeNames();
        var names = procs.Union(s.BypassApps).Union(RuApps)
            .Distinct().OrderBy(n => s.BypassApps.Contains(n) ? 0 : RuApps.Contains(n) ? 1 : 2).ThenBy(n => n, StringComparer.OrdinalIgnoreCase).ToList();
        var list = new StackPanel();
        var search = Ui.Field("Поиск программы (имя файла)");
        var manual = Ui.Field("Добавить вручную: имя исполняемого файла");
        void Render()
        {
            list.Children.Clear();
            foreach (var n in names.Where(n => search.Val().Length == 0 || n.Contains(search.Val(), StringComparison.OrdinalIgnoreCase)))
            {
                var label = n + (RuApps.Contains(n) ? " — российское" : procs.Contains(n) ? " — запущена" : "");
                list.Children.Add(Ui.Toggle(label, s.BypassApps.Contains(n), v =>
                {
                    s.BypassApps.RemoveAll(a => a == n);
                    if (v) s.BypassApps.Add(n);
                    s.Save(); RefreshHome();
                }));
            }
        }
        search.TextChanged += (_, _) => Render();
        sp.Children.Add(Ui.Row(
            Ui.Pill("все российские", () => { foreach (var a in RuApps) if (!s.BypassApps.Contains(a)) s.BypassApps.Add(a); s.Save(); Render(); RefreshHome(); }),
            Ui.Pill("снять все", () => { s.BypassApps.Clear(); s.Save(); Render(); RefreshHome(); })));
        sp.Children.Add(search);
        sp.Children.Add(new ScrollViewer { Content = list, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, MaxHeight = H * 0.5 });
        sp.Children.Add(manual);
        sp.Children.Add(Ui.Row(
            Ui.Btn("ДОБАВИТЬ", () =>
            {
                var n = Path.GetFileName(manual.Val().Trim());
                if (n.Length == 0) return;
                if (!names.Contains(n)) names.Insert(0, n);
                if (!s.BypassApps.Contains(n)) s.BypassApps.Add(n);
                s.Save(); manual.Text = ""; Render(); RefreshHome();
            }, ghost: true),
            Ui.Btn("ГОТОВО", () => { CloseSheet(); if (T.On) _ = T.ReconnectAsync("список мимо туннеля"); })));
        Render();
        OpenSheet(sp, 0.86);
    }

    // ------------------------------------------------------------ текст
    public void ShowText(string title, string text)
    {
        var box = new SelectableTextBlock { Text = text, TextWrapping = TextWrapping.Wrap, FontFamily = Ui.Mono, FontSize = 12 }
            .Dyn(TextBlock.ForegroundProperty, "TermAnswer").Dyn(SelectableTextBlock.SelectionBrushProperty, "AccentBorder");
        var sv = new ScrollViewer { Content = box, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, MaxHeight = H * 0.6 };
        var frame = new Border { CornerRadius = new CornerRadius(12), Padding = new Thickness(10), Child = sv }.Dyn(Border.BackgroundProperty, "LogBg");
        OpenSheet(Ui.Stack(Ui.Text(title, 17, bold: true), new Border { Height = 8 }, frame,
            Ui.Row(Ui.Btn("КОПИРОВАТЬ", () => Ui.Copy(text), ghost: true), Ui.Btn("ГОТОВО", CloseSheet))));
    }

    // ------------------------------------------------------------ права Linux
    // TUN, kill switch на nftables, адреса AWG и щит zapret2 требуют root. Один раз
    // через pkexec ставится помощник и ядра с CAP_NET_ADMIN (linux/zen-nitro-setup.sh);
    // дальше программа работает от пользователя и пароль не спрашивает.
    public static string SetupScript => Path.Combine(Paths.Root, "linux", "zen-nitro-setup.sh");

    private void ShowSetup(bool first)
    {
        var status = Ui.Hint(LinuxRoot.Installed
            ? "✅ Права настроены: " + Paths.LinuxLibexec + (LinuxRoot.CoresCapped ? " · ядра с CAP_NET_ADMIN" : " · ядер нет — запустите ещё раз")
            : "Права ещё не настроены.");
        var out_ = Ui.Text("", 12, "TermAnswer");
        out_.FontFamily = Ui.Mono;
        Button? go = null;
        go = Ui.Btn(LinuxRoot.Installed ? "ОБНОВИТЬ ПРАВА И ЯДРА" : "НАСТРОИТЬ ПРАВА", async () =>
        {
            go!.IsEnabled = false;
            status.Text = "Жду пароль в системном окне (pkexec)…";
            var (code, text) = await RunSetupAsync(false);
            out_.Text = text;
            status.Text = code == 0 ? "✅ Готово — можно подключаться" : code == 126 || code == 127 ? "Пароль не введён — настройка отменена" : $"Настройка не прошла (код {code})";
            go.IsEnabled = true;
            Journal.Event((code == 0 ? "🔑 Права Linux настроены" : $"⚠️ Права Linux: код {code}") + (text.Length > 0 ? "\n" + text : ""));
            RefreshHome();
            if (NavSettings.IsChecked == true) BuildSettings();
        });
        var items = new List<Control>
        {
            Ui.Text(first ? "Первый запуск на Linux" : "Права Linux", 17, bold: true),
            Ui.Hint("Туннелю нужен TUN-интерфейс, kill switch (nftables), маршруты AmneziaWG и щит zapret2 — это делает только root. " +
                    "Разовая настройка кладёт sing-box и amneziawg-go с правом CAP_NET_ADMIN и маленький помощник в " + Paths.LinuxLibexec +
                    " и разрешает запускать без пароля только его (sudoers, проверка visudo). Пароль спросят один раз."),
            status,
            Ui.Row(go, Ui.Btn(first ? "ПОТОМ" : "ГОТОВО", CloseSheet, ghost: true)),
            out_,
        };
        if (LinuxRoot.Installed)
            items.Add(Ui.Row(Ui.Btn("СНЯТЬ ПРАВА", async () =>
            {
                var (code, text) = await RunSetupAsync(true);
                out_.Text = text;
                status.Text = code == 0 ? "Права сняты" : $"Не снялись (код {code})";
                RefreshHome();
            }, ghost: true)));
        items.Add(Ui.Hint("Без настройки работает только режим «Только прокси». Вручную: pkexec bash \"" + SetupScript + "\" \"" + Paths.Root + "\""));
        OpenSheet(new ScrollViewer { Content = Ui.Stack(items.ToArray()), VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
    }

    private static async Task<(int code, string text)> RunSetupAsync(bool remove)
    {
        if (!File.Exists(SetupScript)) return (2, "Нет " + SetupScript);
        try
        {
            var psi = new ProcessStartInfo("pkexec") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
            psi.ArgumentList.Add("/bin/bash");
            psi.ArgumentList.Add(SetupScript);
            psi.ArgumentList.Add(remove ? "--remove" : Paths.Root);
            using var p = Process.Start(psi)!;
            var o = p.StandardOutput.ReadToEndAsync();
            var e = p.StandardError.ReadToEndAsync();
            await p.WaitForExitAsync();
            return (p.ExitCode, ((await o) + (await e)).Trim());
        }
        catch (Exception ex) { return (1, "pkexec не запустился: " + ex.Message); }
    }
}
