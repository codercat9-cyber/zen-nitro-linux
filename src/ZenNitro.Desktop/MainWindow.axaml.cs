using Avalonia;
using Avalonia.Animation;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using ZenNitro.Core;
using ZenNitro.Core.Engines;

namespace ZenNitro.Desktop;

// Главное окно — порт MainWindow.xaml.cs Windows-версии: те же вкладки, кольцо,
// чипы, шторка сервера и всплывашки; поведение один в один.
public partial class MainWindow : Window
{
    private Tunnel T => Tunnel.I;
    private bool _quitting;
    private readonly TextBlock _warpText;

    public MainWindow()
    {
        InitializeComponent();
        Ring.Clicked += OnRing;
        T.Changed += () => Dispatcher.UIThread.Post(RefreshHome);
        T.NodesChanged += () => Dispatcher.UIThread.Post(() => { RefreshHome(); if (_serversOpen) RenderServers(); });
        // ☁ из эмодзи-шрифта меряется неверно и обрезается — значок облака из Material.
        _warpText = new TextBlock { Text = "WARP", VerticalAlignment = VerticalAlignment.Center };
        ChipWarp.Content = new StackPanel
        {
            Orientation = Orientation.Horizontal, Spacing = 6,
            Children = { new TextBlock { Text = "\ue2bd", FontFamily = Ui.Icons, FontSize = 15, VerticalAlignment = VerticalAlignment.Center }, _warpText }
        };
        TermIn.AddHandler(KeyDownEvent, OnTermKey, RoutingStrategies.Tunnel);
        InitJournal();
        ApplyTitle();
        RefreshHome();
        Opened += async (_, _) =>
        {
            if (!LinuxRoot.Installed) ShowSetup(first: true);
            if (T.Nodes.Count == 0 && T.S.Subs.Count > 0) await T.RefreshSubsAsync();
            else if (T.Nodes.Count > 0) _ = T.PingAllAsync();
            if (App.Autostart && (T.Selected != null || T.Awg.Count > 0)) await T.ConnectAsync();
        };
    }

    public void ShowFromTray()
    {
        Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
    }

    protected override void OnClosing(WindowClosingEventArgs e)
    {
        if (!_quitting && T.S.CloseToTray)
        {
            e.Cancel = true;
            Hide();
            App.TrayIcon?.Balloon("ZEN NITRO", T.On ? "Туннель работает в трее" : "Свёрнут в трей");
            return;
        }
        base.OnClosing(e);
        App.Quit();
    }

    public void QuitFromMenu() { _quitting = true; Close(); }

    // ------------------------------------------------------------ шапка
    public void ApplyTitle()
    {
        var s = T.S;
        TitleText.Text = s.TitleText.Length > 0 ? s.TitleText : "ZEN NITRO";
        TitleText.FontFamily = Skin.Fonts[Math.Clamp(s.TitleFont, 0, Skin.Fonts.Length - 1)].family;
        TitleText.FontSize = Math.Clamp(s.TitleSize, Settings.TitleMin, Settings.TitleMax);
    }

    private async void OnRefresh(object? sender, RoutedEventArgs e)
    {
        var rot = new RotateTransform();
        BtnRefresh.RenderTransform = rot;
        BtnRefresh.Foreground = Skin.B("Accent");
        var t0 = DateTime.Now;
        var spin = new DispatcherTimer(TimeSpan.FromMilliseconds(16), DispatcherPriority.Render,
            (_, _) => rot.Angle = (DateTime.Now - t0).TotalSeconds / 0.9 * 360 % 360);
        spin.Start();
        try { await T.RefreshSubsAsync(); }
        finally
        {
            spin.Stop();
            BtnRefresh.RenderTransform = null;
            BtnRefresh.Dyn(ForegroundProperty, "Gray");
        }
    }

    private async Task<string> ClipText()
    {
        try { return Clipboard == null ? "" : await Avalonia.Input.Platform.ClipboardExtensions.TryGetTextAsync(Clipboard) ?? ""; } catch { return ""; }
    }

    private async void OnPaste(object? sender, RoutedEventArgs e)
    {
        var text = await ClipText();
        if (text.Trim().Length == 0) { Toast("В буфере пусто"); return; }
        var r = T.AddFromText(text);
        Journal.Event("➕ Из буфера: " + r);
        Toast("Добавлено: " + r);
        await T.RefreshSubsAsync();
    }

    private void OnTitle(object? sender, PointerReleasedEventArgs e) { if (e.InitialPressMouseButton == MouseButton.Left) ShowTitleDialog(); }
    private void OnModes(object? sender, RoutedEventArgs e) => ShowModes();

    // ------------------------------------------------------------ навигация
    private void OnNav(object? sender, RoutedEventArgs e)
    {
        // Срабатывает ещё внутри InitializeComponent (IsChecked в разметке) — панелей пока нет.
        if (HomePanel == null || SettingsPanel == null || LogPanel == null || NavHome == null || NavSettings == null || NavLog == null) return;
        HomePanel.IsVisible = NavHome.IsChecked == true;
        SettingsPanel.IsVisible = NavSettings.IsChecked == true;
        LogPanel.IsVisible = NavLog.IsChecked == true;
        if (NavSettings.IsChecked == true) BuildSettings();
        if (NavLog.IsChecked == true) ScrollLogToEnd();
        PaintNav();
    }

    private void PaintNav()
    {
        if (NavHome == null || NavSettings == null || NavLog == null) return;
        var on = T.State == TunnelState.Connected ? "Accent2" : "Accent";
        foreach (var rb in new[] { NavHome, NavSettings, NavLog })
            rb.Foreground = Skin.B(rb.IsChecked == true ? on : "Gray");
    }

    // ------------------------------------------------------------ главная
    // Кольцо: подключить / отключить. «Отключить» срабатывает сразу, даже
    // посреди подключения (отмена каскада). Двойной клик не плодит запросов.
    private long _ringAt;
    private async void OnRing()
    {
        var now = Environment.TickCount64;
        if (now - _ringAt < 450) return;
        _ringAt = now;
        try
        {
            if (T.On) await T.DisconnectAsync();
            else
            {
                if (!LinuxRoot.Installed && (T.S.TunnelMode != "proxy" || T.S.Engine == 1)) { ShowSetup(first: false); return; }
                await T.ConnectAsync();
            }
        }
        catch (Exception ex) { Journal.Error("Кнопка подключения: " + ex.Message); }
    }

    public void RefreshHome()
    {
        var s = T.S;
        var accent = Skin.Col("Accent"); var accent2 = Skin.Col("Accent2");
        var warn = Skin.B("Warn"); var white = Skin.B("Text"); var a2 = Skin.B("Accent2");
        switch (T.State)
        {
            case TunnelState.Off: Ring.SetState(accent, false, "Подключиться", white, false, false); break;
            case TunnelState.Connecting: Ring.SetState(accent2, true, "Подключение…", white, true, false); break;
            case TunnelState.Connected: Ring.SetState(accent2, false, "Подключено", a2, false, false); break;
            case TunnelState.Reconnecting: Ring.SetState(accent2, false, "Переподключаюсь…", warn, true, true); break;
            case TunnelState.ChannelLost: Ring.SetState(accent2, false, "Связь пропала…", warn, false, false); break;
            case TunnelState.NoNet: Ring.SetState(accent, false, "Нет сети", warn, false, false); break;
            case TunnelState.Dead: Ring.SetState(accent, false, "Нет связи", warn, false, false); break;
        }
        if (T.Stage == "Отключаю…" && T.State != TunnelState.Off) Ring.SetState(accent, false, "Отключаю…", white, true, true);

        // Строка состояния.
        if (T.Blocked)
        {
            StatusIcon.Text = Ui.G(""); StatusIcon.Foreground = Skin.B("Accent2");
            StatusText.Text = "Трафик заблокирован — туннель лежит"; StatusText.Foreground = Skin.B("Accent2");
        }
        else if (T.State is TunnelState.Connecting or TunnelState.Reconnecting)
        {
            StatusIcon.Text = Ui.G(""); StatusIcon.Foreground = Skin.B("Gray");
            StatusText.Text = T.Stage.Length > 0 ? T.Stage : "Жду ответа сервера…"; StatusText.Foreground = Skin.B("Gray");
        }
        else if (T.State is TunnelState.Connected or TunnelState.ChannelLost)
        {
            StatusIcon.Text = Ui.G(""); StatusIcon.Foreground = Skin.B("Accent2");
            StatusText.Text = $"↓ {Terminal.Fmt(T.Down)}    ↑ {Terminal.Fmt(T.Up)}    {(T.Ping > 0 ? T.Ping + " мс" : "")}";
            StatusText.Foreground = Skin.B("Text");
        }
        else
        {
            StatusIcon.Text = Ui.G(""); StatusIcon.Foreground = Skin.B("Gray");
            StatusText.Text = T.ModeText(); StatusText.Foreground = Skin.B("Gray");
        }
        ExitText.Text = T.State == TunnelState.Connected && T.ExitPlace.Length > 0 ? $"🌍 {T.ExitPlace} · {T.ExitIp}{(T.WarpLive ? " · WARP ✓" : "")}" : "";
        var thought = s.NeuroOn && T.On ? T.Neuro.LastThought : "";
        NeuroText.Text = thought.Length > 0 ? "🧠 " + thought : "";
        NeuroText.IsVisible = thought.Length > 0;

        var stubs = Subscriptions.Stubs.Values.FirstOrDefault();
        var banner = stubs != null ? "⚠ Панель подписки: " + stubs
            : !LinuxRoot.Installed && (s.TunnelMode != "proxy" || s.Engine == 1) ? "⚠ Нужна разовая настройка прав — нажмите кольцо или Настройки → Права Linux" : null;
        Banner.Text = banner ?? "";
        Banner.IsVisible = banner != null;

        BtnModeRules.IsChecked = s.Geo;
        BtnModeGlobal.IsChecked = !s.Geo;
        ChipApps.Content = $"{s.BypassApps.Count} прил.";
        ChipApps.IsChecked = s.BypassApps.Count > 0;
        ChipWarp.IsChecked = T.WarpOn;
        _warpText.Text = !T.WarpOn ? "WARP" : T.WarpLive ? (s.WarpAll ? "WARP · весь ✓" : "WARP · ИИ ✓") : (s.WarpAll ? "WARP · весь" : "WARP · ИИ");
        ChipNeuro.IsChecked = s.NeuroOn;

        // Шторка с выбранным сервером.
        NodeLabels.Children.Clear();
        if (s.Engine == 2)
        {
            NodeName.Text = "Через телефон (USB/Wi-Fi)";
            NodeSub.Text = $"SOCKS5 {s.PhoneHost}:{s.PhonePort} · {(s.PhonePass.Length > 0 ? "с паролем" : "пароль не задан")}";
        }
        else if (s.Engine == 1)
        {
            var p = T.Awg.Count > 0 ? T.Awg[Math.Clamp(s.SelAwg, 0, T.Awg.Count - 1)] : null;
            NodeName.Text = p?.Name ?? "Профиля AWG нет";
            NodeSub.Text = p == null ? "добавьте .conf или vpn:// через ＋" : $"{p.Badge()} | {p.EndpointHost}";
        }
        else
        {
            var n = T.Active ?? T.Selected;
            NodeName.Text = n?.Name ?? "Сервер не выбран";
            NodeSub.Text = n == null ? "добавьте подписку через ＋ или в настройках" : $"{n.Badge()} | {n.Addr}" + (n.Sni.Length > 0 && n.Sni != n.Addr ? $" · {n.Sni}" : "");
            if (n != null && s.NodeLabels.TryGetValue(n.Name, out var labels))
                foreach (var l in labels)
                {
                    var chip = new Border { CornerRadius = new CornerRadius(10), Padding = new Thickness(8, 2, 8, 2), Margin = new Thickness(0, 0, 6, 0) }
                        .Dyn(Border.BackgroundProperty, "AccentSoft");
                    chip.Child = Ui.Text(l, 11, "Accent");
                    NodeLabels.Children.Add(chip);
                }
        }
        PaintNav();
    }

    private void OnModeRules(object? sender, RoutedEventArgs e)
    {
        T.S.Geo = true; T.S.Save();
        RefreshHome();
        Toast("«Правила»: российские сервисы и программы-исключения — мимо туннеля");
        if (T.On) _ = T.ReconnectAsync("режим: Правила");
    }

    private void OnModeGlobal(object? sender, RoutedEventArgs e)
    {
        T.S.Geo = false; T.S.Save();
        RefreshHome();
        Toast("«Глобально»: весь интернет уходит в туннель, без исключений");
        if (T.On) _ = T.ReconnectAsync("режим: Глобально");
    }

    // WARP одной кнопкой: аккаунт регистрируется сам, ИИ идут через WARP.
    private async void OnChipWarp(object? sender, RoutedEventArgs e)
    {
        var on = ChipWarp.IsChecked == true;
        ChipWarp.IsEnabled = false;
        if (on && T.WarpAcc is not { Valid: true }) Toast("Регистрирую WARP…");
        try
        {
            var ok = await T.ToggleWarpAsync(on);
            Toast(!ok ? "WARP не зарегистрировался — причина в журнале" : on ? "ИИ-сервисы пойдут через ноду → WARP" : "WARP выключен");
        }
        finally { ChipWarp.IsEnabled = true; RefreshHome(); }
    }

    private void OnChipNeuro(object? sender, RoutedEventArgs e)
    {
        T.S.NeuroOn = ChipNeuro.IsChecked == true; T.S.Save();
        Toast(T.S.NeuroOn ? "ZEN NEURO на линии: следит за каналом и лечит сама" : "ZEN NEURO выключена — работает обычный сторож");
        RefreshHome();
    }

    private void OnApps(object? sender, RoutedEventArgs e) { ChipApps.IsChecked = T.S.BypassApps.Count > 0; ShowApps(); }

    private void OnServers(object? sender, PointerReleasedEventArgs e)
    {
        if (e.InitialPressMouseButton != MouseButton.Left) return;
        if (T.S.Engine == 2) { NavSettings.IsChecked = true; Toast("Настройки телефона — в «Ядро туннеля»"); }
        else if (T.S.Engine == 1) ShowAwgPicker();
        else ShowServers();
    }

    // ------------------------------------------------------------ всплывашка
    public void Toast(string text)
    {
        var b = new Border
        {
            CornerRadius = new CornerRadius(12), Padding = new Thickness(14, 10, 14, 10), Margin = new Thickness(20, 0, 20, 70),
            VerticalAlignment = VerticalAlignment.Bottom, HorizontalAlignment = HorizontalAlignment.Center, IsHitTestVisible = false,
            BorderThickness = new Thickness(1),
            Transitions = new Transitions { new DoubleTransition { Property = OpacityProperty, Duration = TimeSpan.FromSeconds(0.6) } }
        }.Dyn(Border.BackgroundProperty, "Card").Dyn(Border.BorderBrushProperty, "AccentBorder");
        b.Child = Ui.Text(text, 13);
        Grid.SetRowSpan(b, 3);
        var root = (Grid)Content!;
        root.Children.Add(b);
        DispatcherTimer.RunOnce(() => b.Opacity = 0, TimeSpan.FromSeconds(2.6));
        DispatcherTimer.RunOnce(() => root.Children.Remove(b), TimeSpan.FromSeconds(3.3));
    }
}
