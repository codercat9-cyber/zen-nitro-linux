using Avalonia.Controls;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using Avalonia.Threading;
using ZenNitro.Core;

namespace ZenNitro.Desktop;

// Значок в трее — аналог плитки в шторке Android и уведомления туннеля:
// подключить/отключить, метка в журнале (★★★), открыть, выход. На Linux —
// StatusNotifierItem (GNOME с расширением AppIndicator, KDE, XFCE).
public sealed class Tray : IDisposable
{
    private readonly TrayIcon _icon;
    private readonly NativeMenuItem _toggle;
    private readonly MainWindow _w;

    public Tray(MainWindow w)
    {
        _w = w;
        _toggle = new NativeMenuItem("Подключить");
        _toggle.Click += async (_, _) =>
        {
            if (Tunnel.I.On) await Tunnel.I.DisconnectAsync(); else await Tunnel.I.ConnectAsync();
        };
        var mark = new NativeMenuItem("Метка в журнале ★★★");
        mark.Click += (_, _) => Journal.Event("★★★ Метка пользователя");
        var open = new NativeMenuItem("Открыть");
        open.Click += (_, _) => _w.ShowFromTray();
        var quit = new NativeMenuItem("Выход");
        quit.Click += (_, _) => App.Quit();
        var menu = new NativeMenu { _toggle, mark, new NativeMenuItemSeparator(), open, quit };
        _icon = new TrayIcon
        {
            Icon = new WindowIcon(new Bitmap(AssetLoader.Open(new Uri("avares://ZenNitro/Assets/icon.png")))),
            ToolTipText = "ZEN NITRO",
            Menu = menu,
            IsVisible = true
        };
        _icon.Clicked += (_, _) => _w.ShowFromTray();
        Tunnel.I.Changed += OnChanged;
        Update();
    }

    private void OnChanged() => Dispatcher.UIThread.Post(Update);

    private void Update()
    {
        var t = Tunnel.I;
        var name = t.Active?.Name ?? t.ActiveAwg?.Name ?? "";
        var state = t.State switch
        {
            TunnelState.Connected => "Подключено",
            TunnelState.Connecting => "Подключение…",
            TunnelState.Reconnecting => "Переподключаюсь…",
            TunnelState.ChannelLost => "Связь пропала…",
            TunnelState.NoNet => "Нет сети",
            TunnelState.Dead => "Нет связи",
            _ => "Отключено"
        };
        try
        {
            _icon.ToolTipText = $"ZEN NITRO · {state}" + (name.Length > 0 ? $"\n{name}" : "") +
                (t.State == TunnelState.Connected ? $"\n↓ {Terminal.Fmt(t.Down)} ↑ {Terminal.Fmt(t.Up)}" : "");
            _toggle.Header = t.On ? "Отключить" : "Подключить";
        }
        catch { }
    }

    // Всплывающее уведомление — через notify-send (libnotify), если он есть.
    public void Balloon(string title, string text)
    {
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("notify-send")
            { ArgumentList = { "-a", "ZEN NITRO", title, text }, UseShellExecute = false });
        }
        catch { }
    }

    public void Dispose()
    {
        Tunnel.I.Changed -= OnChanged;
        _icon.IsVisible = false;
        _icon.Dispose();
    }
}
