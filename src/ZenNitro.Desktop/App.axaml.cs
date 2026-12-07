using System.Diagnostics;
using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Threading;
using ZenNitro.Core;

namespace ZenNitro.Desktop;

public partial class App : Application
{
    public static bool Autostart { get; set; }
    public static Tray? TrayIcon { get; private set; }
    public static MainWindow? Main { get; private set; }

    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        Dispatcher.UIThread.UnhandledException += (_, a) =>
        {
            Journal.Error("Сбой интерфейса: " + a.Exception);
            WriteCrash(a.Exception);
            a.Handled = true;
        };
        AppDomain.CurrentDomain.UnhandledException += (_, a) => WriteCrash(a.ExceptionObject as Exception);
        TaskScheduler.UnobservedTaskException += (_, a) =>
        {
            a.SetObserved();
            var b = a.Exception.GetBaseException();
            if (b is OperationCanceledException or IOException or ObjectDisposedException) return;
            Journal.Warn("Фоновая задача: " + b.Message);
        };

        Tunnel.I.Init();
        Skin.Apply(Tunnel.I.S.ThemeId);

        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var w = new MainWindow();
            Main = w;
            TrayIcon = new Tray(w);
            if (!(Autostart && Tunnel.I.S.StartMinimized)) w.Show();
            SingleInstance.ShowRequested += () => Dispatcher.UIThread.Post(w.ShowFromTray);
            desktop.Exit += (_, _) => { try { Tunnel.I.Shutdown(); } catch { } SingleInstance.Release(); };
        }
        base.OnFrameworkInitializationCompleted();
    }

    public static void Quit()
    {
        try { Tunnel.I.Shutdown(); } catch { }
        TrayIcon?.Dispose();
        SingleInstance.Release();
        if (Current?.ApplicationLifetime is IClassicDesktopStyleApplicationLifetime d) d.Shutdown();
    }

    private static void WriteCrash(Exception? ex)
    {
        if (ex == null) return;
        try
        {
            Directory.CreateDirectory(Paths.JournalDir);
            File.AppendAllText(Path.Combine(Paths.JournalDir, "crash.log"), $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} {ex}\n\n");
        }
        catch { }
    }

    // Открыть файл или папку штатной программой (xdg-open).
    public static void OpenPath(string p)
    {
        try { Process.Start(new ProcessStartInfo("xdg-open") { ArgumentList = { p }, UseShellExecute = false }); } catch { }
    }
}
