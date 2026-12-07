using Avalonia;

namespace ZenNitro.Desktop;

internal static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        // Один экземпляр: второй запуск будит первый (показать окно) и выходит.
        if (!SingleInstance.TryBecomeFirst())
        {
            SingleInstance.PokeFirst();
            return 0;
        }
        App.Autostart = args.Contains("--autostart");
        return BuildAvaloniaApp().StartWithClassicDesktopLifetime(args, Avalonia.Controls.ShutdownMode.OnExplicitShutdown);
    }

    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<App>().UsePlatformDetect().WithInterFont().LogToTrace();
}
