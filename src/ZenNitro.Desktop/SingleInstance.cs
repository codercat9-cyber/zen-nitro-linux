using System.Net.Sockets;
using ZenNitro.Core;

namespace ZenNitro.Desktop;

// Один экземпляр на пользователя: unix-сокет в папке данных. Первый слушает,
// второй стучится («покажись») и выходит — как Mutex + EventWaitHandle на Windows.
public static class SingleInstance
{
    private static Socket? _listener;
    private static string SockPath => Path.Combine(Paths.Run, "zen-nitro.sock");
    public static event Action? ShowRequested;

    public static bool TryBecomeFirst()
    {
        try
        {
            Paths.Ensure();
            if (File.Exists(SockPath))
            {
                // Живой первый экземпляр ответит на подключение; мёртвый сокет — убрать.
                try
                {
                    using var probe = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                    probe.Connect(new UnixDomainSocketEndPoint(SockPath));
                    return false;
                }
                catch { File.Delete(SockPath); }
            }
            _listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            _listener.Bind(new UnixDomainSocketEndPoint(SockPath));
            _listener.Listen(4);
            new Thread(() =>
            {
                while (true)
                {
                    try { using var c = _listener.Accept(); ShowRequested?.Invoke(); }
                    catch { return; }
                }
            }) { IsBackground = true, Name = "single-instance" }.Start();
            return true;
        }
        catch { return true; }
    }

    public static void PokeFirst()
    {
        try
        {
            using var s = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            s.Connect(new UnixDomainSocketEndPoint(SockPath));
        }
        catch { }
    }

    public static void Release()
    {
        try { _listener?.Close(); File.Delete(SockPath); } catch { }
    }
}
