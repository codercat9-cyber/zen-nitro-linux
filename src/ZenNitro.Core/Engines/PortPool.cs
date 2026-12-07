using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace ZenNitro.Core.Engines;

// Свободный порт и пароль на каждый подъём (ClashApi/XrayEngine/LocalProbe на
// Android). Драки за фиксированный порт между старым и новым ядром больше нет.
public static class PortPool
{
    public static bool Free(int p, bool reuse = false)
    {
        try
        {
            using var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            if (reuse) s.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            s.Bind(new IPEndPoint(IPAddress.Loopback, p));
            return true;
        }
        catch { return false; }
    }

    public static int Claim(int from, int to)
    {
        for (var p = from; p <= to; p++) if (Free(p)) return p;
        return from;
    }

    public static int ClaimRandom(int from, int span)
    {
        for (var i = 0; i < 40; i++)
        {
            var p = from + RandomNumberGenerator.GetInt32(span);
            if (Free(p)) return p;
        }
        return Claim(from, from + span);
    }

    private const string Abc = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    public static string Token(int n = 24)
    {
        var sb = new System.Text.StringBuilder(n);
        for (var i = 0; i < n; i++) sb.Append(Abc[RandomNumberGenerator.GetInt32(Abc.Length)]);
        return sb.ToString();
    }
}
