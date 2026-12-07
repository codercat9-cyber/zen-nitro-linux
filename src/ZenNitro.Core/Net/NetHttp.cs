using System.Net;
using System.Net.Sockets;

namespace ZenNitro.Core.Net;

// HTTP-клиенты: по физической сети (мимо туннеля, имена — нашим DoH) и через
// локальный прокси ядра (служебный вход probe-in, чтобы видеть честный выход).
public static class NetHttp
{
    public static HttpClient Physical(TimeSpan timeout, bool resolveWithDoh = false)
    {
        var h = new SocketsHttpHandler
        {
            UseProxy = false,
            AutomaticDecompression = DecompressionMethods.All,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            ConnectCallback = async (ctx, ct) =>
            {
                var host = ctx.DnsEndPoint.Host;
                IPAddress? ip;
                if (!IPAddress.TryParse(host, out ip))
                {
                    var r = resolveWithDoh ? await Resolver.ResolveAsync(host, ct) : null;
                    if (r != null) ip = IPAddress.Parse(r);
                    else
                    {
                        var all = await Dns.GetHostAddressesAsync(host, ct);
                        ip = all.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? all.FirstOrDefault();
                    }
                }
                if (ip == null) throw new HttpRequestException($"адрес {host} не найден");
                var s = Net.Physical.Tcp(ip.AddressFamily);
                try
                {
                    await s.ConnectAsync(new IPEndPoint(ip, ctx.DnsEndPoint.Port), ct);
                    return new NetworkStream(s, true);
                }
                catch
                {
                    s.Dispose();
                    throw;
                }
            }
        };
        return new HttpClient(h) { Timeout = timeout };
    }

    // Через смешанный вход ядра — SOCKS5 с логином: пароль уходит сразу в
    // рукопожатии (RFC 1929). HTTP-прокси .NET сначала стучится без пароля и
    // ждёт 407 — лишний круг, ошибки в журнале ядра и сбои HTTPS через CONNECT.
    public static HttpClient ViaProxy(int port, string user, string pass, TimeSpan timeout)
    {
        var proxy = new WebProxy($"socks5://127.0.0.1:{port}");
        if (user.Length > 0) proxy.Credentials = new NetworkCredential(user, pass);
        var h = new SocketsHttpHandler
        {
            Proxy = proxy,
            UseProxy = true,
            AutomaticDecompression = DecompressionMethods.All,
            ConnectTimeout = TimeSpan.FromSeconds(12),
        };
        return new HttpClient(h) { Timeout = timeout };
    }
}
