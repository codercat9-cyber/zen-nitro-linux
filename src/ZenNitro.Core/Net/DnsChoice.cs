namespace ZenNitro.Core;

// Резолверы DoH по IP (сертификат выписан на адрес — без петли «чтобы узнать
// адрес резолвера, нужен резолвер»). Порядок заморожен: в настройках номер.
public static class DnsChoice
{
    public sealed record Server(string Name, string Url, string Hint);

    public static readonly IReadOnlyList<Server> List = new[]
    {
        new Server("Cloudflare", "https://1.1.1.1/dns-query", "быстрый, но с августа 2026 его режут первым"),
        new Server("Google", "https://8.8.8.8/dns-query", "видит все ваши запросы, и его тоже режут"),
        new Server("Яндекс", "https://77.88.8.8/dns-query", "внутри России — работает, когда режут заграничное"),
        new Server("AdGuard", "https://94.140.14.14/dns-query", "режет рекламу и слежку, пока не под ударом"),
        new Server("Quad9", "https://9.9.9.9/dns-query", "швейцарский, блокирует вредоносные адреса"),
        new Server("DNS.SB", "https://185.222.222.222/dns-query", "немецкий, без журналов, о нём мало кто знает"),
        new Server("ControlD", "https://76.76.2.11/p0", "малоизвестный — потому и живой"),
        new Server("Switch", "https://130.59.31.248/dns-query", "швейцарская академическая сеть"),
        new Server("Quad9 · второй адрес", "https://149.112.112.112/dns-query", "тот же Quad9 через запасной вход"),
        new Server("DNS.SB · второй адрес", "https://45.11.45.11/dns-query", "тот же DNS.SB через запасной вход"),
        new Server("OpenDNS", "https://208.67.222.222/dns-query", "американский Cisco, режут его редко"),
        new Server("DNSPod", "https://1.12.12.12/dns-query", "китайский Tencent: не трогают, но и доверять не стоит"),
        new Server("Яндекс · второй адрес", "https://77.88.8.1/dns-query", "внутри России, запасной вход"),
        new Server("Cloudflare · второй адрес", "https://1.0.0.1/dns-query", "тот же Cloudflare, второй адрес режут реже"),
        new Server("Google · второй адрес", "https://8.8.4.4/dns-query", "тот же Google, второй адрес"),
    };

    public const int Preferred = 4;   // Quad9
    public const int Custom = -1;
    public const int System = -2;
    public const int Auto = -3;

    public static readonly int[] FallbackOrder = { 4, 8, 5, 9, 7, 6, 3, 10, 11, 2, 12, 13, 14, 0, 1 };

    private static readonly Dictionary<string, string> Known = new(StringComparer.OrdinalIgnoreCase)
    {
        ["cloudflare-dns.com"] = "1.1.1.1", ["one.one.one.one"] = "1.1.1.1", ["dns.google"] = "8.8.8.8",
        ["dns.quad9.net"] = "9.9.9.9", ["dns.adguard-dns.com"] = "94.140.14.14", ["dns.adguard.com"] = "94.140.14.14",
        ["freedns.controld.com"] = "76.76.2.11", ["dns.sb"] = "185.222.222.222", ["doh.dns.sb"] = "185.222.222.222",
        ["dns.switch.ch"] = "130.59.31.248", ["doh.opendns.com"] = "208.67.222.222", ["doh.pub"] = "1.12.12.12",
        ["common.dot.dns.yandex.net"] = "77.88.8.8",
    };

    // «https://cloudflare-dns.com/dns-query» → «https://1.1.1.1/dns-query».
    public static string ToIp(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u)) return url;
        return Known.TryGetValue(u.Host, out var ip) ? $"{u.Scheme}://{ip}{u.PathAndQuery}" : url;
    }
}
