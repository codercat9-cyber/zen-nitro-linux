using ZenNitro.Core.Model;

namespace ZenNitro.Core.Engines;

// Кто поднимает ноду: sing-box или Xray. Клиент решает сам (как на Android).
public static class CoreSelector
{
    private static readonly HashSet<string> XrayOnly = new(StringComparer.OrdinalIgnoreCase)
    { "xhttp", "splithttp", "kcp", "mkcp" };

    private static readonly HashSet<string> Both = new(StringComparer.OrdinalIgnoreCase)
    { "tcp", "ws", "grpc", "http", "h2", "httpupgrade" };

    // Нода идёт ТОЛЬКО через Xray: XHTTP/mKCP, VLESS Encryption, Finalmask,
    // готовый конфиг-группа.
    public static bool XrayHandles(Node n) =>
        n.Raw.Length > 0 ||
        (n.Type == "VLESS" && (XrayOnly.Contains(n.Transport) || n.Encryption.Length > 0 || n.Fm.Length > 0));

    // Ноду можно поднять ОБОИМИ — значит, отказ одного не приговор ноде.
    public static bool BothPossible(Node n) =>
        (n.Type == "VLESS" && Both.Contains(n.Transport.Length == 0 ? "tcp" : n.Transport)) || Hy2ViaXray(n);

    public static bool Hy2ViaXray(Node n) =>
        n.Type == "Hysteria2" && !n.Insecure && (n.Obfs.Length == 0 || n.Obfs.Equals("salamander", StringComparison.OrdinalIgnoreCase));

    // «auto» / «singbox» / «xray» из настроек + способности ноды.
    public static bool UseXray(Node n, string choice) => choice switch
    {
        "xray" => XrayHandles(n) || BothPossible(n) || n.Type == "VLESS" || n.Type == "Trojan",
        "singbox" => XrayHandles(n),   // sing-box не умеет — всё равно Xray
        _ => XrayHandles(n)
    };
}
