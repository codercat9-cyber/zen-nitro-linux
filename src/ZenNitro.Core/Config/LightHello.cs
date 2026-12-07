using System.Text.Json.Nodes;

namespace ZenNitro.Core.Config;

// ============================================================================
//  ЛЁГКОЕ ПРИВЕТСТВИЕ ДЛЯ SING-BOX 1.14.6+ — порт Android core/LightHello.kt (3.9.6).
//
//  В 1.14.6 sing-box перестал вырезать X25519MLKEM768 из приветствия Reality
//  и обновил uTLS до 1.9.0-alpha.1. Замер (локальный приёмник, байт, 1.14.4 → 1.14.6):
//
//                 Reality         без Reality (TLS)
//    chrome       505 → 1759      1822 → 1790   (тяжёлым был и раньше)
//    firefox      665 → 1892       664 → 1891
//    safari       517 → 1540       517 → 1539
//    random(ized) 517 → 1564–1892  517 → 1582–1758
//    edge, ios    517 → 517        517 → 517
//
//  Потяжелевшее — два TCP-сегмента с постквантовым ключом; такие ТСПУ глушит
//  с 10.11. Пересаживаем на edge: приветствие то же, что было на 1.14.4.
//  На 1.14.4 замена безвредна (edge там тоже 517 байт). Не трогаем:
//   • chrome без Reality — тяжёлым он был и раньше, закалка белосписочных
//     нод (HardenTls) ставит его намеренно;
//   • явный выбор человека — chrome или firefox в настройках (TlsFpChoice).
// ============================================================================
public static class LightHello
{
    public const string Light = "edge";

    private static readonly HashSet<string> HeavyReality = new() { "chrome", "firefox", "safari", "random", "randomized", "" };
    private static readonly HashSet<string> HeavyTls = new() { "firefox", "safari", "random", "randomized" };

    public static bool Heavy(string fp, bool reality) =>
        (reality ? HeavyReality : HeavyTls).Contains(fp.ToLowerInvariant());

    // ПОСТКВАНТОВОЕ ПРИВЕТСТВИЕ ПО ТРЕБОВАНИЮ СЕРВЕРА (07.12.2026). С версии от
    // 08.09.2026 (Xray ≥ 26.9) сервер REALITY отвергает приветствие без
    // X25519MLKEM768: «reject outdated/strange Client Hello» — и отдаёт клиенту
    // настоящий сайт. Клиент видит подмену: Xray — «REALITY: received real
    // certificate», sing-box — «reality verification failed». Эта строка значит,
    // что приветствие ДОШЛО до сервера (ТСПУ так не делает: он глушит, а не
    // подставляет сайт), — такой ноде полный Chrome с ML-KEM, остальным лёгкое.
    public static bool PqRefused(string coreLine) =>
        coreLine.Contains("REALITY: received real certificate", StringComparison.Ordinal) ||
        coreLine.Contains("reality verification failed", StringComparison.OrdinalIgnoreCase);

    public static string PqKey(Model.Node n) => $"{n.Addr}:{n.Port}";

    // Меняет отпечатки на месте; возвращает замены «тег: был → стал» для журнала.
    public static List<string> Apply(JsonArray outbounds, bool allowHeavy)
    {
        var done = new List<string>();
        foreach (var node in outbounds)
        {
            if (node is not JsonObject o || o["tls"] is not JsonObject tls) continue;
            if (tls["enabled"]?.GetValue<bool>() != true) continue;
            if (tls["utls"] is not JsonObject utls || utls["enabled"]?.GetValue<bool>() != true) continue;
            var fp = (utls["fingerprint"]?.GetValue<string>() ?? "").ToLowerInvariant();
            var reality = tls["reality"] is JsonObject r && r["enabled"]?.GetValue<bool>() == true;
            if (!Heavy(fp, reality)) continue;
            if (allowHeavy && fp is "chrome" or "firefox") continue;
            utls["fingerprint"] = Light;
            done.Add($"{o["tag"]?.GetValue<string>() ?? "?"}: {(fp.Length > 0 ? fp : "по умолчанию")} → {Light}");
        }
        return done;
    }
}
