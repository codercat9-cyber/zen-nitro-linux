using System.Text.RegularExpressions;

namespace ZenNitro.Core.Engines;

// Шум ядер, который НЕ ошибка — порт Android 3.9.5 CoreNoise.kt.
// sing-box и Xray пишут ERROR/Warning на штатное закрытие сокетов приложениями
// или смену сети. Такие строки в журнале — серые (LogKind.Core), не попадают
// в счётчик «Ошибки», в CoreTrail и в CoreAutopsy.
public static class CoreNoise
{
    private static readonly Regex BenignRe = new(
        @"endpoint not connected|failed to handle UDP input|use of closed network connection|" +
        @"context canceled|Connection closed immediately|deprecated|report handshake success|" +
        @"software caused connection abort|missing default interface",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static bool IsBenign(string? s) => !string.IsNullOrEmpty(s) && BenignRe.IsMatch(s);
}
