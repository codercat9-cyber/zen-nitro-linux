using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace ZenNitro.Core.Net;

// ЖИВА ЛИ СЕТЬ — НЕСКОЛЬКИМИ ФИЗИЧЕСКИМИ АДАПТЕРАМИ СРАЗУ (порт NetCheck.kt).
//
// Прежде чем объявлять «нет сети», стучимся параллельно через КАЖДЫЙ физический
// сетевой адаптер (IP_UNICAST_IF) на ya.ru:443 и vk.com:443 (с DoH и запасными
// IP без DNS, на случай белых списков). Если дефолтный интерфейс молчал, а
// другой (напр. Wi-Fi или USB-модем) ответил SYN-ACK — переключаем Physical
// на рабочий адаптер.
public static class NetCheck
{
    private static readonly Dictionary<string, string[]> Fallback = new()
    {
        ["ya.ru"] = new[] { "5.255.255.242", "77.88.44.242", "77.88.55.242" },
        ["vk.com"] = new[] { "87.240.132.78", "93.186.225.194" }
    };

    public sealed record Try(string Path, int IfIndex, string Target, bool Ok, long Ms, string Err, string Src)
    {
        public override string ToString() =>
            $"{Path}→{Target} " + (Ok ? $"SYN-ACK {Ms} мс" : $"{Err} {Ms} мс") +
            (Src.Length > 0 ? $" (с {Src})" : "");
    }

    public sealed record Result(bool Alive, bool SwitchedAdapter, string SwitchedTo, List<Try> Tries)
    {
        public string Line() => string.Join(" · ", Tries);
        public string Code() => string.Join(",", Tries.Select(t => $"{t.Path}:{(t.Ok ? "ok" : t.Err)}:{t.Ms}"));
    }

    public static string NetsLine()
    {
        var list = Physical.AllPhysicals();
        if (list.Count == 0) return "нет физических сетей";
        return string.Join(" · ", list.Select(a => $"{a.Name} {a.Ip}"));
    }

    private static async Task<string> IpOfAsync(string host, CancellationToken ct)
    {
        var resolved = await Resolver.ResolveAsync(host, ct);
        return resolved ?? Fallback[host][0];
    }

    private static async Task<Try> KnockAsync(string path, int ifIdx, string ip, string host, int timeoutMs, CancellationToken ct)
    {
        var t0 = Environment.TickCount64;
        try
        {
            using var s = await Physical.ConnectOnAsync(ifIdx, new IPEndPoint(IPAddress.Parse(ip), 443), timeoutMs, ct);
            var src = (s.LocalEndPoint as IPEndPoint)?.Address.ToString() ?? "";
            return new Try(path, ifIdx, host, true, Math.Max(1, Environment.TickCount64 - t0), "", src);
        }
        catch (OperationCanceledException)
        {
            return new Try(path, ifIdx, host, false, Math.Max(1, Environment.TickCount64 - t0), "ETIMEDOUT", "");
        }
        catch (SocketException se)
        {
            return new Try(path, ifIdx, host, false, Math.Max(1, Environment.TickCount64 - t0), se.SocketErrorCode.ToString(), "");
        }
        catch (Exception e)
        {
            return new Try(path, ifIdx, host, false, Math.Max(1, Environment.TickCount64 - t0), e.GetBaseException().GetType().Name, "");
        }
    }

    public static async Task<Result> CheckAsync(int timeoutMs = 2500, CancellationToken ct = default)
    {
        var defIdx = Physical.IfIndex();
        var adapters = Physical.AllPhysicals();
        var paths = new List<(string name, int idx)>();
        if (defIdx > 0)
        {
            var defName = adapters.FirstOrDefault(a => a.Index == defIdx)?.Name ?? $"if#{defIdx}";
            paths.Add(($"default({defName})", defIdx));
        }
        foreach (var a in adapters)
            if (a.Index != defIdx) paths.Add((a.Name, a.Index));
        if (paths.Count == 0)
            return new Result(false, false, "", new List<Try>());

        var yaIp = await IpOfAsync("ya.ru", ct);
        var vkIp = await IpOfAsync("vk.com", ct);
        var targets = new[] { ("ya.ru", yaIp), ("vk.com", vkIp) };

        var bag = new ConcurrentBag<Try>();
        var tasks = paths.SelectMany(p => targets.Select(t => Task.Run(async () =>
            bag.Add(await KnockAsync(p.name, p.idx, t.Item2, t.Item1, timeoutMs, ct)), ct))).ToList();
        await Task.WhenAll(tasks);

        var all = bag.OrderBy(t => !t.Path.StartsWith("default(")).ThenBy(t => t.Path).ThenBy(t => t.Target).ToList();
        var alive = all.Any(t => t.Ok);
        var defaultOk = all.Any(t => t.Ok && t.Path.StartsWith("default("));
        var switched = false;
        var switchedTo = "";
        if (alive && !defaultOk)
        {
            var winner = all.First(t => t.Ok);
            Physical.PreferIfIndex(winner.IfIndex);
            switched = true;
            switchedTo = winner.Path;
        }
        return new Result(alive, switched, switchedTo, all);
    }
}
