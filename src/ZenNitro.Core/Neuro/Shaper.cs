using System.Text.Json;
using System.Text.Json.Nodes;
using ZenNitro.Core.Model;
using ZenNitro.Core.Parsing;

namespace ZenNitro.Core.Neuro;

// ============================================================================
//  ШЕЙПЕР — форма пакетов, которую подбирает маленькая нейросеть.
//  Порт Android core/Shaper.kt (3.9.8, 07.12.2026): та же форма, тот же
//  ансамбль, та же награда — опыт и решения сравнимы между версиями.
//
//  Оператор: «шейпер делай умным как нейросеть — пусть собирает и пересобирает
//  пакеты, а не робота, который знает только три команды». ZEN NEURO решает,
//  КОГДА лечить линию; шейпер — КАКОЙ формой пойдут пакеты.
//
//  ФОРМА: нарезка ClientHello (способ, размер кусков, паузы), tcpUserTimeout
//  (переброс съеденного соединения), mux (TLS без Vision), xmux у XHTTP
//  (как часто менять соединения — против заморозки на 16–20 КБ), прыжки UDP
//  у Hysteria2, отпечаток — только лёгкие и НИКОГДА во время заморозки.
//  Через sing-box ручек меньше: tls.fragment / record_fragment, прыжки UDP,
//  отпечаток (mux sing-box нужен и серверу — не трогаем).
//
//  МОДЕЛЬ: ансамбль из четырёх MLP (35→12→1, своя бутстреп-выборка у каждой),
//  выход — ожидаемая награда формы в этом контексте; разброс мнений — мера
//  незнания (UCB). Кандидаты — эволюция: лучшие формы скрещиваются и мутируют.
//  НАГРАДА: не встала — 0; встала и замёрзла — 0,3 + байты и минуты до
//  заморозки; дожила без заморозки — от 0,7.
//
//  РАМКИ: ноды не трогает; белые списки и группы провайдера не трогает; пока
//  твоё работает — не лезет; 6 промахов подряд — выключается сам.
// ============================================================================
public static class Shaper
{
    // ---------------------------------------------------------------- форма
    public sealed record Shape(string Fp, int Frag, int FLo, int FHi, int DLo, int DHi, int Reroll, bool Mux, int Xmux, int HLo, int HHi)
    {
        public string Key => $"{Fp}|f{Frag}:{FLo}-{FHi}:{DLo}-{DHi}|r{Reroll}|m{(Mux ? 1 : 0)}|x{Xmux}|h{HLo}-{HHi}";

        public string Text(Space? sp = null)
        {
            var p = new List<string>();
            if (sp == null || sp.Frag)
                p.Add(Frag switch
                {
                    0 => "приветствие целым",
                    1 => sp is { FragSize: false } ? "нарезка приветствия (sing-box: по сегментам TCP)" : $"нарезка {FLo}–{FHi} Б, паузы {DLo}–{DHi} мс",
                    _ => sp is { FragSize: false } ? "приветствие по записям TLS (sing-box)" : $"первые пакеты по {FLo}–{FHi} Б, паузы {DLo}–{DHi} мс"
                });
            if (sp == null || sp.Reroll) p.Add(Reroll > 0 ? $"переброс {Reroll / 1000} с" : "без переброса");
            if (sp?.Mux == true && Mux) p.Add("mux");
            if (sp?.Xmux == true) p.Add(XmuxName[Xmux]);
            if (sp?.Hop == true) p.Add($"UDP-поток каждые {HLo}–{HHi} с");
            if (sp == null || sp.Fp) p.Add("отпечаток " + Fp switch { "ios" => "iOS", "user" => "твой", _ => "Chrome 120" });
            return string.Join(", ", p);
        }
    }

    private static readonly string[] XmuxName = { "xmux как собран", "xmux: частая смена соединений", "xmux: редкая смена", "xmux: одно соединение" };

    public static Shape? ShapeOf(string key)
    {
        try
        {
            var g = key.Split('|');
            var f = g[1][1..].Split(':');
            var fl = f[1].Split('-'); var dl = f[2].Split('-'); var hl = g[5][1..].Split('-');
            return new Shape(g[0], int.Parse(f[0]), int.Parse(fl[0]), int.Parse(fl[1]), int.Parse(dl[0]), int.Parse(dl[1]),
                int.Parse(g[2][1..]), g[3] == "m1", int.Parse(g[4][1..]), int.Parse(hl[0]), int.Parse(hl[1]));
        }
        catch { return null; }
    }

    // Что у этой ноды можно крутить. FragSize — размеры кусков и паузы (Xray);
    // у sing-box нарезка без чисел.
    public sealed record Space(string Cls, bool Frag, bool FragSize, bool Reroll, bool Mux, bool Xmux, bool Hop, bool Fp)
    {
        public bool AnyLive => Frag || Reroll || Mux || Xmux || Hop;
        public string Key => string.Join(",", Cls, Frag, FragSize, Reroll, Mux, Xmux, Hop, Fp);
    }

    public static Space? SpaceOf(Node n, bool antiMl, bool userHeavy, bool viaXray)
    {
        if (n.Raw.Length > 0 || n.WlLike() || n.Wl) return null;
        if (n.Type == "Hysteria2") return new Space("udp", false, false, false, false, false, true, false);
        if (n.Quic() || n.Type is "TUIC" or "Shadowsocks" || n.Security == "none" && n.Pbk.Length == 0) return null;
        var tr = n.Transport.ToLowerInvariant();
        var reality = n.Pbk.Length > 0;
        var cls = tr is "xhttp" or "splithttp" ? "xhttp" : reality ? "reality" : "tls";
        var kcp = tr is "kcp" or "mkcp" or "quic";
        if (!viaXray)
            // sing-box: нарезка — только у TLS (у Reality её sing-box не делает), без чисел.
            return new Space(cls, !reality && !kcp && !(antiMl && reality), false, false, false, false, false, !userHeavy);
        var x = !kcp;
        return new Space(cls,
            Frag: x && !(antiMl && reality) && n.Fm.Length == 0,
            FragSize: true,
            Reroll: x,
            Mux: x && cls == "tls" && n.Flow.Length == 0,
            Xmux: x && cls == "xhttp" && !n.Extra.Contains("xmux"),
            Hop: false,
            Fp: !userHeavy);
    }

    public const int RerollMs = 12_000;

    public static Shape Base(string fp, bool fragOn, bool muxOn, bool userHeavy, bool reroll = true) =>
        new(userHeavy ? "user" : fp == "ios" ? "ios" : "light", fragOn ? 1 : 0, 100, 200, 10, 20,
            reroll ? RerollMs : 0, muxOn, 0, 10, 25);

    public static Shape Clamp(Shape s, Space sp, Shape b) => s with
    {
        Fp = sp.Fp && s.Fp != "user" ? s.Fp : b.Fp,
        Frag = sp.Frag ? s.Frag : b.Frag,
        FLo = sp.Frag && sp.FragSize ? s.FLo : b.FLo, FHi = sp.Frag && sp.FragSize ? s.FHi : b.FHi,
        DLo = sp.Frag && sp.FragSize ? s.DLo : b.DLo, DHi = sp.Frag && sp.FragSize ? s.DHi : b.DHi,
        Reroll = sp.Reroll ? s.Reroll : b.Reroll,
        Mux = sp.Mux && s.Mux,
        Xmux = sp.Xmux ? s.Xmux : 0,
        HLo = sp.Hop ? s.HLo : b.HLo, HHi = sp.Hop ? s.HHi : b.HHi
    };

    private static List<Shape> Seeds(Shape b) => new()
    {
        b with { Frag = 1, FLo = 100, FHi = 200, DLo = 10, DHi = 20 },
        b with { Frag = 1, FLo = 1, FHi = 5, DLo = 1, DHi = 3 },
        b with { Frag = 1, FLo = 20, FHi = 60, DLo = 5, DHi = 15 },
        b with { Frag = 1, FLo = 200, FHi = 400, DLo = 20, DHi = 40 },
        b with { Frag = 2, FLo = 50, FHi = 150, DLo = 5, DHi = 20 },
        b with { Frag = 0 },
        b with { Reroll = 8_000 }, b with { Reroll = 20_000 }, b with { Reroll = 0 },
        b with { Mux = !b.Mux },
        b with { Xmux = 1 }, b with { Xmux = 2 }, b with { Xmux = 3 },
        b with { HLo = 5, HHi = 10 }, b with { HLo = 25, HHi = 50 },
        b with { Fp = b.Fp == "ios" ? "light" : "ios" }
    };

    // ---------------------------------------------------------------- эволюция
    private static double Gauss(Random r) => Math.Sqrt(-2 * Math.Log(1 - r.NextDouble())) * Math.Cos(2 * Math.PI * r.NextDouble());
    private static int LnRange(int v, Random r, double s, int lo, int hi) => Math.Clamp((int)(Math.Max(1, v) * Math.Exp(Gauss(r) * s)), lo, hi);

    public static Shape Mutate(Shape p, Space sp, Random r)
    {
        var s = p;
        if (!sp.Frag && !sp.Reroll && !sp.Mux && !sp.Xmux && !sp.Hop && !sp.Fp) return s;
        var changed = false;
        while (!changed)
        {
            if (sp.Frag && r.NextDouble() < 0.5)
            {
                if (r.NextDouble() < 0.25 || !sp.FragSize) s = s with { Frag = r.Next(3) };
                if (sp.FragSize)
                {
                    var lo = LnRange(s.FLo, r, 0.6, 1, 600);
                    var span = LnRange(s.FHi - s.FLo + 1, r, 0.5, 1, 400) - 1;
                    var dl = Math.Clamp((int)(s.DLo + Gauss(r) * 6), 0, 60);
                    var ds = Math.Clamp((int)(s.DHi - s.DLo + Gauss(r) * 5), 0, 40);
                    s = s with { FLo = lo, FHi = lo + span, DLo = dl, DHi = dl + ds };
                }
                changed = true;
            }
            if (sp.Reroll && r.NextDouble() < 0.3)
            {
                s = s with { Reroll = r.NextDouble() < 0.15 ? 0 : Math.Clamp((int)(Math.Max(s.Reroll, 6_000) * Math.Exp(Gauss(r) * 0.35)), 5_000, 30_000) / 500 * 500 };
                changed = true;
            }
            if (sp.Mux && r.NextDouble() < 0.2) { s = s with { Mux = !s.Mux }; changed = true; }
            if (sp.Xmux && r.NextDouble() < 0.35) { s = s with { Xmux = r.Next(4) }; changed = true; }
            if (sp.Hop && r.NextDouble() < 0.7)
            {
                var lo = LnRange(s.HLo, r, 0.5, 3, 90);
                var span = LnRange(s.HHi - s.HLo + 1, r, 0.5, 1, 60) - 1;
                s = s with { HLo = lo, HHi = lo + span }; changed = true;
            }
            if (sp.Fp && r.NextDouble() < 0.15) { s = s with { Fp = s.Fp == "ios" ? "light" : "ios" }; changed = true; }
        }
        return s;
    }

    public static Shape Cross(Shape a, Shape b, Random r)
    {
        var fa = r.Next(2) == 0 ? a : b; var ha = r.Next(2) == 0 ? a : b;
        return new Shape(r.Next(2) == 0 ? a.Fp : b.Fp, r.Next(2) == 0 ? a.Frag : b.Frag, fa.FLo, fa.FHi, fa.DLo, fa.DHi,
            r.Next(2) == 0 ? a.Reroll : b.Reroll, r.Next(2) == 0 ? a.Mux : b.Mux, r.Next(2) == 0 ? a.Xmux : b.Xmux, ha.HLo, ha.HHi);
    }

    // ---------------------------------------------------------------- нейросеть
    private const int CtxN = 16;
    public const int Features = CtxN + 19;
    private static readonly string[] Classes = { "reality", "tls", "xhttp", "udp" };

    // FNV-1a — тот же, что в Android (у string.GetHashCode в .NET своя соль на каждый запуск).
    public static int Bucket(string s, int n)
    {
        uint h = 2166136261;
        foreach (var c in s) { h ^= c; h *= 16777619; }
        return (int)(h % (uint)n);
    }

    public static double[] FeaturesOf(string ctx, Shape s)
    {
        var x = new double[Features];
        var g = ctx.Split('|');
        x[Bucket(g.ElementAtOrDefault(0) ?? "", 8)] = 1;
        var ci = Array.IndexOf(Classes, g.ElementAtOrDefault(1) ?? ""); if (ci >= 0) x[8 + ci] = 1;
        var q = int.TryParse(g.ElementAtOrDefault(2), out var qq) ? Math.Clamp(qq, 0, 3) : 0; x[12 + q] = 1;
        var k = CtxN;
        x[k++] = s.Fp == "ios" ? 1 : 0;
        for (var m = 0; m <= 2; m++) x[k++] = s.Frag == m ? 1 : 0;
        x[k++] = Math.Log(1.0 + s.FLo) / Math.Log(601.0); x[k++] = Math.Log(1.0 + s.FHi) / Math.Log(1001.0);
        x[k++] = s.DLo / 60.0; x[k++] = s.DHi / 100.0;
        x[k++] = s.Reroll > 0 ? 1 : 0; x[k++] = s.Reroll / 30_000.0;
        x[k++] = s.Mux ? 1 : 0;
        for (var m = 0; m <= 3; m++) x[k++] = s.Xmux == m ? 1 : 0;
        x[k++] = s.HLo / 90.0; x[k++] = s.HHi / 150.0;
        x[k++] = s.Fp == "user" ? 1 : 0;
        x[k] = 1;
        return x;
    }

    public sealed record Rec(string Ctx, string Key, double R);

    public sealed class Ensemble
    {
        private readonly Mlp[] _nets;
        public Ensemble(IReadOnlyList<Rec> recs)
        {
            _nets = Enumerable.Range(0, 4).Select(m => new Mlp(Features, 12, 1, 7919 * (m + 1) + recs.Count)).ToArray();
            var data = recs.Select(rc => (s: ShapeOf(rc.Key), rc)).Where(t => t.s != null).Select(t => (x: FeaturesOf(t.rc.Ctx, t.s!), y: t.rc.R)).ToList();
            if (data.Count == 0) return;
            for (var m = 0; m < _nets.Length; m++)
            {
                var r = new Random(104729 * (m + 1) + data.Count);
                var steps = Math.Clamp(data.Count * 25, 1_500, 7_000);
                for (var t = 0; t < steps; t++)
                {
                    var (x, y) = data[r.Next(data.Count)];
                    _nets[m].Train(x, 0, y, 0.12 * (1.0 - 0.7 * t / steps), logistic: true);
                }
            }
        }
        public (double mu, double sd) Score(string ctx, Shape s)
        {
            var x = FeaturesOf(ctx, s);
            var p = _nets.Select(n => Mlp.Sigmoid(n.Forward(x)[0])).ToArray();
            var mu = p.Average();
            return (mu, Math.Sqrt(p.Sum(v => (v - mu) * (v - mu)) / p.Length));
        }
    }

    public static double Dist(Shape s, Shape b)
    {
        var d = 0.0;
        if (s.Frag != b.Frag) d += 0.08;
        d += Math.Abs(Math.Log((1.0 + s.FLo) / (1.0 + b.FLo))) * 0.02 + Math.Abs(s.DLo - b.DLo) * 0.002;
        if ((s.Reroll == 0) != (b.Reroll == 0)) d += 0.05;
        d += Math.Abs(s.Reroll - b.Reroll) / 30_000.0 * 0.05;
        if (s.Mux != b.Mux) d += 0.06;
        if (s.Xmux != b.Xmux) d += 0.04;
        d += Math.Abs(s.HLo - b.HLo) / 90.0 * 0.05;
        if (s.Fp != b.Fp) d += 0.06;
        return d;
    }

    private static double Prior(Shape s, Shape b, Shape? frozen, HashSet<string> seedKeys) =>
        frozen != null ? 0.25 + Math.Min(0.2, Dist(s, frozen)) + (seedKeys.Contains(s.Key) ? 0.05 : 0)
        : s == b ? 0.55 : Math.Clamp(0.47 - Dist(s, b), 0.2, 0.47);

    public sealed record Pick(string Ctx, Shape Shape, Shape Base, string Why, double Mu, double MuBase);

    public static Pick? PickFrom(IReadOnlyList<Rec> recs, string ctx, Space sp, Shape b0, Shape? current, bool lockFp, bool force, Random rnd)
    {
        var b = Clamp(b0, sp, b0);
        var here = recs.Where(r => r.Ctx == ctx).ToList();
        var cls = recs.Where(r => r.Ctx.Split('|').ElementAtOrDefault(1) == sp.Cls).ToList();
        var mean = here.GroupBy(r => r.Key).ToDictionary(g => g.Key, g => (m: g.Average(r => r.R), n: g.Count()));
        var hasBase = mean.TryGetValue(b.Key, out var bm);
        var baseFroze = hasBase && bm.m < 0.5;
        var ens = new Ensemble(cls.TakeLast(300).ToList());
        var w = Math.Min(1.0, cls.Count / 30.0);
        var fixFp = lockFp ? (current ?? b).Fp : null;
        Shape Fix(Shape s) => Clamp(fixFp != null ? s with { Fp = fixFp } : s, sp, b);
        bool Ok(Shape s) { var c = Clamp(s, sp, b); return (fixFp == null || c.Fp == fixFp) && c.Key != current?.Key; }
        var seedKeys = Seeds(b).Select(s => Fix(s).Key).ToHashSet();
        var frozen = force ? current ?? b : null;
        (double ucb, double m) Sc(Shape s, double k)
        {
            var (mu, sd) = ens.Score(ctx, s);
            var m = mean.TryGetValue(s.Key, out var emp) ? Math.Min(0.8, emp.n / 6.0) * emp.m + (1 - Math.Min(0.8, emp.n / 6.0)) * mu : mu;
            var pr = Prior(s, b, frozen, seedKeys);
            return (w * (m + k * sd) + (1 - w) * pr, w * m + (1 - w) * pr);
        }

        var elites = mean.OrderByDescending(e => e.Value.m).Take(6).Select(e => ShapeOf(e.Key)).OfType<Shape>()
            .Concat(cls.GroupBy(r => r.Key).OrderByDescending(g => g.Average(r => r.R)).Take(4).Select(g => ShapeOf(g.Key)).OfType<Shape>())
            .Concat(Seeds(b)).Append(b).Concat(current != null ? new[] { current } : Array.Empty<Shape>())
            .Select(Fix).Distinct().ToList();
        var pool = new List<Shape>(elites);
        for (var i = 0; i < 40; i++) pool.Add(Fix(Mutate(elites[rnd.Next(elites.Count)], sp, rnd)));
        for (var i = 0; i < 12; i++) pool.Add(Fix(Cross(elites[rnd.Next(elites.Count)], elites[rnd.Next(elites.Count)], rnd)));
        for (var i = 0; i < 6; i++) pool.Add(Fix(Mutate(Mutate(b, sp, rnd), sp, rnd)));
        var cands = pool.Distinct().Where(Ok).ToList();
        if (cands.Count == 0) return null;
        var k = force ? 1.0 : 0.6;
        var best = cands.Select(c => (c, sc: Sc(c, k))).MaxBy(t => t.sc.ucb);
        var muBase = Sc(b, 0).m;
        var muBest = best.sc.m;
        if (!force && !baseFroze && !(cls.Count >= 20 && muBest > muBase + 0.12)) return null;
        if (!force && best.c == b) return null;
        var why = (force ? "канал замёрз — пересобираю пакеты"
                  : baseFroze ? $"твоё здесь мёрзло ({bm.m:0.00} за {bm.n} сеанс.)" : "сеть видит форму лучше") +
                  $"; оценка {muBest:0.00} против {muBase:0.00} у твоего · опыт {cls.Count}, кандидатов {cands.Count}";
        return new Pick(ctx, best.c, b, why, muBest, muBase);
    }

    public static double Reward(bool handshake, long bytes, long ms, bool froze)
    {
        if (!handshake) return 0;
        var f = 0.3 + 0.35 * Math.Min(1.0, Math.Sqrt(Math.Max(0L, bytes) / 4_194_304.0)) + 0.35 * Math.Min(1.0, ms / 1_800_000.0);
        return froze ? f : Math.Max(0.7, f);
    }

    // ---------------------------------------------------------------- форма → конфиги
    private static readonly JsonObject?[] XmuxSet =
    {
        null,
        new() { ["maxConcurrency"] = "1-2", ["cMaxReuseTimes"] = "4-8", ["hMaxRequestTimes"] = "8-16", ["hMaxReusableSecs"] = "10-20" },
        new() { ["maxConcurrency"] = "8-16", ["cMaxReuseTimes"] = "32-64", ["hMaxRequestTimes"] = "200-400", ["hMaxReusableSecs"] = "300-600" },
        new() { ["maxConnections"] = 1 }
    };

    // На конфиг Xray (нарезка — finalmask.tcp, как собирает XrayConfig). Кладётся на
    // НЕтронутую копию собранного конфига: xmux 0 — «как собран» (с маскировкой от ИИ).
    public static void ApplyXray(JsonObject root, Shape s, Space sp)
    {
        var proxy = root.A("outbounds")?.OfType<JsonObject>().FirstOrDefault(o => o.S("tag") == "proxy");
        var st = proxy?.O("streamSettings");
        if (proxy == null || st == null) return;
        if (sp.Frag)
        {
            var fm = st.O("finalmask");
            var tcp = fm?.A("tcp");
            if (tcp != null)
                foreach (var f in tcp.OfType<JsonObject>().Where(f => f.S("type") == "fragment").ToList()) tcp.Remove(f);
            if (s.Frag > 0)
            {
                if (fm == null) { fm = new JsonObject(); st["finalmask"] = fm; }
                if (tcp == null) { tcp = new JsonArray(); fm["tcp"] = tcp; }
                tcp.Add(new JsonObject
                {
                    ["type"] = "fragment",
                    ["settings"] = new JsonObject { ["packets"] = s.Frag == 2 ? "1-3" : "tlshello", ["length"] = $"{s.FLo}-{s.FHi}", ["delay"] = $"{s.DLo}-{s.DHi}" }
                });
            }
            else if (tcp is { Count: 0 }) { fm!.Remove("tcp"); if (fm.Count == 0) st.Remove("finalmask"); }
        }
        if (sp.Reroll)
        {
            var so = st.O("sockopt");
            if (so == null) { so = new JsonObject(); st["sockopt"] = so; }
            if (s.Reroll > 0) so["tcpUserTimeout"] = s.Reroll; else so.Remove("tcpUserTimeout");
        }
        if (sp.Mux)
        {
            if (s.Mux) proxy["mux"] = new JsonObject { ["enabled"] = true, ["concurrency"] = 8, ["xudpConcurrency"] = 8, ["xudpProxyUDP443"] = "reject" };
            else proxy.Remove("mux");
        }
        if (sp.Xmux && st.O("xhttpSettings") is { } x && s.Xmux > 0) x["xmux"] = XmuxSet[s.Xmux]!.DeepClone();
        if (sp.Hop)
            foreach (var m in st.O("finalmask")?.A("udp")?.OfType<JsonObject>() ?? Enumerable.Empty<JsonObject>())
                if (m.S("type") == "udphop" && m.O("settings") is { } hs) hs["interval"] = $"{s.HLo}-{s.HHi}";
    }

    // На конфиг sing-box (выход proxy — сама нода, без Xray).
    public static void ApplyBox(JsonObject root, Shape s, Space sp)
    {
        var o = root.A("outbounds")?.OfType<JsonObject>().FirstOrDefault(x => x.S("tag") == "proxy");
        if (o == null) return;
        if (sp.Frag && o.O("tls") is { } tls)
        {
            tls.Remove("fragment"); tls.Remove("record_fragment");
            if (s.Frag == 1) tls["fragment"] = true;
            else if (s.Frag == 2) tls["record_fragment"] = true;
        }
        if (sp.Hop && o.S("type") == "hysteria2")
        {
            o["hop_interval"] = $"{s.HLo}s";
            o["hop_interval_max"] = $"{Math.Max(s.HLo, s.HHi)}s";
        }
    }

    public static string FpForCore(Shape s, string userFp) => s.Fp switch { "ios" => "ios", "light" => "edge", _ => userFp };

    public static string Context(string carrier, string cls, int hour) => $"{carrier}|{cls}|{hour / 6}";

    // ---------------------------------------------------------------- опыт и сеансы
    public sealed class Store
    {
        public List<string[]> Log { get; set; } = new();
        public int Saves { get; set; }
        public int Misses { get; set; }
    }

    private static readonly object Gate = new();
    private static Store? _store;
    public static string File => Path.Combine(Paths.Data, "shaper.json");

    private static Store S
    {
        get
        {
            if (_store != null) return _store;
            try { if (System.IO.File.Exists(File)) _store = JsonSerializer.Deserialize<Store>(System.IO.File.ReadAllText(File)); } catch { }
            return _store ??= new Store();
        }
    }

    private static void Save()
    {
        try
        {
            Directory.CreateDirectory(Paths.Data);
            var tmp = File + ".tmp";
            System.IO.File.WriteAllText(tmp, JsonSerializer.Serialize(S));
            System.IO.File.Move(tmp, File, true);
        }
        catch { }
    }

    public static List<Rec> Load()
    {
        lock (Gate)
            return S.Log.Where(a => a.Length >= 3).Select(a => new Rec(a[0], a[1],
                double.TryParse(a[2], System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var r) ? r : 0)).ToList();
    }

    public static int Saves { get { lock (Gate) return S.Saves; } }
    public static int Misses { get { lock (Gate) return S.Misses; } }

    // Живая форма текущего подключения.
    public sealed record Live(string Ctx, Shape Shape, Space Space, Shape Base);
    public static volatile Live? Current;

    private sealed record Pend(string Ctx, string Key, bool By, long T0, long B0, bool Hs);
    private static Pend? _pend;

    private static long Now => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

    public static string? Begin(Live lv, bool byShaper, long bytes, bool handshook = false)
    {
        var said = End(bytes);
        lock (Gate) { _pend = new Pend(lv.Ctx, lv.Shape.Key, byShaper, Now, bytes, handshook); Current = lv; }
        return said;
    }

    public static string? Handshake(bool ok, long bytes)
    {
        Pend? pd;
        lock (Gate)
        {
            pd = _pend;
            if (pd == null || pd.Hs) return null;
            if (ok) { _pend = pd with { Hs = true, T0 = Now, B0 = bytes }; return null; }
            _pend = null;
        }
        return Settle(pd, 0);
    }

    public static (double r, string? say)? Freeze(long bytes)
    {
        Pend? pd;
        lock (Gate) { pd = _pend; if (pd == null || !pd.Hs) return null; _pend = null; }
        var r = Reward(true, bytes - pd.B0, Now - pd.T0, froze: true);
        return (r, Settle(pd, r));
    }

    public static string? End(long bytes)
    {
        Pend? pd;
        lock (Gate) { pd = _pend; _pend = null; Current = null; }
        if (pd == null || !pd.Hs) return null;
        var ms = Now - pd.T0; var b = bytes - pd.B0;
        if (ms < 20_000 && b < 65_536) return null;
        return Settle(pd, Reward(true, b, ms, froze: false));
    }

    // mode — Settings.ShaperMode; при стоп-кране шейпер сам ставит «off» через off().
    public static Func<string> Mode = () => "auto";
    public static Action Off = () => { };

    private static string? Settle(Pend pd, double r)
    {
        lock (Gate)
        {
            S.Log.Add(new[] { pd.Ctx, pd.Key, r.ToString("0.###", System.Globalization.CultureInfo.InvariantCulture) });
            if (S.Log.Count > 400) S.Log.RemoveRange(0, S.Log.Count - 400);
            string? said = null;
            if (pd.By)
            {
                S.Misses = r >= 0.45 ? 0 : S.Misses + 1;
                if (S.Misses >= 6) { S.Misses = 0; said = "🧬 Шейпер выключился сам: 6 его форм подряд не помогли — вернул твои настройки"; }
            }
            Save();
            if (said != null) Off();
            return said;
        }
    }

    private static long _reshapedAt;

    public sealed record Reshaped(Shape Shape, List<string> Say);

    // Канал замёрз: награда форме, новая (отпечаток прежний). Конфиг кладёт вызывающий.
    // froze: false — пересборка по просьбе человека: прошлая форма не замёрзла,
    // её сеанс закрывается как обычный.
    public static Reshaped? Reshape(long bytes, Random? rnd = null, bool froze = true)
    {
        var lv = Current;
        if (lv == null) return null;
        var say = new List<string>();
        var fr = froze ? Freeze(bytes) : null;
        if (fr?.say is { } s0) say.Add(s0);
        var pick = Mode() == "auto" ? PickFrom(Load(), lv.Ctx, lv.Space, lv.Base, lv.Shape, lockFp: true, force: true, rnd ?? new Random()) : null;
        if (pick == null) { foreach (var x in say) Journal.Parse(x); return null; }
        if (Begin(lv with { Shape = pick.Shape }, true, bytes, handshook: true) is { } ended) say.Add(ended);
        if (froze) Interlocked.Exchange(ref _reshapedAt, Now);
        say.Add($"🧬 Шейпер пересобирает пакеты{(froze ? "" : " по твоей просьбе")}: {pick.Shape.Text(lv.Space)}" +
                (fr is { } f ? $" · прошлая форма прожила на {f.r:0.00}" : "") +
                $" — {pick.Why}. Нода та же, отпечаток тот же");
        return new Reshaped(pick.Shape, say);
    }

    public static string? Recovered()
    {
        var t = Interlocked.Exchange(ref _reshapedAt, 0);
        if (t == 0 || Now - t > 150_000) return null;
        int n;
        lock (Gate) { S.Saves++; n = S.Saves; Save(); }
        return $"🧬 Новая форма вернула канал за {(Now - t) / 1000} с — шейпер спас канал (всего {n})";
    }

    public static void Forget()
    {
        lock (Gate) { S.Log.Clear(); S.Misses = 0; _pend = null; Save(); }
    }

    public static List<string> Summary()
    {
        var recs = Load();
        var out_ = new List<string>();
        if (recs.Count == 0) return out_;
        out_.Add($"опыт: {recs.Count} сеанс(ов) · спасений канала на лету: {Saves}");
        foreach (var g in recs.GroupBy(r => r.Ctx))
        {
            var p = g.Key.Split('|');
            var h = int.TryParse(p.ElementAtOrDefault(2), out var hh) ? hh : 0;
            out_.Add($"{p[0]} · {p.ElementAtOrDefault(1)} · {h * 6}–{h * 6 + 6} ч ({g.Count()}):");
            foreach (var k in g.GroupBy(r => r.Key).Select(x => (k: x.Key, m: x.Average(r => r.R), n: x.Count())).OrderByDescending(x => x.m).Take(3))
                out_.Add($"   {k.m:0.00} ×{k.n}  " + (ShapeOf(k.k)?.Text() ?? k.k));
        }
        return out_;
    }
}
