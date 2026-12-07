using System.Text;
using ZenNitro.Core.Engines;
using ZenNitro.Core.Net;
using ZenNitro.Core.Neuro;

namespace ZenNitro.Core;

// Терминал «zen>» — команды Android 3.9.5 + Windows (audit, brain, phone, unblock).
public static class Terminal
{
    public static readonly string[] Quick = { "status", "audit", "helpzen", "ping", "diag", "net", "wl", "proxy", "brain", "shaper", "get", "tail" };

    public static string Fmt(long bps) =>
        bps >= 1048576 ? $"{bps / 1048576.0:0.0} МБ/с" : bps >= 1024 ? $"{bps / 1024.0:0} КБ/с" : $"{bps} Б/с";

    public static async Task<string> Run(string line)
    {
        var t = Tunnel.I;
        var parts = line.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0) return "";
        var cmd = parts[0].ToLowerInvariant();
        var arg = parts.Length > 1 ? string.Join(' ', parts.Skip(1)) : "";
        var sb = new StringBuilder();
        switch (cmd)
        {
            case "help":
                return "status audit leaks connect disconnect reconnect unblock nodes [текст] wl use #N|имя ping diag net dns subs cores proxy [show] phone [auto|ip [port] [pass]] themes get set <ключ> <значение> warp [on|off] neuro [on|off|reset] brain [on|off|reset] shaper [auto|advise|off|now|forget] tail [N] ver clear helpzen [команда]";
            case "helpzen":
                return arg.Length > 0 ? HelpZen(arg) : string.Join("\n", Quick.Select(HelpZen));
            case "status":
                sb.AppendLine($"состояние: {t.State}{(t.Stage.Length > 0 ? " · " + t.Stage : "")}");
                sb.AppendLine($"режим: {t.ModeText()} · ядро: {(t.S.Engine == 2 ? "sing-box (через телефон)" : t.S.Engine == 1 ? "AWG" : t.ActiveViaXray ? "Xray → sing-box" : "sing-box")}");
                if (t.S.Engine == 2) sb.AppendLine($"телефон: {t.S.PhoneHost}:{t.S.PhonePort} (логин {t.S.PhoneUser})");
                if (t.Active != null) sb.AppendLine($"нода: [{t.Active.Badge()}] {t.Active.Name} · {t.Active.Addr}:{t.Active.Port}");
                if (t.ActiveAwg != null) sb.AppendLine($"AWG: {t.ActiveAwg.Display()}");
                sb.AppendLine($"пинг: {(t.Ping > 0 ? t.Ping + " мс" : "—")} · ↓ {Fmt(t.Down)} · ↑ {Fmt(t.Up)}");
                if (t.ExitIp.Length > 0) sb.AppendLine($"выход: {t.ExitPlace} · {t.ExitIp}");
                sb.Append($"сеть: {Physical.Describe()}{(t.Blocked ? " · WFP БЛОК ДЕРЖИТ (unblock)" : "")}");
                return sb.ToString();
            case "audit":
            {
                var res = await t.AuditAsync();
                var text = string.Join("\n", res.Lines);
                Journal.Parse(text);
                return text;
            }
            case "unblock":
                t.ReleaseKillSwitch();
                return t.Blocked ? "блок всё ещё держит" : "WFP-блок снят";
            case "connect": await t.ConnectAsync(); return "подключаю…";
            case "disconnect": await t.DisconnectAsync(); return "отключено";
            case "reconnect": _ = t.ReconnectAsync("команда терминала"); return "переподнимаю…";
            case "phone":
            {
                if (parts.Length == 1)
                    return $"телефон: {t.S.PhoneHost}:{t.S.PhonePort} · логин {t.S.PhoneUser} · пароль {(t.S.PhonePass.Length > 0 ? "задан" : "пусто")} · активен: {(t.S.Engine == 2 ? "да" : "нет")}";
                if (parts[1].Equals("auto", StringComparison.OrdinalIgnoreCase))
                {
                    var gw = Physical.FindPhoneGateway();
                    if (gw == null) return "шлюз USB-модема не найден";
                    t.S.PhoneHost = gw; t.S.Save();
                    return $"найден шлюз телефона: {gw}:{t.S.PhonePort}";
                }
                t.S.PhoneHost = parts[1];
                if (parts.Length >= 3 && int.TryParse(parts[2], out var pp) && pp > 0) t.S.PhonePort = pp;
                if (parts.Length >= 4) t.S.PhonePass = parts[3];
                t.S.Engine = 2; t.S.Save();
                return $"режим «через телефон»: {t.S.PhoneHost}:{t.S.PhonePort} (connect для запуска)";
            }
            case "nodes":
            {
                var i = 0;
                foreach (var n in t.Visible)
                {
                    i++;
                    if (arg.Length > 0 && !n.Name.Contains(arg, StringComparison.OrdinalIgnoreCase) && !n.Badge().Contains(arg, StringComparison.OrdinalIgnoreCase)) continue;
                    sb.AppendLine($"#{i} {(n.Key == t.S.SelKey ? "▶" : " ")} {n.Display()}{(n.Gone ? " · нет в свежей выдаче" : "")}");
                }
                return sb.Length > 0 ? sb.ToString().TrimEnd() : "нод нет";
            }
            case "wl":
                return string.Join("\n", t.Visible.Where(n => n.WlCapable()).Select(n => n.Display())) is { Length: > 0 } wl ? wl : "белосписочных нод нет";
            case "use":
            {
                var list = t.Visible.ToList();
                var n = arg.StartsWith('#') && int.TryParse(arg[1..], out var idx) && idx >= 1 && idx <= list.Count ? list[idx - 1]
                    : list.FirstOrDefault(x => x.Name.Contains(arg, StringComparison.OrdinalIgnoreCase));
                if (n == null) return "нода не найдена";
                t.Select(n);
                return $"выбрана: {n.Display()}";
            }
            case "ping": await t.PingAllAsync(); return "перемерил — смотри список";
            case "diag":
            case "flow":
            {
                var n = t.Active ?? t.Selected;
                if (n == null) return "нода не выбрана";
                var (lines, verdict) = await Probe.Line(n);
                return string.Join("\n", lines) + "\n➜ " + verdict;
            }
            case "net":
            {
                var nc = await NetCheck.CheckAsync(2500);
                return $"{Physical.Describe()} · {(nc.Alive ? "сеть жива" : "НЕТ СЕТИ")}\nадаптеры: {NetCheck.NetsLine()}\nпробы: {nc.Line()}";
            }
            case "dns":
                sb.AppendLine($"в туннеле: {t.S.DohUrl()} · мимо: {t.S.DirectDohUrl()} · fakeip={(t.S.FakeIp ? "on" : "off")} · кеш: {Resolver.CacheCount}");
                foreach (var s in DnsChoice.List.Take(8))
                {
                    var ms = await Resolver.ProbeAsync(s.Url);
                    sb.AppendLine($"{s.Name,-22} {(ms > 0 ? ms + " мс" : "молчит")}");
                }
                return sb.ToString().TrimEnd();
            case "leaks": return string.Join("\n", await t.LeaksAsync());
            case "subs": await t.RefreshSubsAsync(); return $"нод: {t.Nodes.Count}";
            case "cores": return $"sing-box {t.Box.Version()} · Xray {t.Xray.Version()} · AWG {AwgEngine.Build} · zapret2 v1.0.8";
            case "ver": return $"ZEN NITRO {Subscriptions.Version} ({Subscriptions.Os}) · .NET {Environment.Version}";
            case "proxy":
                return $"SOCKS5+HTTP 127.0.0.1:{Settings.ProxyPort} · режим {t.S.TunnelMode}" +
                       (arg == "show" ? $" · логин {t.S.LocalUser} · пароль {t.S.LocalPass}" : t.S.LocalAuth ? " · с паролем (proxy show)" : " · без пароля");
            case "themes": return "neon forest lavender ocean peach sakura moss graphite";
            case "warp":
                if (arg is "on" or "off")
                    return await t.ToggleWarpAsync(arg == "on") ? $"WARP для ИИ {(arg == "on" ? "включён" : "выключен")}" : "WARP не зарегистрировался — tail";
                return t.WarpAcc is { Valid: true } w
                    ? $"WARP: {w.V4} · {w.EndpointIp}:{w.EndpointPort} · ИИ {(t.S.WarpAi ? "да" : "нет")} · весь {(t.S.WarpAll ? "да" : "нет")} · сейчас {(t.WarpLive ? "работает (warp=on)" : t.WarpOn ? "включён, не подтверждён" : "не используется")}"
                    : "WARP ещё не регистрировался — warp on (аккаунт создастся сам)";
            case "neuro":
                if (arg == "reset") { t.Neuro.Reset(); return "нейросеть начинает учиться заново"; }
                if (arg is "on" or "off") { t.S.NeuroOn = arg == "on"; t.S.Save(); return $"ZEN NEURO {(t.S.NeuroOn ? "на линии" : "выключена")}"; }
                return $"ZEN NEURO {(t.S.NeuroOn ? "на линии" : "выключена")} · {t.Neuro.Stats()}" +
                       (t.Neuro.LastThought.Length > 0 ? $"\nпоследнее: {t.Neuro.LastThought}" : "");
            case "shaper" or "шейпер":
                if (arg is "auto" or "advise" or "off") { t.S.ShaperMode = arg; t.S.Save(); return $"шейпер: {ShaperWord(arg)} (вступит при следующем подъёме)"; }
                if (arg == "forget") { Shaper.Forget(); return "шейпер забыл весь опыт — учится заново"; }
                if (arg == "now") return await t.ReshapeNowAsync();
                {
                    var lines = new List<string> { $"шейпер: {ShaperWord(t.S.ShaperMode)}" + (Shaper.Current is { } lv ? $" · сейчас: {lv.Shape.Text(lv.Space)}" : "") };
                    lines.AddRange(Shaper.Summary());
                    if (lines.Count == 1) lines.Add("опыта пока нет — набирается с каждым подключением");
                    return string.Join("\n", lines);
                }
            case "brain":
                if (arg == "reset") { t.Brain.Forget(); return "мозг сторожа забыл старый опыт"; }
                if (arg is "on" or "off") { t.S.SmartWatch = arg == "on"; t.S.Save(); return $"WatchBrain {(t.S.SmartWatch ? "включён" : "выключен")}"; }
                return string.Join("\n", t.Brain.Summary(t.S.SmartWatch));
            case "get":
                return $"mux={t.S.MuxOn} frag={t.S.FragOn} quic={t.S.BlockQuic} antiml={t.S.AntiMl} reroll={t.S.Reroll} adblock={t.S.AdBlock} fakeip={t.S.FakeIp} autopsy={t.S.AutopsyOn} brain={t.S.SmartWatch} shaper={t.S.ShaperMode} autoswitch={t.S.AutoSwitchNode} killswitch={t.S.KillSwitch} armor={t.S.Armor} auth={t.S.LocalAuth} sysproxy={t.S.SystemProxy} compat3067={t.S.Compat3067} fp={t.S.TlsFpChoice} stack={t.S.TunStack} mode={t.S.TunnelMode} theme={t.S.ThemeId} dpi={t.S.DpiOn}:{t.S.DpiStrat} geo={t.S.Geo}";
            case "set": return Set(parts.Skip(1).ToArray());
            case "tail": return string.Join("\n", Journal.Tail(int.TryParse(arg, out var tn) ? tn : 30));
            case "clear": return "\f";
            default: return $"не знаю «{cmd}» — help";
        }
    }

    private static string Set(string[] a)
    {
        if (a.Length < 2) return "set <ключ> <значение>";
        var s = Tunnel.I.S;
        bool On(string v) => v is "on" or "1" or "true" or "да";
        switch (a[0])
        {
            case "mux": s.MuxOn = On(a[1]); break;
            case "frag": s.FragOn = On(a[1]); break;
            case "quic": s.BlockQuic = On(a[1]); break;
            case "antiml": s.AntiMl = On(a[1]); break;
            case "reroll": s.Reroll = On(a[1]); break;
            case "adblock": s.AdBlock = On(a[1]); break;
            case "fakeip": s.FakeIp = On(a[1]); break;
            case "autopsy": s.AutopsyOn = On(a[1]); CoreAutopsy.Enabled = s.AutopsyOn; break;
            case "brain": s.SmartWatch = On(a[1]); break;
            case "shaper": s.ShaperMode = a[1] is "auto" or "advise" or "off" ? a[1] : s.ShaperMode; break;
            case "autoswitch": s.AutoSwitchNode = On(a[1]); break;
            case "killswitch": s.KillSwitch = On(a[1]); break;
            case "armor": s.Armor = On(a[1]); break;
            case "auth": s.LocalAuth = On(a[1]); break;
            case "sysproxy": s.SystemProxy = On(a[1]); break;
            case "compat3067": s.Compat3067 = On(a[1]); break;
            case "geo": s.Geo = On(a[1]); break;
            case "fp": s.TlsFpChoice = a[1]; break;
            case "stack": s.TunStack = a[1]; break;
            case "mode": s.TunnelMode = a[1] is "tun" or "tun+proxy" or "proxy" ? a[1] : s.TunnelMode; break;
            case "theme": s.ThemeId = a[1]; break;
            default: return $"нет ключа «{a[0]}»";
        }
        s.Save();
        return $"{a[0]} = {a[1]} (вступит при следующем подъёме)";
    }

    private static string ShaperWord(string m) => m switch { "auto" => "подбирает сам", "advise" => "только советует", _ => "выключен" };

    private static string HelpZen(string c) => c switch
    {
        "status" => "status — что сейчас: подключено ли, через какую ноду/телефон и ядро, пинг, скорость, где вы вышли в интернет.",
        "audit" => "audit — самопроверка на утечки: стук без пароля в локальные порты и Clash API, проверка route.final, fail-closed, IPv6, sniff, порядка правил и DNS.",
        "helpzen" => "helpzen [команда] — подробно и простыми словами про любую команду.",
        "ping" => "ping — заново измерить задержку до всех серверов мимо туннеля.",
        "diag" => "diag — проверка линии до ноды по шагам: адрес, TCP/UDP, TLS с именем ноды, контрольный сайт.",
        "net" => "net — параллельная проверка всех физических адаптеров (NetCheck) на ya.ru и vk.com.",
        "wl" => "wl — ноды, годные для белых списков.",
        "proxy" => "proxy [show] — локальный SOCKS5/HTTP-прокси: адрес, порт, логин и пароль.",
        "brain" => "brain [on|off|reset] — статистика и управление мозгом сторожа (WatchBrain, Thompson sampling).",
        "shaper" => "shaper [auto|advise|off|now|forget] — шейпер формы пакетов: ансамбль нейросетей подбирает нарезку приветствия, задержки, переброс соединения, mux/xmux и прыжки портов под твою сеть и время суток; на заморозке канала пересобирает пакеты на лету (нода и отпечаток прежние). auto — подбирает сам, advise — только советует в журнал, off — твои настройки как есть, now — пересобрать пакеты сейчас, forget — забыть опыт.",
        "get" => "get — все текущие переключатели одной строкой.",
        "tail" => "tail [N] — последние N строк журнала.",
        _ => $"{c} — см. help"
    };
}
