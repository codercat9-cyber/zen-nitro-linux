using System.Net.NetworkInformation;
using System.Net.Sockets;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Controls.Shapes;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using ZenNitro.Core;
using ZenNitro.Core.Engines;
using ZenNitro.Core.Net;
using ZenNitro.Core.Parsing;
using Shaper = ZenNitro.Core.Neuro.Shaper;

namespace ZenNitro.Desktop;

// Вкладка «Настройки» — те же плитки и тексты, что в Windows-версии; где система
// другая (nftables вместо WFP, NFQUEUE вместо WinDivert, autostart-файл вместо
// Планировщика), подписи честно говорят про Linux.
public partial class MainWindow
{
    private Settings S => T.S;

    private void Save(bool reconnect = false, string why = "настройки")
    {
        S.Save();
        if (reconnect && T.On) _ = T.ReconnectAsync(why);
        RefreshHome();
    }

    private void BuildSettings()
    {
        var host = SettingsHost;
        while (host.Children.Count > 1) host.Children.RemoveAt(1);
        void G(string t) => host.Children.Add(Ui.Group(t));
        void C(string id, string glyph, string title, string sub, Func<Control> body, bool open = false) => host.Children.Add(Ui.Card(id, glyph, title, sub, body, open));

        G("ЯДРО");
        C("engine", "", "Ядро туннеля", S.Engine == 2 ? $"Через телефон ({S.PhoneHost}:{S.PhonePort})" : S.Engine == 1 ? "Amnezia (AWG)" : "sing-box + Xray", EngineBody, true);
        C("linux", "", "Права Linux", LinuxRoot.Installed ? (LinuxRoot.CoresCapped ? "настроены · ядра с CAP_NET_ADMIN" : "помощник есть, ядер нет") : "не настроены — нужна разовая настройка", LinuxBody, !LinuxRoot.Installed);
        C("neuro", "", "ZEN NEURO · нейросеть на линии", S.NeuroOn ? $"на линии · доверие сети {T.Neuro.Confidence:P0}" : "выключена", NeuroBody);
        G("СЕРВЕРЫ");
        C("servers", "", "Выбор сервера", $"{T.Visible.Count(n => !n.Gone)} нод", ServersBody);
        C("subs", "", "Подписки и конфиги", $"{S.Subs.Count} подписок · {S.ManualLinks.Count} своих ссылок", SubsBody);
        G("ОБХОД БЛОКИРОВОК");
        C("mode", "", "Режим работы", T.ModeText(), ModeBody);
        C("dpi", "", "Стратегия обхода DPI", "zapret2 · " + ZapretEngine.Presets[Math.Clamp(S.DpiStrat, 0, 5)].Name, DpiBody);
        C("armor", "", "Броня от детекта", S.Armor ? "включена" : "выключена", ArmorBody);
        C("addlink", "", "Добавить сервер ссылкой", "vless:// hysteria2:// trojan:// ss:// tuic:// vmess://", AddLinkBody);
        C("hy2", "", "Разгон Hysteria2", S.HyBoost ? $"Brutal {S.HyDown}/{S.HyUp} Мбит/с" : "BBR", Hy2Body);
        G("WARP · CLOUDFLARE");
        C("warp", "", "WARP", T.WarpOn ? (T.WarpLive ? "работает на выходе ✓" : "включён") : T.WarpAcc is { Valid: true } ? "готов, выключен" : "включается одной кнопкой", WarpBody);
        G("БЕЛЫЕ СПИСКИ");
        C("wl", "", "Аварийные серверы", $"{S.WlLinks.Count} ссылок", WlBody);
        C("front", "", "Обход белых списков", S.WlMode ? "прикрытие: " + S.WlDomain : "выключен", FrontBody);
        G("СЕТЬ");
        C("tunmode", "", "Режим туннеля", S.TunnelMode switch { "proxy" => "Только прокси", "tun+proxy" => "TUN + прокси", _ => "Только TUN" }, TunModeBody);
        C("lan", "", "Раздача в локальную сеть", S.LanProxy ? "включена" : "выключена", LanBody);
        C("dns", "", "Резолвер DNS", DnsName(), DnsBody);
        C("dnscache", "", "DNS-кеш", $"{Resolver.CacheCount} записей", DnsCacheBody);
        G("ЗАЩИТА");
        C("protect", "", "Защита и роутинг", S.Geo ? "РУ мимо туннеля" : "весь трафик в туннель", ProtectBody);
        C("ks", "", "Kill switch", S.KillSwitch ? "рвёт трафик при падении" : "выключен", KillBody);
        G("СОЕДИНЕНИЕ");
        C("conn", "", "Соединение · VLESS / Reality", $"отпечаток {S.TlsFpChoice} · стек {S.TunStack}", ConnBody);
        G("ПРИЛОЖЕНИЕ");
        C("look", "", "Внешний вид", Skin.Current.Name, LookBody);
        C("autostart", "", "Запуск и трей", S.Autostart ? "автозапуск включён" : "вручную", AutostartBody);
        C("upd", "", "Обновления", "ZEN NITRO " + Subscriptions.Version, UpdBody);
        C("cores", "", "Ядра", "sing-box · Xray · AWG · zapret2", CoresBody);
    }

    private string DnsName() => S.DnsProv switch
    {
        DnsChoice.System => "системный (провайдер)",
        DnsChoice.Custom => S.DnsCustom,
        DnsChoice.Auto => "авто (от подписки)" + (S.AutoDns.Length > 0 ? ": " + S.AutoDns : ""),
        _ => DnsChoice.List[Math.Clamp(S.DnsProv, 0, DnsChoice.List.Count - 1)].Name
    };

    // ------------------------------------------------------------ права Linux
    private Control LinuxBody() => Ui.Stack(
        Ui.Hint(LinuxRoot.Installed
            ? $"Помощник: {Paths.LinuxHelper}\nЯдра с CAP_NET_ADMIN: {(LinuxRoot.CoresCapped ? Paths.LinuxLibexec : "нет")}\nKill switch: nftables (таблица inet zen_nitro), щит: nfqws2 через NFQUEUE 210."
            : "TUN, kill switch, маршруты AWG и щит zapret2 требуют root. Разовая настройка через pkexec — дальше без пароля."),
        Ui.Row(Ui.Btn(LinuxRoot.Installed ? "ОБНОВИТЬ ПРАВА И ЯДРА" : "НАСТРОИТЬ ПРАВА", () => ShowSetup(first: false))));

    // ------------------------------------------------------------ ядро
    private Control EngineBody()
    {
        var sp = new StackPanel();
        sp.Children.Add(Ui.Choice("", new[] { ("0", "sing-box + Xray"), ("1", "Amnezia (AWG)"), ("2", "Через телефон") }, S.Engine.ToString(), v => { S.Engine = int.Parse(v); Save(true, "смена ядра"); BuildSettings(); }));
        sp.Children.Add(Ui.Hint(S.Engine == 0
            ? "sing-box 1.14: VLESS Reality/Vision/gRPC/WS, Hysteria2, TUIC, Trojan, Shadowsocks, VMess.\nXray 26.11: XHTTP, mKCP, VLESS Encryption, Finalmask, группы провайдера с балансировщиком."
            : S.Engine == 1
            ? "amneziawg-go v3.1: WireGuard, AWG 1.0 / 1.5 / 2.0 / 3. Интерфейс zenawg0 в пространстве пользователя, адреса, маршруты (таблица 51820) и DNS — через помощник."
            : "Туннель через телефон по USB-модему или Wi-Fi: ПК поднимает свой TUN и гонит весь трафик и DNS в прокси Zen Nitro на телефоне (Раздача на компьютер, порт 2080 с паролем)."));
        if (S.Engine == 2)
        {
            var host = Ui.Field("IP телефона (например 192.168.42.129)", S.PhoneHost);
            var port = Ui.Field("Порт (по умолчанию 2080)", S.PhonePort.ToString());
            var user = Ui.Field("Логин (по умолчанию zen)", S.PhoneUser);
            var pass = Ui.Field("Пароль из Zen на телефоне", S.PhonePass);
            host.LostFocus += (_, _) => { S.PhoneHost = host.Val().Trim(); Save(); };
            port.LostFocus += (_, _) => { if (int.TryParse(port.Val().Trim(), out var p) && p > 0) { S.PhonePort = p; Save(); } };
            user.LostFocus += (_, _) => { S.PhoneUser = user.Val().Trim(); Save(); };
            pass.LostFocus += (_, _) => { S.PhonePass = pass.Val().Trim(); Save(); };
            sp.Children.Add(Ui.Text("IP телефона", 12, "Gray")); sp.Children.Add(host);
            sp.Children.Add(Ui.Text("Порт", 12, "Gray")); sp.Children.Add(port);
            sp.Children.Add(Ui.Text("Логин", 12, "Gray")); sp.Children.Add(user);
            sp.Children.Add(Ui.Text("Пароль", 12, "Gray")); sp.Children.Add(pass);
            sp.Children.Add(Ui.Row(Ui.Btn("НАЙТИ ТЕЛЕФОН (USB)", () =>
            {
                var gw = Physical.FindPhoneGateway();
                if (gw == null) { Toast("USB-модем / шлюз телефона не найден"); return; }
                S.PhoneHost = gw; host.Text = gw; Save();
                Toast("Найден адрес телефона: " + gw);
            }, ghost: true)));
        }
        if (S.Engine == 1)
        {
            for (var i = 0; i < T.Awg.Count; i++)
            {
                var p = T.Awg[i]; var idx = i;
                var row = new DockPanel { Margin = new Thickness(0, 2, 0, 2) };
                var del = Ui.IconButton("", () => { T.Awg.RemoveAt(idx); if (S.SelAwg >= T.Awg.Count) S.SelAwg = 0; T.SaveAwg(); S.Save(); BuildSettings(); RefreshHome(); }, "удалить");
                DockPanel.SetDock(del, Dock.Right); row.Children.Add(del);
                row.Children.Add(Ui.Mode("awgset", p.Name, $"{p.Badge()} · {p.EndpointHost}:{p.EndpointPort}", idx == S.SelAwg, () => { T.SelectAwg(idx); RefreshHome(); }));
                sp.Children.Add(row);
            }
            var field = Ui.Field("vpn://… или текст .conf");
            field.AcceptsReturn = true; field.MinHeight = 60; field.TextWrapping = TextWrapping.Wrap;
            sp.Children.Add(field);
            sp.Children.Add(Ui.Row(
                Ui.Btn("ДОБАВИТЬ", () => AddAwg(field.Val())),
                Ui.Btn("ИЗ БУФЕРА", async () => AddAwg(await ClipText()), ghost: true),
                Ui.Btn("ИЗ ФАЙЛА", async () =>
                {
                    var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
                    {
                        Title = "Конфиг WireGuard / AmneziaWG",
                        AllowMultiple = false,
                        FileTypeFilter = new[] { new FilePickerFileType("WireGuard / AmneziaWG (*.conf)") { Patterns = new[] { "*.conf" } }, FilePickerFileTypes.All }
                    });
                    var path = files.FirstOrDefault()?.TryGetLocalPath();
                    if (path != null) AddAwg(File.ReadAllText(path), System.IO.Path.GetFileNameWithoutExtension(path));
                }, ghost: true)));
        }
        return sp;
    }

    private void AddAwg(string text, string name = "Amnezia")
    {
        var p = AwgParser.ParseAny(text, name);
        if (p == null) { Toast("Не похоже на конфиг AWG/WireGuard"); return; }
        T.Awg.Add(p); T.SaveAwg();
        Toast($"Добавлен {p.Badge()}: {p.Name}");
        BuildSettings(); RefreshHome();
    }

    // ------------------------------------------------------------ серверы
    private Control ServersBody()
    {
        var sp = new StackPanel();
        foreach (var n in T.Visible.Where(n => !n.Gone).OrderBy(n => n.Ping is > 0 and < 900 ? n.Ping : 99999).Take(8))
        {
            var node = n;
            sp.Children.Add(Ui.Mode("srvset", n.Name, $"{n.Badge()} · {n.PingText()}", n.Key == S.SelKey, () => { T.Select(node); RefreshHome(); }));
        }
        sp.Children.Add(Ui.Row(
            Ui.Btn("ОБНОВИТЬ И ЗАГРУЗИТЬ СЕРВЕРЫ", async () => { await T.RefreshSubsAsync(); BuildSettings(); }),
            Ui.Btn("НАЙТИ ЛУЧШИЙ ПО ПИНГУ", async () =>
            {
                await T.PingAllAsync();
                var best = T.BestByPing();
                if (best != null) { T.Select(best); Toast($"Лучший: {best.Name} · {best.Ping} мс"); }
                BuildSettings();
            }, ghost: true),
            Ui.Btn("ВСЕ СЕРВЕРЫ", ShowServers, ghost: true)));
        return sp;
    }

    private Control SubsBody()
    {
        var sp = new StackPanel();
        foreach (var sub in S.Subs.ToList())
        {
            var row = new DockPanel { Margin = new Thickness(0, 4, 0, 4) };
            var del = Ui.IconButton("", () => { S.Subs.Remove(sub); S.Save(); BuildSettings(); }, "удалить");
            DockPanel.SetDock(del, Dock.Right); row.Children.Add(del);
            var info = Subscriptions.Info.GetValueOrDefault(sub.Url, "");
            var stub = Subscriptions.Stubs.GetValueOrDefault(sub.Url, "");
            var urlShort = sub.Url.Length > 42 ? sub.Url[..42] + "…" : sub.Url;
            var col = Ui.Stack(Ui.Text(sub.Name, 14, bold: true), Ui.Text(urlShort, 12, "Gray"));
            if (info.Length > 0) col.Children.Add(Ui.Text("📊 " + info, 12, "Gray"));
            if (stub.Length > 0) col.Children.Add(Ui.Text("⚠ " + stub, 12, "Warn"));
            row.Children.Add(col);
            sp.Children.Add(row);
        }
        var field = Ui.Field("https://… или vless:// hysteria2:// trojan:// ss:// tuic://");
        sp.Children.Add(field);
        sp.Children.Add(Ui.Row(
            Ui.Btn("ДОБАВИТЬ", async () => { Toast(T.AddFromText(field.Val())); field.Text = ""; BuildSettings(); await T.RefreshSubsAsync(); BuildSettings(); }),
            Ui.Btn("ИЗ БУФЕРА", async () => { Toast(T.AddFromText(await ClipText())); BuildSettings(); await T.RefreshSubsAsync(); BuildSettings(); }, ghost: true)));
        if (S.ManualLinks.Count > 0)
        {
            sp.Children.Add(Ui.Text($"Свои ссылки: {S.ManualLinks.Count}", 14));
            foreach (var l in S.ManualLinks.ToList())
            {
                var n = Links.Parse(l);
                var row = new DockPanel();
                var del = Ui.IconButton("", () => { S.ManualLinks.Remove(l); S.Save(); BuildSettings(); }, "удалить");
                DockPanel.SetDock(del, Dock.Right); row.Children.Add(del);
                row.Children.Add(Ui.Text(n == null ? Links.SafeShape(l) : $"[{n.Badge()}] {n.Name}", 12, "Gray"));
                sp.Children.Add(row);
            }
            sp.Children.Add(Ui.Row(Ui.Btn("УДАЛИТЬ ВСЕ СВОИ", () => { S.ManualLinks.Clear(); S.Save(); BuildSettings(); }, ghost: true)));
        }
        return sp;
    }

    // ------------------------------------------------------------ обход
    private Control ModeBody() => Ui.Stack(
        Ui.Toggle("VPN — сервер из списка, меняет IP", S.VpnOn, v => { S.VpnOn = v || !S.DpiOn; Save(true, "режим работы"); }),
        Ui.Toggle("DPI-щит zapret2 — обход без VPN: nfqws2 режет пакеты через NFQUEUE", S.DpiOn, v => { S.DpiOn = v; if (!v && !S.VpnOn) S.VpnOn = true; Save(true, "режим работы"); }),
        Ui.Hint("Оба сразу — «режим бога»: щит до туннеля, VPN поверх. Щит работает только на физической сети, внутрь TUN не лезет. Если уже запущен системный zen-nfqws.service — щит не дублируется."));

    private Control DpiBody()
    {
        var sp = new StackPanel();
        var opts = ZapretEngine.Presets.Select((p, i) => (i.ToString(), p.Name)).ToList();
        var hint = Ui.Hint(ZapretEngine.Presets[Math.Clamp(S.DpiStrat, 0, 5)].Hint);
        sp.Children.Add(Ui.Choice("", opts, S.DpiStrat.ToString(), v => { S.DpiStrat = int.Parse(v); hint.Text = ZapretEngine.Presets[S.DpiStrat].Hint; Save(S.DpiOn, "стратегия щита"); }));
        sp.Children.Add(hint);
        sp.Children.Add(Ui.Toggle("Пускать VPN через щит — трафик до ноды тоже режется zapret2 (иначе адрес ноды исключён)", S.ChainDpi, v => { S.ChainDpi = v; Save(S.DpiOn && S.VpnOn, "цепочка через щит"); }));
        var status = Ui.Hint("");
        sp.Children.Add(Ui.Row(Ui.Btn("ПОДОБРАТЬ СТРАТЕГИЮ", async () => await AutoPickStrategy(status))));
        sp.Children.Add(status);
        sp.Children.Add(Ui.Hint("Автоподбор (практический аналог GeneVA/blockcheck): по очереди поднимает каждый пресет и меряет, открываются ли YouTube, rutracker, X, Instagram мимо VPN. Работает при отключённом туннеле."));
        return sp;
    }

    private async Task AutoPickStrategy(TextBlock status)
    {
        if (T.On) { status.Text = "Сначала отключите туннель — подбор идёт по чистой сети"; return; }
        if (!LinuxRoot.Installed) { status.Text = "Щиту нужен root — сначала «Права Linux»"; return; }
        var targets = new[] { "https://www.youtube.com/generate_204", "https://rutracker.org/forum/index.php", "https://x.com/", "https://www.instagram.com/" };
        var b = Journal.Begin("🧪 Подбор стратегии щита zapret2");
        async Task<(int ok, long ms)> Measure()
        {
            var ok = 0; long total = 0;
            foreach (var u in targets)
            {
                using var http = NetHttp.Physical(TimeSpan.FromSeconds(7), resolveWithDoh: true);
                var t = Environment.TickCount64;
                try { using var r = await http.GetAsync(u, HttpCompletionOption.ResponseHeadersRead); ok++; total += Environment.TickCount64 - t; }
                catch { total += 7000; }
            }
            return (ok, total);
        }
        status.Text = "Без щита…";
        var (b0, t0) = await Measure();
        b.Line($"без щита: открылось {b0}/{targets.Length} · {t0} мс");
        var best = -1; var bestScore = b0 * 100000L - t0;
        for (var i = 0; i < ZapretEngine.Presets.Count; i++)
        {
            status.Text = $"Пресет {i + 1}/{ZapretEngine.Presets.Count}: {ZapretEngine.Presets[i].Name}…";
            var z = new ZapretEngine();
            var idx = i;
            var up = await Task.Run(() => z.Start(idx, 0, "", _ => { }));
            if (!up) { b.Line($"⚠️ {ZapretEngine.Presets[i].Name}: не поднялся — {z.LastError}"); continue; }
            await Task.Delay(500);
            var (ok, ms) = await Measure();
            z.Stop();
            b.Line($"{ZapretEngine.Presets[i].Name}: {ok}/{targets.Length} · {ms} мс");
            var score = ok * 100000L - ms;
            if (score > bestScore) { bestScore = score; best = i; }
        }
        if (best >= 0)
        {
            S.DpiStrat = best; S.Save();
            b.End(true, $"лучший: {ZapretEngine.Presets[best].Name}");
            status.Text = $"✅ Выбрано: {ZapretEngine.Presets[best].Name}";
        }
        else { b.End(false, "щит не дал прироста — сайты и так открываются или режут глубже"); status.Text = "Ни один пресет не лучше, чем без щита"; }
    }

    private Control ArmorBody() => Ui.Stack(
        Ui.Toggle("Маскировка туннеля под обычный HTTPS", S.Armor, v => { S.Armor = v; Save(true, "броня"); }),
        Ui.Hint("Броня: один постоянный лёгкий отпечаток TLS (без постквантового ключа, приветствие влезает в пакет), нарезка ClientHello через Xray freedom 100–200 байт, xudp для UDP, IPv6 выключен, шум перед рукопожатием у Hysteria2 через Xray. Аварийным нодам — целое приветствие."));

    private Control AddLinkBody()
    {
        var field = Ui.Field("vless://… hysteria2://… ss://…");
        return Ui.Stack(field, Ui.Row(
            Ui.Btn("ДОБАВИТЬ", async () => { Toast(T.AddFromText(field.Val())); field.Text = ""; await T.RefreshSubsAsync(false); }),
            Ui.Btn("ИЗ БУФЕРА", async () => { Toast(T.AddFromText(await ClipText())); await T.RefreshSubsAsync(false); }, ghost: true)));
    }

    private Control Hy2Body()
    {
        var down = Ui.Field("приём, Мбит/с", S.HyDown.ToString());
        var up = Ui.Field("отдача, Мбит/с", S.HyUp.ToString());
        down.LostFocus += (_, _) => { if (int.TryParse(down.Val(), out var d) && d > 0) { S.HyDown = d; Save(); } };
        up.LostFocus += (_, _) => { if (int.TryParse(up.Val(), out var u) && u > 0) { S.HyUp = u; Save(); } };
        return Ui.Stack(Ui.Toggle("Держать темп (режим Brutal) — не сбрасывать скорость на каждой потере пакета", S.HyBoost, v => { S.HyBoost = v; Save(true, "Brutal"); }),
            Ui.Text("Приём, Мбит/с", 12, "Gray"), down, Ui.Text("Отдача, Мбит/с", 12, "Gray"), up);
    }

    // ------------------------------------------------------------ WARP
    private Control WarpBody()
    {
        var sp = new StackPanel();
        sp.Children.Add(Ui.Toggle("ИИ-сервисы через WARP — ChatGPT, Claude, Gemini, Perplexity… видят адрес Cloudflare, а не дата-центра ноды",
            S.WarpAi, async v => { if (!await T.ToggleWarpAsync(v)) Toast("WARP не зарегистрировался — причина в журнале"); BuildSettings(); RefreshHome(); }));
        sp.Children.Add(Ui.Toggle("Весь трафик: нода → WARP — двойной хоп, выход всегда Cloudflare",
            S.WarpAll, async v =>
            {
                if (v && !await T.EnsureWarpAsync()) { Toast("WARP не зарегистрировался — причина в журнале"); BuildSettings(); return; }
                S.WarpAll = v; if (v) S.WarpAi = true; Save(true, "WARP"); BuildSettings();
            }));
        sp.Children.Add(Ui.Toggle("Авто-WARP — сам включать WARP для ИИ, если они режут регион выхода ноды (проверка OpenAI после подключения)",
            S.WarpAuto, v => { S.WarpAuto = v; Save(); }));
        if (T.WarpAcc is { Valid: true } w)
        {
            sp.Children.Add(Ui.CopyRow("Адрес", w.V4));
            sp.Children.Add(Ui.CopyRow("Сервер", $"{w.EndpointIp}:{w.EndpointPort}"));
            if (T.On) sp.Children.Add(Ui.Hint(T.WarpLive ? "✅ Cloudflare видит выход через WARP (warp=on)" : T.WarpOn ? "⏳ проверяю выход через WARP…" : "WARP сейчас не используется"));
        }
        sp.Children.Add(Ui.Row(
            Ui.Btn("WARP НАПРЯМУЮ (В AWG)", async () =>
            {
                if (!await T.EnsureWarpAsync()) { Toast("WARP не зарегистрировался — причина в журнале"); return; }
                T.Awg.RemoveAll(p => p.Name == "Cloudflare WARP");
                T.Awg.Add(Warp.ToAwg(T.WarpAcc!)); T.SaveAwg();
                S.SelAwg = T.Awg.Count - 1; S.Engine = 1; S.Save();
                Toast("WARP добавлен в профили AWG — ядро переключено на Amnezia"); BuildSettings(); RefreshHome();
            }, ghost: true),
            Ui.Btn("НОВЫЙ АККАУНТ", async () =>
            {
                try { File.Delete(Warp.File); } catch { }
                T.SetWarp(new WarpAccount());
                Toast(await T.EnsureWarpAsync() ? "Новый аккаунт WARP готов" : "WARP не зарегистрировался — причина в журнале");
                if (T.On && T.WarpOn) _ = T.ReconnectAsync("новый аккаунт WARP");
                BuildSettings();
            }, ghost: true)));
        sp.Children.Add(Ui.Hint("«Напрямую» — WARP как самостоятельный VPN через ядро AWG: мусор Jc/Jmin/Jmax перед рукопожатием, иначе ТСПУ режет WireGuard к Cloudflare. «На выходе» — WireGuard-endpoint sing-box с detour через выбранную ноду. Ключ X25519 создаётся на этом компьютере."));
        return sp;
    }

    // ------------------------------------------------------------ нейросеть
    private Control NeuroBody()
    {
        var n = T.Neuro;
        return Ui.Stack(
            Ui.Toggle("Нейросеть на линии — каждую секунду смотрит канал и сама выбирает лечение", S.NeuroOn, v => { S.NeuroOn = v; Save(); BuildSettings(); }),
            Ui.Text(n.Stats(), 12, "Gray"),
            Ui.Text(n.LastThought.Length > 0 ? "Последнее решение: " + n.LastThought : "Решений в этой сессии ещё не было", 12, "LogParse"),
            Ui.Hint("Что видит: задержку и её скачки, скорость, «поток встал», провалы проверки, дозвоны/открытия ядра и сигнатуры ТСПУ — заморозку соединений на 16–20 КБ и шквал сбросов RST. Чем лечит: перезапуск Xray без разрыва, другое ядро, нарезка приветствия, другая стратегия щита, пересборка пакетов (шейпер), выход через WARP, переподъём. Ноду не меняет никогда — её выбираете вы."),
            Ui.Hint("Как учится: после каждого решения через 20 с смотрит, стало ли лучше, и дообучается на этом (MLP, на этом компьютере, никуда ничего не шлёт). Пока опыта мало, опирается на правила каскада Android, доля сети растёт с опытом."),
            Ui.Row(Ui.Btn("СБРОСИТЬ ОБУЧЕНИЕ", () => { n.Reset(); Toast("Нейросеть начинает учиться заново"); BuildSettings(); }, ghost: true)),
            Ui.Choice("🧬 Шейпер — форма пакетов", new[] { ("auto", "подбирает сам"), ("advise", "только советует"), ("off", "выключен") }, S.ShaperMode, v => { S.ShaperMode = v; Save(); BuildSettings(); }),
            Ui.Text(ShaperLine(), 12, "LogParse"),
            Ui.Hint("Шейпер — отдельная сеть (ансамбль из 4 MLP) для формы трафика: как резать приветствие TLS и с какими паузами, когда перебрасывать соединение, mux и xmux, как часто прыгать портом у Hysteria. Учится на каждом подключении: сколько прожило, сколько провезло, где замёрзло — отдельно для твоей сети, типа ноды и времени суток. Пока твои настройки живут, их не трогает. Канал замёрз — пересобирает пакеты на лету: новая форма, нода и отпечаток прежние. 6 его промахов подряд — выключается сам и возвращает твои настройки. Белые списки, группы провайдера и AWG не трогает."),
            Ui.Row(Ui.Btn("ЗАБЫТЬ ОПЫТ ШЕЙПЕРА", () => { Shaper.Forget(); Toast("Шейпер учится заново"); BuildSettings(); }, ghost: true)));
    }

    private static string ShaperLine()
    {
        var sum = Shaper.Summary();
        var now = Shaper.Current is { } lv ? "Сейчас: " + lv.Shape.Text(lv.Space) : "Сейчас не подключён через шейпер";
        return sum.Count == 0 ? now + " · опыта пока нет" : now + "\n" + string.Join("\n", sum.Take(8));
    }

    // ------------------------------------------------------------ белые списки
    private Control WlBody()
    {
        var sp = new StackPanel();
        foreach (var l in S.WlLinks.ToList())
        {
            var n = Links.Parse(l);
            var row = new DockPanel();
            var del = Ui.IconButton("", () => { S.WlLinks.Remove(l); S.Save(); BuildSettings(); }, "удалить");
            DockPanel.SetDock(del, Dock.Right); row.Children.Add(del);
            var color = n == null ? "Err" : n.WhitelistNative() ? "Accent" : n.Frontable() ? "Amber" : "Gray";
            row.Children.Add(Ui.Text(n == null ? Links.SafeShape(l) : $"[{n.Badge()}] {n.Name}" + (n.WhitelistNative() ? " · маскируется сама" : n.Frontable() ? " · прикрытие возможно" : " · прикрыть нельзя"), 12, color));
            sp.Children.Add(row);
        }
        var field = Ui.Field("vless://… — аварийная нода");
        sp.Children.Add(field);
        void Add(string text)
        {
            foreach (var l in text.Replace("\r", "").Split('\n').Select(x => x.Trim()).Where(Links.LooksLikeLink))
                if (!S.WlLinks.Contains(l)) S.WlLinks.Add(l);
            S.Save(); BuildSettings(); _ = T.RefreshSubsAsync(false);
        }
        sp.Children.Add(Ui.Row(Ui.Btn("В АВАРИЙНЫЕ", () => Add(field.Val())), Ui.Btn("ИЗ БУФЕРА", async () => Add(await ClipText()), ghost: true)));
        sp.Children.Add(Ui.Hint("Аварийным нодам — самый скучный профиль: отпечаток chrome, ALPN h2, только IPv4, без нарезки и без щита."));
        return sp;
    }

    private Control FrontBody()
    {
        var field = Ui.Field("www.gosuslugi.ru", S.WlDomain);
        field.LostFocus += (_, _) => { var d = field.Val().Trim(); if (d.Length > 0) { S.WlDomain = d; Save(S.WlMode, "домен прикрытия"); } };
        return Ui.Stack(
            Ui.Toggle("Прикрываться разрешённым доменом — подменять SNI и Host у нод с обычным TLS/CDN", S.WlMode, v => { S.WlMode = v; Save(true, "белые списки"); }),
            field,
            Ui.Choice("Быстрый выбор", new[] { ("sun9-1.userapi.com", "CDN VK"), ("yastatic.net", "CDN Яндекса"), ("www.gosuslugi.ru", "Госуслуги"), ("vk.com", "VK") }, S.WlDomain, v => { S.WlDomain = v; field.Text = v; Save(S.WlMode, "домен прикрытия"); }),
            Ui.Hint("Reality не трогаем — там имя связано с сервером. Обычный TLS: имя подменяется, проверка сертификата идёт по настоящему имени."));
    }

    // ------------------------------------------------------------ сеть
    private Control TunModeBody()
    {
        var sp = new StackPanel();
        void Pick(string m) { S.TunnelMode = m; Save(true, "режим туннеля"); BuildSettings(); }
        sp.Children.Add(Ui.Mode("tm2", "TUN + прокси", "весь компьютер через туннель и SOCKS5/HTTP рядом", S.TunnelMode == "tun+proxy", () => Pick("tun+proxy")));
        sp.Children.Add(Ui.Mode("tm2", "Только TUN", "весь компьютер через туннель", S.TunnelMode == "tun", () => Pick("tun")));
        sp.Children.Add(Ui.Mode("tm2", "Только прокси", "без TUN и без прав на сеть", S.TunnelMode == "proxy", () => Pick("proxy")));
        if (S.TunnelMode != "tun")
        {
            sp.Children.Add(Ui.Group("ЛОКАЛЬНЫЙ ПРОКСИ · SOCKS5 + HTTP"));
            sp.Children.Add(Ui.CopyRow("Адрес", "127.0.0.1"));
            sp.Children.Add(Ui.CopyRow("Порт", Settings.ProxyPort.ToString()));
            sp.Children.Add(Ui.Toggle("SOCKS5 авторизация — без пароля любая программа узнает через прокси адрес выхода", S.LocalAuth, v => { S.LocalAuth = v; Save(true, "авторизация прокси"); BuildSettings(); }));
            if (S.LocalAuth)
            {
                sp.Children.Add(Ui.CopyRow("Логин", S.LocalUser));
                sp.Children.Add(Ui.CopyRow("Пароль", S.LocalPass, secret: true));
                sp.Children.Add(Ui.Row(Ui.Btn("↻ СБРОСИТЬ ЛОГИН И ПАРОЛЬ", () =>
                {
                    S.LocalUser = "zen_" + Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(3)).ToLowerInvariant();
                    S.LocalPass = Settings.NewSecret(); Save(true, "новый пароль прокси"); BuildSettings();
                }, ghost: true)));
            }
            sp.Children.Add(Ui.Toggle("Прописать системный прокси (GNOME/KDE через gsettings) — браузеры пойдут через прокси сами", S.SystemProxy, v => { S.SystemProxy = v; Save(true, "системный прокси"); BuildSettings(); }));
            if (S.SystemProxy)
                sp.Children.Add(Ui.Text("⚠️ Внимание: системный прокси не поддерживает пароль — вход 127.0.0.1:2080 будет открыт без пароля для всех локальных процессов. Для защиты без утечек используйте режим TUN.", 12, "Warn"));
        }
        sp.Children.Add(Ui.Group("СОВМЕСТИМОСТЬ · ANTIGRAVITY И КОНСОЛЬ"));
        sp.Children.Add(Ui.Toggle("Порт 3067 как у Karing — программы и IDE, прописанные на 127.0.0.1:3067, работают через наш туннель (только петля, только если порт свободен)",
            S.Compat3067, v => { S.Compat3067 = v; Save(true, "порт 3067"); BuildSettings(); }));
        if (S.Compat3067)
            sp.Children.Add(Ui.Text("⚠️ Порт 127.0.0.1:3067 слушает без пароля (для совместимости с Karing/Antigravity). Выключите, если нужен строгий режим без открытых локальных портов.", 12, "Warn"));
        sp.Children.Add(Ui.Toggle("Прописать HTTP_PROXY / HTTPS_PROXY / ALL_PROXY и NO_PROXY — консоль, git, node и Antigravity подхватят (~/.config/environment.d, после нового входа)",
            S.ProxyEnv, v =>
            {
                S.ProxyEnv = v; Save();
                if (!v) { SystemProxy.ClearEnv(SystemProxy.CompatUrl); Toast("Переменные прокси сняты — перезапустите программы"); }
                else if (T.On) _ = T.ReconnectAsync("переменные прокси");
            }));
        sp.Children.Add(Ui.Hint("Связка, с которой Antigravity заработал на Zen Nitro: HTTP_PROXY/HTTPS_PROXY/ALL_PROXY = http://127.0.0.1:3067 и NO_PROXY = localhost,127.0.0.1,::1,169.254.0.0/16,*.local — без NO_PROXY IDE гнала в прокси и свои локальные соединения. Пока туннель выключен, порт 3067 молчит — как было с Karing."));
        return sp;
    }

    private Control LanBody()
    {
        var ip = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback && !n.Name.StartsWith("zentun") && !n.Name.StartsWith("zenawg") && !Physical.IsVirtual(n))
            .SelectMany(n => n.GetIPProperties().UnicastAddresses)
            .FirstOrDefault(a => a.Address.AddressFamily == AddressFamily.InterNetwork && !a.Address.ToString().StartsWith("169.254"))?.Address.ToString() ?? "—";
        if (S.LanPass.Length == 0) { S.LanPass = Settings.NewSecret(); S.Save(); }
        return Ui.Stack(
            Ui.Toggle("Пускать в прокси из локальной сети — телефон, приставка, второй ПК", S.LanProxy, v => { S.LanProxy = v; Save(true, "раздача в сеть"); BuildSettings(); }),
            Ui.CopyRow("Адрес", ip), Ui.CopyRow("Порт", Settings.ProxyPort.ToString()),
            Ui.CopyRow("Логин", S.LanUser), Ui.CopyRow("Пароль", S.LanPass, secret: true),
            Ui.Hint("Открытый прокси в общей сети — открытый ретранслятор, поэтому всегда с паролем. Если включён ufw или firewalld — откройте порт " + Settings.ProxyPort + " для локальной сети."));
    }

    private Control DnsBody()
    {
        var sp = new StackPanel();
        var results = new Dictionary<int, TextBlock>();
        void Pick(int i) { S.DnsProv = i; Save(true, "резолвер DNS"); }
        sp.Children.Add(Ui.Mode("dns", "Авто", "резолвер, который назвала подписка" + (S.AutoDns.Length > 0 ? ": " + S.AutoDns : " (пока никто не назвал — Quad9)"), S.DnsProv == DnsChoice.Auto, () => Pick(DnsChoice.Auto)));
        for (var i = 0; i < DnsChoice.List.Count; i++)
        {
            var d = DnsChoice.List[i]; var idx = i;
            var rb = Ui.Mode("dns", d.Name, d.Hint, S.DnsProv == i, () => Pick(idx));
            var res = Ui.Text("", 12, "Gray");
            results[i] = res;
            ((StackPanel)rb.Content!).Children.Add(res);
            sp.Children.Add(rb);
        }
        sp.Children.Add(Ui.Mode("dns", "Системный (провайдер)", "когда DoH режут целиком — видит все имена открытым текстом", S.DnsProv == DnsChoice.System, () => Pick(DnsChoice.System)));
        var custom = Ui.Field("https://адрес/dns-query", S.DnsCustom);
        sp.Children.Add(Ui.Mode("dns", "Свой", "DoH по адресу", S.DnsProv == DnsChoice.Custom, () => Pick(DnsChoice.Custom)));
        custom.LostFocus += (_, _) => { if (custom.Val().StartsWith("https://")) { S.DnsCustom = custom.Val().Trim(); Save(S.DnsProv == DnsChoice.Custom, "свой DNS"); } };
        sp.Children.Add(custom);
        sp.Children.Add(Ui.Toggle("Fake-IP (быстрый DNS) — отдавать подставные 198.18.x, карта хранится в fakeip.db (по умолчанию выкл.)", S.FakeIp, v => { S.FakeIp = v; Save(true, "Fake-IP"); }));
        sp.Children.Add(Ui.Hint("Split-DNS включён всегда: локальные имена (.local, .lan, .home.arpa, .internal) идут в системный резолвер, а имя сервера ноды — по шифрованному DoH мимо туннеля."));
        sp.Children.Add(Ui.Row(Ui.Btn("ПРОВЕРИТЬ ВСЕ РЕЗОЛВЕРЫ", async () =>
        {
            var b = Journal.Begin("🧪 Проверка резолверов");
            foreach (var (_, tb) in results) tb.Text = "проверяю…";
            await Task.WhenAll(results.Select(async kv =>
            {
                var ms = await Resolver.ProbeAsync(DnsChoice.List[kv.Key].Url);
                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    kv.Value.Text = ms > 0 ? $"✓ {ms} мс" : "✖ молчит";
                    kv.Value.Foreground = new SolidColorBrush(ms > 0 ? Ui.PingColor(ms) : Skin.C("#E0483C"));
                });
                b.Line($"{DnsChoice.List[kv.Key].Name}: {(ms > 0 ? ms + " мс" : "молчит")}");
            }));
            b.End(true, "готово");
        })));
        return sp;
    }

    private Control DnsCacheBody()
    {
        var list = Ui.Text(string.Join("\n", Resolver.CacheDump().Take(30)), 12, "Gray");
        list.FontFamily = Ui.Mono;
        return Ui.Stack(
            Ui.Text($"В кеше: {Resolver.CacheCount}", 14),
            list,
            Ui.Toggle("Авто-сброс при смене сети", S.AutoFlush, v => { S.AutoFlush = v; Save(); }),
            Ui.Row(Ui.Btn("СБРОСИТЬ", () => { Resolver.Flush(); Toast("DNS-кеш сброшен"); BuildSettings(); }, ghost: true)));
    }

    // ------------------------------------------------------------ защита
    private Control ProtectBody()
    {
        static List<string> ParseList(string s) => s.Replace("\r", "").Split(new[] { '\n', ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct().ToList();
        var blockField = Ui.Field("домены или CIDR (через запятую)", string.Join(", ", S.UserBlock));
        var proxyField = Ui.Field("домены или CIDR (через запятую)", string.Join(", ", S.UserProxy));
        var directField = Ui.Field("домены или CIDR (через запятую)", string.Join(", ", S.UserDirect));
        blockField.LostFocus += (_, _) => { S.UserBlock = ParseList(blockField.Val()); Save(true, "список Блок"); };
        proxyField.LostFocus += (_, _) => { S.UserProxy = ParseList(proxyField.Val()); Save(true, "список Через туннель"); };
        directField.LostFocus += (_, _) => { S.UserDirect = ParseList(directField.Val()); Save(true, "список Напрямую"); };

        return Ui.Stack(
            Ui.Row(
                Ui.Btn("🛡 САМОПРОВЕРКА (AUDIT)", async () => { var r = await T.AuditAsync(); ShowText("Самопроверка (audit)", string.Join("\n", r.Lines)); }),
                Ui.Btn("ПРОВЕРИТЬ УТЕЧКИ", async () => ShowText("Проверка утечек", string.Join("\n", await T.LeaksAsync())), ghost: true)),
            Ui.Toggle("РУ-сайты и программы мимо туннеля — банки и госуслуги видят обычное подключение", S.Geo, v => { S.Geo = v; Save(true, "РУ мимо туннеля"); }),
            Ui.Toggle("Блокировать рекламу и трекеры (geosite-ads.srs)", S.AdBlock, v => { S.AdBlock = v; Save(true, "блок рекламы"); }),
            Ui.Row(Ui.Btn($"ПРОГРАММЫ МИМО ТУННЕЛЯ: {S.BypassApps.Count}", ShowApps, ghost: true)),
            Ui.Group("СВОИ СПИСКИ (ДОМЕНЫ ИЛИ IP/CIDR)"),
            Ui.Text("Заблокировать (reject)", 12, "Gray"), blockField,
            Ui.Text("Всегда через туннель", 12, "Gray"), proxyField,
            Ui.Text("Всегда напрямую (direct)", 12, "Gray"), directField);
    }

    private Control KillBody()
    {
        var sp = new StackPanel();
        sp.Children.Add(Ui.Toggle("Рвать трафик, если туннель упал — nftables: наружу только ядра, LAN и DHCP", S.KillSwitch, v => { S.KillSwitch = v; Save(); }));
        if (T.Blocked)
            sp.Children.Add(Ui.Row(Ui.Btn("🔓 СНЯТЬ БЛОК ТРАФИКА СЕЙЧАС", () => { T.ReleaseKillSwitch(); BuildSettings(); RefreshHome(); })));
        sp.Children.Add(Ui.Toggle("Только IPv4 → IPv6 — разрешить IPv6 (под бронёй всё равно выключен)", S.Ipv6, v => { S.Ipv6 = v; Save(true, "IPv6"); }));
        sp.Children.Add(Ui.Toggle("Авто-реконнект при обрыве", S.AutoRe, v => { S.AutoRe = v; Save(); }));
        sp.Children.Add(Ui.Toggle("Сам переходить на другую ноду, если выбранная не встаёт — по вашему порядку, нейросеть ноды не трогает", S.AutoSwitchNode, v => { S.AutoSwitchNode = v; Save(); }));
        sp.Children.Add(Ui.Hint("Fail-closed: при переподъёме и смене ноды блок nftables ставится ДО остановки старого ядра (без kill switch держится не дольше 90 с), а новый sing-box стартует с selector=block и открывается только после проверки канала. Пропускаются: ядра (метка 0x5a4e), сама программа (её scope), системные службы, root, LAN и DHCP."));
        sp.Children.Add(Ui.Row(
            Ui.Btn("ВЫБИТЬ ЧУЖИХ VPN", KickOutOtherVpns),
            Ui.Btn("ВЕРНУТЬ ИНТЕРНЕТ", RestoreInternet, ghost: true)));
        sp.Children.Add(Ui.Hint("«Выбить чужих» — найти и завершить другие VPN-клиенты (Karing, Clash, Hiddify, Nekoray, v2rayN…): их TUN дерётся с нашим за маршруты. Сначала покажет список. «Вернуть интернет» — всё отключить, снять kill switch, мёртвые и свои прокси, призраки интерфейсов, сбросить DNS."));
        return sp;
    }

    // «Выбить чужих VPN»: скан → список → подтверждение.
    private void KickOutOtherVpns()
    {
        var found = VpnCleaner.Scan();
        if (found.Count == 0)
        {
            var healed = SystemProxy.HealAnyDead(S.Compat3067 && S.ProxyEnv ? 3067 : 0);
            Toast(healed == null ? "Чужих VPN не найдено, мёртвых прокси нет ✓" : "Чужих VPN нет; снят мёртвый " + healed);
            return;
        }
        var list = string.Join("\n", found.Select(r => $" • {r.Name} (PID {r.Pid})" + (r.Path.Length > 0 ? $"\n   {r.Path}" : "")));
        var box = Ui.Text(list, 12, "TermAnswer");
        box.FontFamily = Ui.Mono;
        OpenSheet(Ui.Stack(
            Ui.Text("Выбить чужих VPN?", 17, bold: true),
            Ui.Hint($"Найдено {found.Count}. Эти программы будут завершены (наши ядра и системные процессы не трогаются):"),
            box,
            Ui.Row(
                Ui.Btn("ВЫБИТЬ", () =>
                {
                    var (killed, denied) = VpnCleaner.Kill(found);
                    var healed = SystemProxy.HealAnyDead(S.Compat3067 && S.ProxyEnv ? 3067 : 0);
                    VpnCleaner.FlushDns();
                    Journal.Event($"🧹 Выбито чужих VPN: {killed.Count}" + (killed.Count > 0 ? $" ({string.Join(", ", killed)})" : "") +
                                  (denied.Count > 0 ? $"; не дались: {string.Join(", ", denied)}" : "") + (healed != null ? $"; снят мёртвый {healed}" : ""));
                    CloseSheet();
                    Toast($"Выбито: {killed.Count}" + (denied.Count > 0 ? $", не дались: {denied.Count}" : ""));
                }),
                Ui.Btn("ОТМЕНА", CloseSheet, ghost: true))));
    }

    private async void RestoreInternet()
    {
        var done = await T.RestoreInternetAsync();
        ShowText("Вернуть интернет", string.Join("\n", done.Select(d => "✓ " + d)));
        BuildSettings();
        RefreshHome();
    }

    private Control ConnBody() => Ui.Stack(
        Ui.Toggle("Маскировка от ИИ-фильтра (AntiMl) — случайный keepalive, Reality целым приветствием, xmux-лимит рукопожатий", S.AntiMl, v => { S.AntiMl = v; Save(true, "AntiMl"); }),
        Ui.Toggle("Переброс зависшего потока (Reroll) — tcpUserTimeout=12000 в Xray против тишины ТСПУ", S.Reroll, v => { S.Reroll = v; Save(true, "Reroll"); }),
        Ui.Toggle("Mux — восемь потоков в одном соединении (не для XHTTP и Vision)", S.MuxOn, v => { S.MuxOn = v; Save(true, "mux"); }),
        Ui.Toggle("Нарезка TLS-приветствия (finalmask.tcp) — Xray режет ClientHello на куски", S.FragOn, v => { S.FragOn = v; Save(true, "нарезка"); }),
        Ui.Toggle("Блокировать QUIC на TCP-нодах — YouTube сразу уходит на обычный HTTPS", S.BlockQuic, v => { S.BlockQuic = v; Save(true, "QUIC"); }),
        Ui.Toggle("Разбор ошибок ядра по байтам (CoreAutopsy) — SYN, контроль ya.ru, hex-дамп TLS/SOCKS5", S.AutopsyOn, v => { S.AutopsyOn = v; CoreAutopsy.Enabled = v; Save(); }),
        Ui.Toggle("Мозг сторожа (WatchBrain) — Thompson sampling, когда ZEN NEURO выключена (ноду не меняет)", S.SmartWatch, v => { S.SmartWatch = v; Save(); }),
        Ui.Choice("Отпечаток TLS", new[] { ("light", "Лёгкий (edge / hellochrome_120)"), ("ios", "iOS"), ("chrome", "Chrome (тяжёлый)"), ("firefox", "Firefox") }, S.TlsFpChoice, v => { S.TlsFpChoice = v; Save(true, "отпечаток"); }),
        Ui.Choice("Стек TUN", new[] { ("auto", "авто"), ("gvisor", "gvisor"), ("system", "system"), ("mixed", "mixed") }, S.TunStack, v => { S.TunStack = v; Save(true, "стек TUN"); }),
        Ui.Choice("Ядро для нод, которые умеют оба", new[] { ("auto", "Авто"), ("singbox", "sing-box"), ("xray", "Xray") }, S.CoreChoice, v => { S.CoreChoice = v; Save(true, "ядро"); }));

    // ------------------------------------------------------------ приложение
    private Control LookBody()
    {
        var grid = new UniformGrid { Columns = 2 };
        foreach (var t in Skin.All)
        {
            var sel = t.Id == S.ThemeId;
            var b = new Border
            {
                CornerRadius = new CornerRadius(14), Margin = new Thickness(0, 0, 8, 8), Padding = new Thickness(12, 10, 12, 10),
                Background = new SolidColorBrush(Skin.C(t.Card)),
                BorderBrush = new SolidColorBrush(sel ? Skin.C(t.Accent) : Skin.C(t.Divider)),
                BorderThickness = new Thickness(sel ? 2 : 1)
            };
            var sp = new StackPanel();
            var head = new DockPanel();
            if (sel) { var ok = new TextBlock { Text = "✓", Foreground = new SolidColorBrush(Skin.C(t.Accent)) }; DockPanel.SetDock(ok, Dock.Right); head.Children.Add(ok); }
            head.Children.Add(new TextBlock { Text = t.Name, FontSize = 14, Foreground = Brushes.White });
            sp.Children.Add(head);
            sp.Children.Add(new TextBlock { Text = t.About, FontSize = 11, Foreground = new SolidColorBrush(Skin.C(t.Gray)), TextWrapping = TextWrapping.Wrap, Height = 30 });
            var dots = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 4, 0, 0) };
            foreach (var c in new[] { t.Bg, t.Accent, t.Accent2 })
                dots.Children.Add(new Ellipse { Width = 16, Height = 16, Margin = new Thickness(0, 0, 6, 0), Fill = new SolidColorBrush(Skin.C(c)), Stroke = new SolidColorBrush(Skin.C(t.Divider)) });
            sp.Children.Add(dots);
            b.Child = sp;
            var id = t.Id;
            b.Tap(() => { S.ThemeId = id; S.Save(); Skin.Apply(id); BuildSettings(); RefreshHome(); });
            grid.Children.Add(b);
        }
        return Ui.Stack(grid, Ui.Row(Ui.Btn("НАСТРОИТЬ НАДПИСЬ", ShowTitleDialog)));
    }

    private Control AutostartBody() => Ui.Stack(
        Ui.Toggle("Запускать при входе в систему — ~/.config/autostart (GNOME, KDE, XFCE…)", S.Autostart, v => { S.Autostart = v; S.Save(); SetAutostart(v); }),
        Ui.Toggle("Стартовать свёрнутым в трей и подключаться", S.StartMinimized, v => { S.StartMinimized = v; Save(); }),
        Ui.Toggle("Крестик сворачивает в трей — туннель продолжает работать (в GNOME нужен значок AppIndicator)", S.CloseToTray, v => { S.CloseToTray = v; Save(); }),
        Ui.Row(Ui.Btn("ВЫЙТИ ИЗ ПРИЛОЖЕНИЯ", QuitFromMenu, ghost: true)));

    // Запуск через zen-nitro.sh: он кладёт программу в свой systemd-scope —
    // kill switch по нему пропускает её собственные проверки.
    public static string LauncherPath => System.IO.Path.Combine(Paths.Root, "zen-nitro.sh");
    private static string AutostartFile => System.IO.Path.Combine(
        Environment.GetEnvironmentVariable("XDG_CONFIG_HOME") is { Length: > 0 } x ? x : System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".config"),
        "autostart", "zen-nitro.desktop");

    private void SetAutostart(bool on)
    {
        try
        {
            if (on)
            {
                Directory.CreateDirectory(System.IO.Path.GetDirectoryName(AutostartFile)!);
                var exec = File.Exists(LauncherPath) ? LauncherPath : Environment.ProcessPath ?? "ZenNitro";
                File.WriteAllText(AutostartFile,
                    "[Desktop Entry]\nType=Application\nName=ZEN NITRO\nComment=VPN-клиент ZEN NITRO\n" +
                    $"Exec=\"{exec}\" --autostart\nIcon={System.IO.Path.Combine(Paths.Root, "zen-nitro.png")}\n" +
                    "X-GNOME-Autostart-enabled=true\nX-GNOME-Autostart-Delay=15\nTerminal=false\n");
            }
            else if (File.Exists(AutostartFile)) File.Delete(AutostartFile);
            Journal.Log("✅ Автозапуск: " + (on ? "включён (" + AutostartFile + ")" : "выключен"));
            Toast(on ? "Автозапуск включён" : "Автозапуск выключен");
        }
        catch (Exception e) { Toast("Автозапуск: " + e.Message); }
    }

    private Control UpdBody()
    {
        var status = Ui.Hint($"Стоит: ZEN NITRO {Subscriptions.Version} для Linux");
        var url = Ui.Field("адрес проверки (GitHub Releases API)", S.UpdUrl);
        url.LostFocus += (_, _) => { S.UpdUrl = url.Val().Trim(); Save(); };
        return Ui.Stack(status, url, Ui.Row(Ui.Btn("ПРОВЕРИТЬ СЕЙЧАС", async () =>
        {
            try
            {
                using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(12) };
                http.DefaultRequestHeaders.UserAgent.ParseAdd("ZenNitro/" + Subscriptions.Version);
                var o = J.ParseObj(await http.GetStringAsync(S.UpdUrl));
                var tag = o.S("tag_name").TrimStart('v');
                var page = o.S("html_url");
                var newer = Version.TryParse(tag, out var v) && Version.TryParse(Subscriptions.Version, out var cur) && v > cur;
                status.Text = newer ? $"Есть {tag} — открываю страницу релиза" : $"Последний релиз: {tag} — обновлять нечего";
                if (newer && page.Length > 0) App.OpenPath(page);
            }
            catch (Exception e) { status.Text = "Проверка не прошла: " + e.Message; }
        })));
    }

    private static string ZapretVersion()
    {
        try
        {
            var f = System.IO.Path.Combine(Paths.Cores, "VERSIONS.txt");
            if (File.Exists(f))
                foreach (var l in File.ReadLines(f))
                    if (l.StartsWith("zapret2", StringComparison.OrdinalIgnoreCase))
                        return l.Split(new[] { ' ', '\t', ':' }, StringSplitOptions.RemoveEmptyEntries).Skip(1).FirstOrDefault() ?? "?";
        }
        catch { }
        return "?";
    }

    private Control CoresBody() => Ui.Stack(
        Ui.CopyRow("sing-box", T.Box.Version()),
        Ui.CopyRow("Xray", T.Xray.Version()),
        Ui.CopyRow("AWG", AwgEngine.Build),
        Ui.CopyRow("zapret2", ZapretVersion()),
        Ui.Hint("Ядра лежат в папке cores рядом с программой (версии и контрольные суммы — cores/VERSIONS.txt). sing-box и amneziawg-go работают из " + Paths.LinuxLibexec + " — туда их кладёт «Права Linux» вместе с правом на TUN; после обновления ядер нажмите там «Обновить права и ядра»."),
        Ui.Row(Ui.Btn("ОТКРЫТЬ ПАПКУ ЯДЕР", () => App.OpenPath(Paths.Cores), ghost: true),
               Ui.Btn("ОТКРЫТЬ ПАПКУ ДАННЫХ", () => App.OpenPath(Paths.Data), ghost: true)));
}
