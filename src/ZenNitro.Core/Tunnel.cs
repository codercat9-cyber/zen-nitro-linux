using System.Text.Json.Nodes;
using ZenNitro.Core.Config;
using ZenNitro.Core.Engines;
using ZenNitro.Core.Model;
using ZenNitro.Core.Net;
using ZenNitro.Core.Neuro;
using ZenNitro.Core.Parsing;

namespace ZenNitro.Core;

public enum TunnelState { Off, Connecting, Connected, Reconnecting, ChannelLost, NoNet, Dead }

// Контроллер туннеля: подключение с каскадом отката, fail-closed WFP + selector
// block→proxy на старте (спец. п. 2.3), режим через телефон по USB/Wi-Fi,
// сторож канала (ZEN NEURO + WatchBrain), CoreAutopsy, NetCheck, SelfAudit.
public sealed class Tunnel
{
    public static Tunnel I { get; } = new();

    public Settings S { get; private set; } = new();
    public List<Node> Nodes { get; private set; } = new();
    public List<AwgProfile> Awg { get; private set; } = new();
    public WarpAccount? WarpAcc { get; private set; }
    public ZenNeuro Neuro { get; private set; } = new();
    public WatchBrain Brain { get; private set; } = new();

    public readonly SingBoxEngine Box = new();
    public readonly XrayEngine Xray = new();
    public readonly AwgEngine AwgCore = new();
    public readonly ZapretEngine Zapret = new();
    private readonly KillSwitch _ks = new();

    public TunnelState State { get; private set; } = TunnelState.Off;
    public string Stage { get; private set; } = "";
    public Node? Active { get; private set; }
    public AwgProfile? ActiveAwg { get; private set; }
    public bool ActiveViaXray { get; private set; }
    public long Up { get; private set; }
    public long Down { get; private set; }
    public int Ping { get; private set; } = -1;
    public DateTime Since { get; private set; }
    public string ExitIp { get; private set; } = "";
    public string ExitPlace { get; private set; } = "";
    public bool WarpLive { get; private set; }
    public bool Blocked => _ks.Engaged;
    public bool Loading { get; private set; }
    public bool Busy => _op.CurrentCount == 0;

    public event Action? Changed;
    public event Action? NodesChanged;

    private int _probePort;
    private string _probeUser = "", _probePass = "";
    private bool _compat3067Active;
    private CancellationTokenSource? _watch;
    private CancellationTokenSource? _cts;
    private CancellationTokenSource? _fcTimer;
    private readonly SemaphoreSlim _op = new(1, 1);
    private volatile bool _userStop = true;

    private bool? _forceXray;
    private bool? _fragOverride;
    // Пересборка пакетов нейросетью (Remedy.ReshapePackets): броня вкл/выкл на этот сеанс.
    private bool? _armorOverride;
    private bool _warpOverride;
    private JsonObject? _lastXrayCfg;
    // Шейпер (Neuro/Shaper): нетронутый конфиг Xray (форма кладётся на его копию),
    // форма для переподъёма sing-box-ноды, последняя нода и форма (отпечаток во
    // время заморозки не меняем), счётчик байт через туннель.
    private JsonObject? _xrayBase;
    private Shaper.Shape? _shapeOverride;
    private string _shapeNode = "", _shapeLast = "";
    private DateTime _shapeAt;
    private long _traffic, _trafTot;
    private bool _pq;   // текущей ноде нужен полный Chrome (сервер REALITY ≥ 26.9)
    private readonly HashSet<string> _pqTried = new();   // кому уже давали полный Chrome за это подключение
    private int _zIf;
    private string _zExclude = "";
    private int _tunIdx;
    private bool _tunIpv6 = true;
    private string _envUrl = "";

    public bool On => State is not TunnelState.Off;
    public bool ChannelProven { get; private set; }

    public void Init()
    {
        Paths.Ensure();
        Journal.Start();
        S = Settings.Load();
        Nodes = Store.LoadNodes();
        Awg = Store.LoadAwg();
        WarpAcc = Warp.Load();
        Neuro = ZenNeuro.Load();
        Brain = WatchBrain.Load();
        Shaper.Mode = () => S.ShaperMode;
        Shaper.Off = () => { S.ShaperMode = "off"; S.Save(); };
        CoreAutopsy.Enabled = S.AutopsyOn;
        _tunIpv6 = !Physical.Ipv6DisabledInSystem();
        Resolver.Preferred = () => S.DohUrl() == "local" ? DnsChoice.List[DnsChoice.Preferred].Url : S.DohUrl();
        Subscriptions.TunnelProven = () => State == TunnelState.Connected && ChannelProven;
        SystemProxy.HealStale(Settings.ProxyPort);
        var healed = SystemProxy.HealAnyDead(KeepEnvPort);
        Journal.Event($"🚀 ZEN NITRO {Subscriptions.Version} для {Subscriptions.Os} · ядра: sing-box {Box.Version()}, Xray {Xray.Version()}, AWG {AwgEngine.Build}, zapret2 · {Physical.Describe()}");
        if (healed != null) Journal.Event($"🩹 Автолечение сети: снят мёртвый {healed}");
        if (!_tunIpv6) Journal.Event("ℹ IPv6 в системе выключен — TUN поднимается без IPv6-адреса");
        Journal.Event($"🧠 ZEN NEURO: {(S.NeuroOn ? "на линии" : "выключена")} · {Neuro.Stats()}");
        var foreign = Physical.ForeignVpn();
        if (foreign.Count > 0)
            Journal.Warn($"Работает чужой VPN-адаптер: {string.Join(", ", foreign)} — выключите его перед подключением, иначе два TUN подерутся за маршруты (кнопка «Выбить чужих VPN» в настройках)");
    }

    private int KeepEnvPort => S.Compat3067 && S.ProxyEnv ? 3067 : 0;

    private void Notify() => Changed?.Invoke();
    private void SetStage(string s) { Stage = s; Notify(); }
    private void SetState(TunnelState st) { State = st; Notify(); }

    public void SaveSettings() { CoreAutopsy.Enabled = S.AutopsyOn; S.Save(); }
    public void SetWarp(WarpAccount a) { WarpAcc = a; Notify(); }
    public void SaveNodes() { Store.SaveNodes(Nodes); NodesChanged?.Invoke(); }
    public void SaveAwg() { Store.SaveAwg(Awg); NodesChanged?.Invoke(); }

    public Node? Selected => Nodes.FirstOrDefault(n => n.Key == S.SelKey) ?? Nodes.FirstOrDefault(n => !n.Gone && n.Supported());
    public IEnumerable<Node> Visible => Nodes.Where(n => !S.HiddenNodes.Contains(n.Key));

    public void Select(Node n)
    {
        S.SelKey = n.Key; S.Engine = 0; S.Save(); Notify();
        if (On) _ = ReconnectAsync("смена ноды");
    }

    public void SelectAwg(int i)
    {
        S.SelAwg = i; S.Engine = 1; S.Save(); Notify();
        if (On) _ = ReconnectAsync("смена профиля AWG");
    }

    public string ModeText()
    {
        if (S.Engine == 2) return $"Через телефон ({S.PhoneHost}:{S.PhonePort})";
        if (S.VpnOn && S.DpiOn) return "VPN + DPI-щит";
        if (!S.VpnOn && S.DpiOn) return "Режим DPI-щита";
        return S.TunnelMode switch { "proxy" => "Режим прокси", "tun+proxy" => "Режим VPN + прокси", _ => "Режим VPN" };
    }

    public bool WarpOn => S.WarpAi || S.WarpAll || _warpOverride;

    // ------------------------------------------------------------ подписки
    public async Task RefreshSubsAsync(bool ping = true)
    {
        if (Loading) return;
        Loading = true; Notify();
        var b = Journal.Begin("📥 Обновляю подписки");
        try
        {
            var fresh = await Subscriptions.LoadAllAsync(S.Subs, S.ManualLinks, S.WlLinks);
            lock (Subscriptions.Report) foreach (var r in Subscriptions.Report) b.Line(r, LogKind.Parse);
            lock (Subscriptions.Unparsed) if (Subscriptions.Unparsed.Count > 0) b.Line($"⚠️ Не разобрано ссылок: {Subscriptions.Unparsed.Count} — {string.Join("; ", Subscriptions.Unparsed.Take(5))}");
            if (Subscriptions.SubDns.Length > 0) S.AutoDns = Subscriptions.SubDns;
            S.Save();
            if (fresh.Count == 0 && Nodes.Count > 0)
            {
                b.End(false, "новых нод нет — оставляю прежний список");
                return;
            }
            var old = Nodes.GroupBy(n => n.Key).ToDictionary(g => g.Key, g => g.First());
            var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            foreach (var n in fresh)
                if (old.TryGetValue(n.Key, out var o))
                { n.Ping = o.Ping; n.PingAt = o.PingAt; n.PingExact = o.PingExact; n.LastOkAt = o.LastOkAt; n.SilentTries = o.SilentTries; }
            var freshKeys = fresh.Select(n => n.Key).ToHashSet();
            var subsNow = fresh.Select(n => n.Sub).ToHashSet();
            foreach (var o in Nodes.Where(o => !freshKeys.Contains(o.Key) && subsNow.Contains(o.Sub) && o.Sub != "Свои ссылки"))
            {
                if (!o.Gone) { o.Gone = true; o.GoneAt = now; }
                if (now - o.GoneAt < 3 * 86400_000L) fresh.Add(o);
            }
            Nodes = fresh;
            SaveNodes();
            b.End(true, $"нод: {Nodes.Count(n => !n.Gone)}" + (Subscriptions.LastAgent.Length > 0 ? $" · ответили: {Subscriptions.LastAgent}" : ""));
            if (ping) await PingAllAsync();
        }
        catch (Exception e) { b.End(false, e.Message); }
        finally { Loading = false; Notify(); }
    }

    public async Task PingAllAsync(Action<Node>? onEach = null)
    {
        var list = Visible.Where(n => !n.Gone).ToList();
        await Probe.PingAll(list, false, n => { onEach?.Invoke(n); NodesChanged?.Invoke(); });
        foreach (var p in Awg) p.Ping = await Probe.TcpPing(p.EndpointHost, 443, 1500);
        SaveNodes();
        Journal.Event($"📶 Пинг: живых {list.Count(n => n.Ping is > 0 and < 900)} из {list.Count}");
    }

    public Node? BestByPing() =>
        RankByRules(Visible.Where(n => !n.Gone && n.Supported() && (n.Ping is > 0 and < 900 || n.LastOkAt > 0))).FirstOrDefault();

    // ПОРЯДОК НОД — ПО ПРАВИЛАМ, БЕЗ НЕЙРОСЕТИ (06.12.2026). Оператор: «убрать у
    // нейронки возможность дёргать ноды». Нода, что недавно вставала, — первой,
    // дальше по пингу. Каскад включает сам человек (AutoSwitchNode).
    private static IEnumerable<Node> RankByRules(IEnumerable<Node> nodes) =>
        nodes.OrderByDescending(n => n.LastOkAt).ThenBy(n => n.Ping is > 0 and < 900 ? n.Ping : 9999);

    public string AddFromText(string text)
    {
        var added = 0; var subs = 0; var awg = 0;
        foreach (var raw in text.Replace("\r", "").Split('\n'))
        {
            var t = raw.Trim();
            if (t.Length == 0) continue;
            if (t.StartsWith("http://") || t.StartsWith("https://"))
            {
                if (S.Subs.Any(s => s.Url == t)) continue;
                var host = Uri.TryCreate(t, UriKind.Absolute, out var u) ? u.Host : "подписка";
                S.Subs.Add(new Subscription { Name = host, Url = t }); subs++;
            }
            else if (Links.LooksLikeLink(t))
            {
                if (!S.ManualLinks.Contains(t)) { S.ManualLinks.Add(t); added++; }
            }
        }
        if (AwgParser.ParseAny(text) is { } p) { Awg.Add(p); SaveAwg(); awg++; }
        S.Save();
        return $"подписок +{subs}, ссылок +{added}, AWG +{awg}";
    }

    // ------------------------------------------------------------ подключение
    public async Task ConnectAsync()
    {
        _userStop = false;
        _forceXray = null; _fragOverride = null; _armorOverride = null; _warpOverride = false;
        var cts = new CancellationTokenSource();
        _cts = cts;
        await _op.WaitAsync();
        try
        {
            if (cts.IsCancellationRequested || _userStop) return;
            await ConnectCoreAsync(false, cts.Token);
        }
        finally
        {
            _op.Release();
            if (_userStop) await Task.Run(() => StopAll(releaseKs: true));
        }
    }

    public async Task DisconnectAsync()
    {
        _userStop = true;
        _cts?.Cancel();
        _watch?.Cancel();
        CancelFailClosedTimer();
        SetStage("Отключаю…");
        await Task.Run(() => StopAll(releaseKs: true));
        ShaperSay(Shaper.End(_traffic)); _shapeOverride = null;
        _forceXray = null; _fragOverride = null; _armorOverride = null; _warpOverride = false;
        SetState(TunnelState.Off);
        SetStage("");
        Journal.Event("⏹ Отключено");
    }

    public async Task ReconnectAsync(string why)
    {
        if (_userStop) return;
        var cts = new CancellationTokenSource();
        _cts = cts;
        await _op.WaitAsync();
        try
        {
            if (_userStop || cts.IsCancellationRequested) return;
            Journal.Event($"🔁 Переподъём: {why}");
            await ConnectCoreAsync(true, cts.Token);
        }
        finally
        {
            _op.Release();
            if (_userStop) await Task.Run(() => StopAll(releaseKs: true));
        }
    }

    public void ReleaseKillSwitch()
    {
        CancelFailClosedTimer();
        if (_ks.Engaged)
        {
            _ks.Release();
            Journal.Event("🔓 Блок трафика (WFP) снят вручную");
            Notify();
        }
    }

    private void StopAll(bool releaseKs)
    {
        _watch?.Cancel();
        Box.Stop(); Xray.Stop(); AwgCore.Stop(); Zapret.Stop();
        _trafTot = 0;
        SystemProxy.Clear();
        _compat3067Active = false;
        if (releaseKs)
        {
            CancelFailClosedTimer();
            _ks.Release();
        }
        Up = Down = 0; Ping = -1; ChannelProven = false; WarpLive = false;
        Active = null; ActiveAwg = null;
    }

    private void CancelFailClosedTimer()
    {
        try { _fcTimer?.Cancel(); } catch { }
        _fcTimer = null;
    }

    // Fail-closed окно переподъёма (спец. п. 2.3 и README п. 1):
    // ставим WFP-блок ДО остановки старого ядра; без kill switch держим не дольше 90 с.
    private void EngageFailClosed(bool temporary, string reason)
    {
        var exes = new[] { Paths.SingBox, Paths.Xray, Paths.Awg, Paths.Winws2, Environment.ProcessPath ?? "" };
        if (_ks.Engaged)
        {
            if (!temporary) CancelFailClosedTimer();
            return;
        }
        if (!_ks.Engage(exes))
        {
            if (S.KillSwitch) Journal.Error($"Kill switch не включился: {_ks.LastError}");
            return;
        }
        Journal.Warn(temporary
            ? $"🛡 Fail-closed (WFP): трафик заперт на время {reason} (до 90 с, без утечки)"
            : $"🛑 Kill switch (WFP): трафик заблокирован — {reason}");
        Notify();
        if (temporary)
        {
            CancelFailClosedTimer();
            var cts = new CancellationTokenSource();
            _fcTimer = cts;
            _ = Task.Run(async () =>
            {
                try
                {
                    await Task.Delay(90_000, cts.Token);
                    if (!cts.IsCancellationRequested && _ks.Engaged && !S.KillSwitch)
                    {
                        _ks.Release();
                        Journal.Warn("⏳ Fail-closed снят через 90 с (kill switch выключен) — трафик отпущен напрямую");
                        Notify();
                    }
                }
                catch { }
            });
        }
    }

    private async Task ConnectCoreAsync(bool reconnect, CancellationToken ct)
    {
        // Главное правило fail-closed (спец. п. 2.3): при переподключении, смене ноды
        // или падении ядра в режиме TUN СНАЧАЛА ставим WFP-блок, и только ПОТОМ гасим
        // старый туннель. Щели для утечки нет физически.
        var useTun = S.VpnOn && (S.Engine != 0 || S.TunnelMode != "proxy");
        if (reconnect && useTun && !_userStop)
            EngageFailClosed(temporary: !S.KillSwitch, reason: "переподъёма");

        await Task.Run(() => StopAll(releaseKs: false)).ConfigureAwait(false);
        var healed = SystemProxy.HealAnyDead(KeepEnvPort);
        if (healed != null) Journal.Event($"🩹 Автолечение сети: снят мёртвый {healed}");
        CoreTrail.Reset();
        Neuro.ResetSession();
        SetState(reconnect ? TunnelState.Reconnecting : TunnelState.Connecting);

        if (!Physical.Online())
        {
            var nc = await NetCheck.CheckAsync(2000, ct);
            if (!nc.Alive)
            {
                SetState(TunnelState.NoNet); SetStage("Нет сети");
                Journal.Warn($"Нет сети ({NetCheck.NetsLine()}) — жду появления");
                StartWatch();
                return;
            }
            if (nc.SwitchedAdapter) Journal.Event($"🔀 NetCheck нашёл живой адаптер: {nc.SwitchedTo}");
        }

        bool ok;
        try
        {
            if (S.Engine == 2) ok = await StartPhoneTunnelAsync(ct);
            else if (!S.VpnOn && S.DpiOn) ok = await StartShieldOnlyAsync(ct);
            else if (S.Engine == 1) ok = await StartAwgAsync(ct);
            else ok = await StartBoxCascadeAsync(ct);
        }
        catch (OperationCanceledException) { ok = false; }
        if (ct.IsCancellationRequested || _userStop) return;

        if (ok)
        {
            Since = DateTime.Now;
            SetState(TunnelState.Connected);
            SetStage("");
            CancelFailClosedTimer();
            if (Blocked) { _ks.Release(); Journal.Event("🔓 Блок трафика (WFP) снят — туннель проверен и жив"); }
            if (Brain.HasPending) Brain.Recovered();
            StartWatch();
            _ = Task.Run(AfterConnectAsync);
        }
        else
        {
            SetState(TunnelState.Dead);
            SetStage("Нет связи");
            if (S.KillSwitch && !_userStop)
                EngageFailClosed(temporary: false, reason: "туннель лежит");
            else if (!S.AutoRe && Blocked)
            {
                CancelFailClosedTimer();
                _ks.Release();
                Journal.Warn("🔓 Туннель не поднялся, kill switch выключен — трафик отпущен напрямую");
            }
            if (S.AutoRe && !_userStop) StartWatch();
        }
    }

    private async Task<bool> StartShieldOnlyAsync(CancellationToken ct)
    {
        var b = Journal.Begin($"🛡 Щит без VPN · {ZapretEngine.Presets[Math.Clamp(S.DpiStrat, 0, 5)].Name}");
        SetStage("Поднимаю щит zapret2…");
        _zIf = 0; _zExclude = "";
        var ok = await Task.Run(() => Zapret.Start(S.DpiStrat, 0, "", l => b.Line(l)), ct);
        b.End(ok, ok ? "щит работает" : Zapret.LastError);
        ChannelProven = ok;
        return ok;
    }

    // Режим «Через телефон (USB/Wi-Fi)» — порт Android 3.9.5 PcTunnel.kt.
    private async Task<bool> StartPhoneTunnelAsync(CancellationToken ct)
    {
        var host = S.PhoneHost.Trim();
        if (host.Length == 0) { Journal.Error("Не указан IP телефона (Настройки → Ядро туннеля → Через телефон)"); return false; }
        var b = Journal.Begin($"📱 Туннель через телефон · {host}:{S.PhonePort} · {S.TunnelMode}");
        var proxyMode = S.TunnelMode == "proxy";
        var mixedExists = proxyMode || S.TunnelMode == "tun+proxy";
        var sysProxy = S.SystemProxy && mixedExists;
        var auth = S.LocalAuth && !sysProxy;
        var compat = S.Compat3067 && PortPool.Free(3067);

        _probePort = PortPool.ClaimRandom(30000, 20000);
        _probeUser = "p" + PortPool.Token(6); _probePass = PortPool.Token(16);
        Box.Clash.Claim();

        var po = new PcTunnelConfig.Options
        {
            PhoneHost = host, PhonePort = S.PhonePort > 0 ? S.PhonePort : 2080,
            PhoneUser = S.PhoneUser, PhonePass = S.PhonePass,
            TunStack = S.TunStack, TunIpv6 = _tunIpv6,
            ProxyMode = proxyMode, LocalProxy = S.TunnelMode == "tun+proxy",
            StartBlocked = true,
            ClashPort = Box.Clash.Port, ClashSecret = Box.Clash.Secret,
            ProbePort = _probePort, ProbeUser = _probeUser, ProbePass = _probePass,
            LocalUser = auth ? S.LocalUser : "", LocalPass = auth ? S.LocalPass : "",
            Compat3067 = compat
        };

        var sok = false;
        for (var attempt = 0; attempt < 3 && !ct.IsCancellationRequested; attempt++)
        {
            po.TunName = Physical.TunNames[_tunIdx % Physical.TunNames.Length];
            po.TunIpv6 = _tunIpv6;
            Physical.TunName = po.TunName;
            var cfg = PcTunnelConfig.Build(po);
            SetStage(proxyMode ? "Поднимаю прокси через телефон…" : $"Поднимаю TUN {po.TunName} через телефон…");
            sok = await Task.Run(() => Box.Start(cfg, l => b.Line(l)), ct);
            if (sok || proxyMode) break;
            if (Box.GhostAdapter)
            {
                var removed = TunJanitor.RemoveGhosts();
                _tunIdx++;
                b.Line($"🧹 Адаптер {po.TunName} занят «призраком»" + (removed.Count > 0 ? $" — убрал {removed.Count}" : "") +
                       $", пробую {Physical.TunNames[_tunIdx % Physical.TunNames.Length]}");
                continue;
            }
            if (Box.Ipv6Refused && _tunIpv6)
            {
                _tunIpv6 = false;
                b.Line("ℹ Система не дала IPv6-адрес на TUN — поднимаю без IPv6");
                continue;
            }
            break;
        }
        if (!sok || ct.IsCancellationRequested) { b.End(false, ct.IsCancellationRequested ? "отменено" : Box.LastError); await StopEnginesAsync(); return false; }

        _compat3067Active = compat;
        if (sysProxy) { SystemProxy.Set($"127.0.0.1:{Settings.ProxyPort}", false); b.Line("🌐 Системный прокси → 127.0.0.1:" + Settings.ProxyPort); }
        ApplyEnv(compat, mixedExists, auth, b);

        for (var i = 1; i <= 3; i++)
        {
            if (ct.IsCancellationRequested) break;
            SetStage($"Проверяю прокси телефона… ({i}/3)");
            var ms = await ProbeAsync(8);
            if (ms > 0)
            {
                if (!await Box.Clash.SelectAsync(SingBoxConfig.SelectorTag, "zen"))
                {
                    b.End(false, "Clash API не переключил selector block → zen");
                    await StopEnginesAsync();
                    return false;
                }
                ActiveViaXray = false; Ping = ms; ChannelProven = true;
                b.End(true, $"туннель через телефон жив, {ms} мс (fail-closed открыт)");
                return true;
            }
            await Task.Delay(700, ct);
        }
        b.End(false, $"телефон {host}:{S.PhonePort} не отвечает — проверьте USB-модем и пароль раздачи");
        await StopEnginesAsync();
        return false;
    }

    private async Task<bool> StartAwgAsync(CancellationToken ct)
    {
        if (Awg.Count == 0) { Journal.Error("Профилей AWG нет — добавьте .conf или vpn:// ссылку"); return false; }
        var p = Awg[Math.Clamp(S.SelAwg, 0, Awg.Count - 1)];
        var b = Journal.Begin($"🔐 AWG · {p.Display()}");
        SetStage("Поднимаю AmneziaWG…");
        if (S.DpiOn) { _zIf = Physical.IfIndex(); _zExclude = ""; await Task.Run(() => Zapret.Start(S.DpiStrat, _zIf, "", l => b.Line(l)), ct); }
        var ok = await Task.Run(() => AwgCore.Start(p, l => b.Line(l)), ct);
        if (!ok) { b.End(false, AwgCore.LastError); return false; }
        SetStage("Жду рукопожатия…");
        for (var i = 0; i < 12 && !AwgCore.HandshakeFresh(); i++) await Task.Delay(500, ct);
        b.Line(AwgCore.HandshakeFresh() ? "✅ Рукопожатие прошло" : "⚠️ Рукопожатия нет за 6 с — проверяю канал");
        var ms = await CheckDirectAsync();
        if (ms <= 0) { b.End(false, "канал не отвечает"); await Task.Run(() => AwgCore.Stop()); return false; }
        ActiveAwg = p; Ping = ms; ChannelProven = true;
        b.End(true, $"канал жив, {ms} мс");
        return true;
    }

    private static async Task<int> CheckDirectAsync()
    {
        using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(8) };
        foreach (var url in new[] { "http://www.gstatic.com/generate_204", "http://cp.cloudflare.com/generate_204" })
        {
            var t = Environment.TickCount64;
            try
            {
                using var r = await http.GetAsync(url);
                if ((int)r.StatusCode is 204 or 200) return (int)Math.Max(1, Environment.TickCount64 - t);
            }
            catch { }
            await Task.Delay(500);
        }
        return -1;
    }

    private async Task<bool> StartBoxCascadeAsync(CancellationToken ct)
    {
        var first = Selected;
        if (first == null) { Journal.Error("Нод нет — добавьте подписку или ссылку"); return false; }
        var candidates = new List<Node> { first };
        if (S.AutoSwitchNode)
            candidates.AddRange(RankByRules(
                Visible.Where(n => n != first && !n.Gone && n.Supported() && (n.Ping is > 0 and < 900 || n.LastOkAt > 0))).Take(3));

        var net = Physical.Kind();
        _pqTried.Clear();
        foreach (var n in candidates)
        {
            ct.ThrowIfCancellationRequested();
            var useXray = _forceXray ?? CoreSelector.UseXray(n, S.CoreChoice);
            if (CoreSelector.XrayHandles(n)) useXray = true;
            var ok = await TryNodeAsync(n, useXray, ct);
            if (!ct.IsCancellationRequested) ShaperSay(Shaper.Handshake(ok, _traffic));
            if (!ok && !ct.IsCancellationRequested && CoreSelector.BothPossible(n) && !CoreSelector.XrayHandles(n))
            {
                Journal.Event($"↩ Откат: «{n.Name}» — на {(useXray ? "sing-box" : "Xray")}");
                ok = await TryNodeAsync(n, !useXray, ct);
                if (!ct.IsCancellationRequested) ShaperSay(Shaper.Handshake(ok, _traffic));
            }
            if (!ct.IsCancellationRequested) Neuro.NodeOutcome(net, n, ok);
            if (ok) return true;
            if (n != candidates[^1]) Journal.Event("🔀 Перехожу на следующую ноду (порядок — нейросеть + пинг)");
        }
        return false;
    }

    private string Fp => S.TlsFpChoice switch { "ios" => "ios", "chrome" => "chrome", "firefox" => "firefox", _ => "edge" };

    // ------------------------------------------------------------ шейпер
    private static void ShaperSay(string? s) { if (s != null) Journal.Parse(s); }

    // Форма на это подключение. null — нода не шейпера (белые списки, группа
    // провайдера, AWG, броня выключена). Отпечаток во время заморозки не меняем:
    // ту же ноду поднимали меньше 10 мин назад — он прежний.
    private Shaper.Live? ChooseShape(Node n, bool viaXray, Journal.Block b)
    {
        if (!(_armorOverride ?? S.Armor)) return null;
        var userHeavy = S.TlsFpChoice is "chrome" or "firefox" || _pq;
        var sp = Shaper.SpaceOf(n, S.AntiMl, userHeavy, viaXray);
        if (sp == null) return null;
        var bas = Shaper.Base(S.TlsFpChoice, _fragOverride ?? S.FragOn, S.MuxOn, userHeavy, S.Reroll);
        var ctx = Shaper.Context(Physical.Kind(), sp.Cls, DateTime.Now.Hour);
        var key = $"{n.Addr}:{n.Port}";
        var lockFp = _shapeNode == key && DateTime.Now - _shapeAt < TimeSpan.FromMinutes(10);
        var last = lockFp ? Shaper.ShapeOf(_shapeLast) : null;
        Shaper.Shape shape;
        if (_shapeOverride != null)
        {
            shape = Shaper.Clamp(_shapeOverride, sp, bas);
            _shapeOverride = null;
            b.Line($"🧬 Форма от шейпера: {shape.Text(sp)}", LogKind.Parse);
        }
        else
        {
            Shaper.Pick? pick = null;
            if (S.ShaperMode != "off")
                try { pick = Shaper.PickFrom(Shaper.Load(), ctx, sp, bas, last, lockFp, force: false, new Random()); }
                catch (Exception e) { b.Line($"🧬 Шейпер споткнулся: {e.Message} — иду с твоими настройками"); }
            shape = Shaper.Clamp(lockFp && last != null ? bas with { Fp = last.Fp } : bas, sp, bas);
            if (pick != null)
            {
                if (S.ShaperMode == "auto") { shape = pick.Shape; b.Line($"🧬 Шейпер: {shape.Text(sp)} — {pick.Why}", LogKind.Parse); }
                else b.Line($"🧬 Шейпер советует: {pick.Shape.Text(sp)} — {pick.Why}. Подбирать сам — Настройки → ZEN NEURO", LogKind.Parse);
            }
        }
        _shapeNode = key; _shapeAt = DateTime.Now; _shapeLast = shape.Key;
        return new Shaper.Live(ctx, shape, sp, bas);
    }

    // ПЕРЕСБОРКА ПАКЕТОВ НА ЛЕТУ: канал замёрз — новая форма. Через Xray — его
    // перезапуск с новой формой на том же порту (TUN и нода те же); через sing-box
    // — переподъём с новой формой (отпечаток тот же). 0 — нечего пересобирать,
    // 1 — Xray перезапущен, 2 — идёт переподъём.
    private async Task<int> ReshapeAsync(string who, bool allowReconnect, bool froze = true)
    {
        var lv = Shaper.Current;
        if (lv == null || !lv.Space.AnyLive || Active == null) return 0;
        var viaX = ActiveViaXray && _xrayBase != null;
        if (!viaX && !allowReconnect) return 0;
        var rs = Shaper.Reshape(_traffic, froze: froze);
        if (rs == null) return 0;
        foreach (var l in rs.Say) Journal.Parse(l);
        if (viaX)
        {
            var cfg = (JsonObject)_xrayBase!.DeepClone();
            Shaper.ApplyXray(cfg, rs.Shape, lv.Space);
            _lastXrayCfg = (JsonObject)cfg.DeepClone();
            _shapeLast = rs.Shape.Key; _shapeAt = DateTime.Now;
            await Box.Clash.CloseAllConnectionsAsync();
            var ok = await Task.Run(() => Xray.Start(cfg, l => Journal.Core(l), keepPort: true));
            Journal.Log(ok ? $"🧬 {who}: Xray с новой формой — на том же порту, TUN не рвали" : $"🧬 Xray с новой формой не встал: {Xray.LastError}");
            if (!ok) { await ReconnectAsync("шейпер: Xray не встал"); return 2; }
            return 1;
        }
        _shapeOverride = rs.Shape;
        await ReconnectAsync($"{who}: пересборка пакетов (новая форма шейпера, нода та же)");
        return 2;
    }

    // Пересобрать пакеты сейчас (терминал «shaper now»): прошлую форму не судим как замёрзшую.
    public async Task<string> ReshapeNowAsync()
    {
        if (S.ShaperMode != "auto") return "шейпер не подбирает сам — включи: shaper auto";
        if (Shaper.Current == null) return "пересобирать нечего: туннель не поднят или нода не шейпера (белые списки, группа провайдера, AWG, TUIC, броня выкл)";
        if (!Shaper.Current.Space.AnyLive && !ActiveViaXray) return "у этой ноды через sing-box на лету крутить нечего — новая форма будет при следующем подъёме";
        return await ReshapeAsync("по просьбе", allowReconnect: true, froze: false) switch
        {
            1 => "пересобрал: Xray с новой формой на том же порту, TUN не рвали — shaper покажет форму",
            2 => "пересобираю: переподъём с новой формой, нода та же",
            _ => "новой формы не нашлось — оставил как есть"
        };
    }

    private async Task<bool> TryNodeAsync(Node n, bool viaXray, CancellationToken ct, bool pqRetry = false)
    {
        var b = Journal.Begin($"🔌 {n.Badge()} · {n.Name} · {(viaXray ? "Xray → sing-box" : "sing-box")} · {S.TunnelMode}");
        CoreAutopsy.NodeHost = n.Addr;
        CoreAutopsy.NodeSniName = n.Sni.Length > 0 ? n.Sni : n.Host;

        SetStage("Ищу адрес сервера…");
        var ip = await Resolver.ResolveAsync(n.Addr, ct);
        if (ip == null) { b.End(false, $"адрес {n.Addr} не найден"); return false; }
        if (ip != n.Addr) b.Line($"🔎 {n.Addr} → {ip}");

        if (S.DpiOn)
        {
            _zIf = S.TunnelMode == "proxy" ? 0 : Physical.IfIndex();
            _zExclude = S.ChainDpi ? "" : ip;
            var zok = await Task.Run(() => Zapret.Start(S.DpiStrat, _zIf, _zExclude, l => b.Line(l)), ct);
            if (!zok) b.Line($"⚠️ Щит не поднялся: {Zapret.LastError}");
        }

        var pqKey = LightHello.PqKey(n);
        _pq = (n.Pbk.Length > 0 || n.Raw.Length > 0) && (pqRetry || S.PqNodes.Contains(pqKey));
        var heavy = S.TlsFpChoice is "chrome" or "firefox" || _pq;
        var pqHit = false;
        void CoreLine(string l) { if (!_pq && LightHello.PqRefused(l)) pqHit = true; b.Line(l); }

        // Форма пакетов от шейпера (нарезка, переброс, mux/xmux, прыжки UDP, отпечаток).
        var lv = ChooseShape(n, viaXray, b);
        var fp = lv is { Space.Fp: true } ? Shaper.FpForCore(lv.Shape, Fp) : Fp;
        if (_pq) { fp = "chrome"; b.Line(pqRetry ? "🔑 Пробую ту же ноду с полным Chrome (X25519MLKEM768)" : "🔑 Сервер этой ноды требует постквантовое приветствие (REALITY ≥ 26.9) — полный Chrome с X25519MLKEM768"); }
        ShaperSay(lv != null ? Shaper.Begin(lv, lv.Shape != lv.Base, _traffic) : Shaper.End(_traffic));

        if (viaXray)
        {
            SetStage("Поднимаю Xray…");
            var xo = new XrayConfig.XOptions
            {
                Armor = _armorOverride ?? S.Armor, AntiMl = S.AntiMl, Reroll = S.Reroll,
                Fingerprint = fp, AllowHeavy = heavy, Pq = _pq,
                MuxOn = S.MuxOn, FragOn = _fragOverride ?? S.FragOn, FrontDomain = S.WlMode && n.Frontable() ? S.WlDomain : "",
                Bait = AwgBait.FromProfiles(Awg)
            };
            JsonObject xcfg;
            try { xcfg = XrayConfig.Build(n, xo); }
            catch (Exception e) { b.End(false, "конфиг Xray: " + e.Message); await StopEnginesAsync(); return false; }
            _xrayBase = (JsonObject)xcfg.DeepClone();
            if (lv != null) Shaper.ApplyXray(xcfg, lv.Shape, lv.Space);
            _lastXrayCfg = (JsonObject)xcfg.DeepClone();
            if (n.Raw.Length > 0) b.Line($"⚖ Группа провайдера: {XrayConfig.GroupEndpoints(n, 30).Count} серверов, Xray сам выбирает живой");
            var xok = await Task.Run(() => Xray.Start(xcfg, CoreLine), ct);
            if (!xok || ct.IsCancellationRequested) { b.End(false, ct.IsCancellationRequested ? "отменено" : Xray.LastError); await StopEnginesAsync(); return false; }
        }

        var proxyMode = S.TunnelMode == "proxy";
        var mixedExists = proxyMode || S.TunnelMode == "tun+proxy" || S.LanProxy;
        var sysProxy = S.SystemProxy && mixedExists;
        var auth = S.LocalAuth && !sysProxy;
        var compat = S.Compat3067 && PortPool.Free(3067);
        if (S.LanProxy && S.LanPass.Length == 0) { S.LanPass = Settings.NewSecret(); S.Save(); }

        _probePort = PortPool.ClaimRandom(30000, 20000);
        _probeUser = "p" + PortPool.Token(6); _probePass = PortPool.Token(16);
        Box.Clash.Claim();
        var bo = new BoxOptions
        {
            Node = n, Geo = S.Geo, AdBlock = S.AdBlock, Ipv6 = S.Ipv6, Armor = _armorOverride ?? S.Armor,
            AntiMl = S.AntiMl, FakeIp = S.FakeIp, StartBlocked = true,
            ViaXray = viaXray, XrayPort = Xray.Port, XrayUser = Xray.User, XrayPass = Xray.Pass,
            ProxyMode = proxyMode, LocalProxy = S.TunnelMode == "tun+proxy",
            FrontDomain = S.WlMode && n.Frontable() ? S.WlDomain : "",
            HyDown = S.HyBoost ? S.HyDown : 0, HyUp = S.HyBoost ? S.HyUp : 0,
            BypassApps = S.BypassApps, DirectProcesses = viaXray ? new[] { OperatingSystem.IsWindows() ? "xray.exe" : "xray" } : Array.Empty<string>(),
            UserBlock = S.UserBlock, UserProxy = S.UserProxy, UserDirect = S.UserDirect,
            LanProxy = S.LanProxy, LanUser = S.LanUser, LanPass = S.LanPass,
            LocalUser = auth ? S.LocalUser : "", LocalPass = auth ? S.LocalPass : "",
            DohUrl = S.DohUrl(), DirectDohUrl = S.DirectDohUrl(),
            ClashPort = Box.Clash.Port, ClashSecret = Box.Clash.Secret,
            ProbePort = _probePort, ProbeUser = _probeUser, ProbePass = _probePass,
            TunStack = S.TunStack, BlockQuic = S.BlockQuic, Fingerprint = fp, AllowHeavy = heavy, Pq = _pq,
            RulesDir = Paths.Rules, ServerIp = ip,
            Warp = WarpAcc, WarpAll = S.WarpAll, WarpAi = S.WarpAi || _warpOverride,
            TunIpv6 = _tunIpv6, Compat3067 = compat
        };
        var targetTag = SingBoxConfig.TargetOutbound(bo);

        var sok = false;
        for (var attempt = 0; attempt < 3 && !ct.IsCancellationRequested; attempt++)
        {
            bo.TunName = Physical.TunNames[_tunIdx % Physical.TunNames.Length];
            bo.TunIpv6 = _tunIpv6;
            Physical.TunName = bo.TunName;
            JsonObject cfg;
            try { cfg = SingBoxConfig.Build(bo); }
            catch (Exception e) { b.End(false, "конфиг sing-box: " + e.Message); await StopEnginesAsync(); return false; }
            if (lv != null && !viaXray) Shaper.ApplyBox(cfg, lv.Shape, lv.Space);
            SetStage(proxyMode ? "Поднимаю прокси…" : $"Поднимаю TUN {bo.TunName}…");
            sok = await Task.Run(() => Box.Start(cfg, CoreLine), ct);
            if (sok || proxyMode) break;
            if (Box.GhostAdapter)
            {
                var removed = TunJanitor.RemoveGhosts();
                _tunIdx++;
                b.Line($"🧹 Адаптер {bo.TunName} занят «призраком» прошлого запуска" +
                       (removed.Count > 0 ? $" — убрал {removed.Count} ({string.Join(", ", removed)})" : "") +
                       $", пробую имя {Physical.TunNames[_tunIdx % Physical.TunNames.Length]}");
                continue;
            }
            if (Box.Ipv6Refused && _tunIpv6)
            {
                _tunIpv6 = false;
                b.Line("ℹ Система не дала IPv6-адрес на TUN — поднимаю без IPv6 (IPv6 и так режется правилом)");
                continue;
            }
            break;
        }
        if (!sok || ct.IsCancellationRequested) { b.End(false, ct.IsCancellationRequested ? "отменено" : Box.LastError); await StopEnginesAsync(); return false; }

        _compat3067Active = compat;
        if (sysProxy) { SystemProxy.Set($"127.0.0.1:{Settings.ProxyPort}", false); b.Line("🌐 Системный прокси → 127.0.0.1:" + Settings.ProxyPort + " (⚠️ без пароля — ограничение WinINet)"); }
        if (compat) b.Line("🔌 Вход 127.0.0.1:3067 для программ, настроенных под Karing (Antigravity и т. п.)");
        ApplyEnv(compat, mixedExists, auth, b);

        // Пока проверка не прошла, selector стоит на block (fail-closed, спец. п. 2.3).
        for (var i = 1; i <= 3; i++)
        {
            if (ct.IsCancellationRequested) break;
            SetStage($"Проверяю канал… ({i}/3)");
            var ms = await ProbeAsync(8);
            if (ms > 0)
            {
                if (!await Box.Clash.SelectAsync(SingBoxConfig.SelectorTag, targetTag))
                {
                    b.End(false, $"Clash API не переключил {SingBoxConfig.SelectorTag} → {targetTag}");
                    await StopEnginesAsync();
                    return false;
                }
                Active = n; ActiveViaXray = viaXray; Ping = ms; ChannelProven = true;
                if (pqRetry && !S.PqNodes.Contains(pqKey))
                {
                    S.PqNodes.Add(pqKey); if (S.PqNodes.Count > 500) S.PqNodes.RemoveAt(0); S.Save();
                    b.Line("🔑 Встала с полным Chrome — запомнил: этой ноде постквантовое приветствие сразу");
                }
                n.LastOkAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                SaveNodes();
                b.End(true, $"канал жив, {ms} мс (fail-closed → {targetTag})");
                return true;
            }
            if (pqHit) break;
            await Task.Delay(700, ct);
        }
        if (ct.IsCancellationRequested) { b.End(false, "отменено"); await StopEnginesAsync(); return false; }
        if (pqHit && _pqTried.Add(pqKey))
        {
            // Сервер подставил настоящий сайт: либо ему нужен постквантовый ключ
            // (REALITY ≥ 26.9), либо ключи ноды сменились. Та же нода с полным
            // Chrome это различит; запоминаем, только если встала.
            b.End(false, "сервер REALITY не узнал лёгкое приветствие (Xray ≥ 26.9 требует постквантовый ключ) — та же нода с полным Chrome");
            await StopEnginesAsync();
            return await TryNodeAsync(n, viaXray, ct, pqRetry: true);
        }
        b.Line("🩺 Канал молчит — разбираю линию:");
        var (lines, verdict) = await Probe.Line(n);
        foreach (var l in lines) b.Line(l, LogKind.Parse);
        b.End(false, verdict);
        await StopEnginesAsync();
        return false;
    }

    private void ApplyEnv(bool compat, bool mixedExists, bool auth, Journal.Block b)
    {
        if (!S.ProxyEnv) return;
        var url = compat ? SystemProxy.CompatUrl
                : mixedExists ? (auth ? $"http://{Uri.EscapeDataString(S.LocalUser)}:{Uri.EscapeDataString(S.LocalPass)}@127.0.0.1:{Settings.ProxyPort}" : $"http://127.0.0.1:{Settings.ProxyPort}")
                : "";
        if (url.Length == 0) return;
        SystemProxy.SetEnv(url);
        _envUrl = url;
        b.Line($"🧩 HTTP_PROXY/HTTPS_PROXY/ALL_PROXY → {(auth && !compat ? $"127.0.0.1:{Settings.ProxyPort} (с паролем)" : url)}, NO_PROXY — локальные адреса");
    }

    private Task StopEnginesAsync() => Task.Run(() => { Box.Stop(); Xray.Stop(); Zapret.Stop(); SystemProxy.Clear(); _compat3067Active = false; });

    public async Task<int> ProbeAsync(int timeoutSec = 6)
    {
        foreach (var url in new[] { "http://www.gstatic.com/generate_204", "http://cp.cloudflare.com/generate_204" })
        {
            try
            {
                using var http = NetHttp.ViaProxy(_probePort, _probeUser, _probePass, TimeSpan.FromSeconds(timeoutSec));
                var t = Environment.TickCount64;
                using var r = await http.GetAsync(url);
                if ((int)r.StatusCode is 204 or 200) return (int)Math.Max(1, Environment.TickCount64 - t);
            }
            catch { }
        }
        return -1;
    }

    private HttpClient PathClient(int sec) =>
        (S.Engine is 0 or 2) && S.VpnOn && Box.Running
            ? NetHttp.ViaProxy(_probePort, _probeUser, _probePass, TimeSpan.FromSeconds(sec))
            : new HttpClient(new SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(sec) };

    private async Task AfterConnectAsync()
    {
        await ExitInfoAsync();
        if (State != TunnelState.Connected || S.Engine != 0 || !S.VpnOn) return;

        if (WarpOn && WarpAcc is { Valid: true })
        {
            using var http = PathClient(10);
            var tr = await Warp.TraceAsync(http);
            WarpLive = tr?.warp == true;
            if (WarpLive) Journal.Ok($"✅ WARP на выходе работает: {tr!.Value.ip} · {tr.Value.loc}");
            else
            {
                Journal.Warn("WARP на выходе не поднялся (Cloudflare видит warp=off)" + (_warpOverride ? " — возвращаю выход ноды" : ""));
                if (_warpOverride) { _warpOverride = false; _ = ReconnectAsync("WARP не поднялся — выход ноды"); }
            }
            Notify();
            return;
        }

        if (!S.WarpAuto) return;
        using (var http = PathClient(10))
        {
            var blocked = await Warp.AiBlockedAsync(http);
            if (blocked != true) return;
        }
        Journal.Warn("ИИ-сервисы режут регион выхода ноды (OpenAI: unsupported_country) — включаю WARP для ИИ сам");
        if (await EnsureWarpAsync())
        {
            _warpOverride = true;
            _ = ReconnectAsync("авто-WARP для ИИ");
        }
    }

    public async Task<bool> EnsureWarpAsync()
    {
        if (WarpAcc is { Valid: true }) return true;
        var b = Journal.Begin("☁ Регистрация WARP");
        try
        {
            using var via = State == TunnelState.Connected ? PathClient(20) : null;
            var acc = await Warp.RegisterAsync(via);
            SetWarp(acc);
            b.End(true, $"адрес {acc.V4}, сервер {acc.EndpointIp}:{acc.EndpointPort}");
            return true;
        }
        catch (Exception e) { b.End(false, e.Message); return false; }
    }

    public async Task<bool> ToggleWarpAsync(bool on)
    {
        if (on && !await EnsureWarpAsync()) return false;
        S.WarpAi = on;
        if (!on) { S.WarpAll = false; _warpOverride = false; }
        S.Save();
        if (On) _ = ReconnectAsync(on ? "WARP для ИИ" : "WARP выключен");
        Notify();
        return true;
    }

    private async Task ExitInfoAsync()
    {
        try
        {
            using var http = PathClient(7);
            try
            {
                var o = J.ParseObj(await http.GetStringAsync("https://ipwho.is/?lang=ru"));
                ExitIp = o.S("ip");
                ExitPlace = string.Join(", ", new[] { o.S("country"), o.S("city") }.Where(x => x.Length > 0));
            }
            catch
            {
                var tr = await Warp.TraceAsync(http);
                if (tr == null) throw;
                ExitIp = tr.Value.ip; ExitPlace = tr.Value.loc;
            }
            Journal.Event($"🌍 Выход: {ExitPlace} · {ExitIp}");
            Notify();
        }
        catch (Exception e) { Journal.Warn($"Адрес выхода не узнал: {e.GetBaseException().Message}"); }
    }

    public async Task<List<string>> RestoreInternetAsync()
    {
        var done = new List<string>();
        await DisconnectAsync();
        done.Add("туннель отключён, ядра погашены, kill switch снят");
        if (_envUrl.Length > 0) { SystemProxy.ClearEnv(_envUrl); done.Add($"переменные прокси сняты ({_envUrl})"); _envUrl = ""; }
        var healed = SystemProxy.HealAnyDead();
        if (healed != null) done.Add("снят мёртвый " + healed);
        VpnCleaner.FlushDns();
        Resolver.Flush();
        done.Add("кеш DNS системы и свой сброшены");
        var ghosts = TunJanitor.RemoveGhosts();
        if (ghosts.Count > 0) done.Add($"убраны призраки адаптеров: {string.Join(", ", ghosts)}");
        Journal.Event("🌐 Вернуть интернет: " + string.Join("; ", done));
        return done;
    }

    // ------------------------------------------------------------ сторож + нейросеть + WatchBrain
    private void StartWatch()
    {
        _watch?.Cancel();
        var cts = new CancellationTokenSource();
        _watch = cts;
        _ = Task.Run(() => WatchLoop(cts.Token));
    }

    private readonly Dictionary<string, (long down, long since)> _connSeen = new();

    private async Task<int> Frozen16kAsync()
    {
        var conns = await Box.Clash.ConnectionsAsync();
        var now = Environment.TickCount64;
        var alive = new HashSet<string>();
        var frozen = 0;
        foreach (var c in conns)
        {
            alive.Add(c.Id);
            if (!_connSeen.TryGetValue(c.Id, out var seen) || seen.down != c.Down) { _connSeen[c.Id] = (c.Down, now); continue; }
            if (c.Port == 443 && c.Network == "tcp" && c.Up > 0 && c.Down is >= 14_000 and <= 24_000 && now - seen.since > 10_000) frozen++;
        }
        foreach (var id in _connSeen.Keys.Where(k => !alive.Contains(k)).ToList()) _connSeen.Remove(id);
        return frozen;
    }

    private async Task WatchLoop(CancellationToken ct)
    {
        long lastUp = 0, lastDown = 0;
        var fails = 0;
        var tick = 0;
        var lastRtt = Ping;
        var lastOk = true;
        var conns = 0;
        var frozen = 0;
        _connSeen.Clear();
        while (!ct.IsCancellationRequested)
        {
            try { await Task.Delay(1000, ct); } catch { return; }
            tick++;
            if (State is TunnelState.Dead or TunnelState.NoNet)
            {
                if (tick % 10 == 0 && S.AutoRe && !_userStop)
                {
                    var nc = await NetCheck.CheckAsync(2000, ct);
                    if (nc.Alive) { _ = ReconnectAsync("сеть вернулась — поднимаю заново"); return; }
                }
                continue;
            }
            if (State != TunnelState.Connected && State != TunnelState.ChannelLost) continue;

            var dead = ((S.Engine is 0 or 2) && S.VpnOn && !Box.Running) || (ActiveViaXray && !Xray.Running) ||
                       (S.Engine == 1 && S.VpnOn && !AwgCore.Running) || (S.DpiOn && !S.VpnOn && !Zapret.Running);
            if (dead)
            {
                Journal.Error("Ядро завершилось само");
                var useTun = S.VpnOn && (S.Engine != 0 || S.TunnelMode != "proxy");
                if (useTun && (S.KillSwitch || S.AutoRe))
                    EngageFailClosed(temporary: !S.KillSwitch, reason: "ядро упало");
                if (S.AutoRe && !_userStop) { _ = ReconnectAsync("ядро упало"); return; }
                SetState(TunnelState.Dead);
                continue;
            }

            if ((S.Engine is 0 or 2) && S.VpnOn)
            {
                var (up, down, c) = await Box.Clash.TrafficAsync();
                if (lastUp > 0 || lastDown > 0) { Up = Math.Max(0, up - lastUp); Down = Math.Max(0, down - lastDown); }
                lastUp = up; lastDown = down; conns = c;
                var tot = up + down; if (tot < _trafTot) _trafTot = 0; _traffic += tot - _trafTot; _trafTot = tot;
                if (tick % 5 == 0) frozen = await Frozen16kAsync();
            }
            else if (S.Engine == 1 && S.VpnOn)
            {
                var (rx, tx, _) = AwgCore.Stats();
                if (lastUp > 0 || lastDown > 0) { Up = Math.Max(0, tx - lastUp); Down = Math.Max(0, rx - lastDown); }
                lastUp = tx; lastDown = rx;
            }
            Notify();

            var period = S.NeuroOn ? 10 : 20;
            if (tick % period == 0 && S.VpnOn)
            {
                var ms = (S.Engine is 0 or 2) ? await ProbeAsync(6) : await CheckDirectAsync();
                lastOk = ms > 0;
                if (lastOk)
                {
                    lastRtt = ms; Ping = ms;
                    if (fails > 0 && State == TunnelState.ChannelLost) { SetState(TunnelState.Connected); Journal.Ok("✅ Связь вернулась"); }
                    if (fails > 0) ShaperSay(Shaper.Recovered());
                    if (Brain.HasPending) Brain.Recovered();
                    fails = 0;
                }
                else
                {
                    fails++;
                    Journal.Warn($"Канал не ответил ({fails}/3)");
                    if (fails == 1) SetState(TunnelState.ChannelLost);
                    if (fails == 2 && (S.Engine is 0 or 2) && !S.NeuroOn)
                    {
                        // Сначала пересборка пакетов через Xray (нода и TUN те же), иначе — встряска.
                        if (S.ShaperMode == "auto" && await ReshapeAsync("шейпер", allowReconnect: false) == 1) { }
                        else if (await Box.Clash.CloseAllConnectionsAsync())
                            Journal.Event("🔄 Сбросил зависшие соединения ядра (мягкая встряска)");
                    }
                }
            }

            if (S.NeuroOn && S.VpnOn && S.Engine != 2)
            {
                var (dials, opens) = CoreTrail.Counters();
                var sample = new LineSample(lastRtt, lastOk, fails, Down, Up, conns, dials, opens,
                    (DateTime.Now - Since).TotalMinutes, frozen, CoreTrail.ResetsPerMinute());
                var remedy = Neuro.Tick(Context(), sample, s => Journal.Log(s, LogKind.Parse));
                if (remedy is { } r && r != Remedy.Wait)
                {
                    _ = ApplyRemedyAsync(r);
                    if (r is not (Remedy.RespawnXray or Remedy.NextShieldPreset)) return;
                }
                if (fails >= 4 && S.AutoRe && !_userStop)
                {
                    var nc = await NetCheck.CheckAsync(2500, ct);
                    if (!nc.Alive) { SetState(TunnelState.NoNet); Journal.Warn($"Нет сети по всем адаптерам ({nc.Line()})"); continue; }
                    _ = ReconnectAsync("канал молчит 4 проверки подряд"); return;
                }
            }
            else if (fails >= 3 && S.VpnOn)
            {
                var nc = await NetCheck.CheckAsync(2500, ct);
                if (!nc.Alive)
                {
                    SetState(TunnelState.NoNet);
                    Journal.Warn($"Сеть не возит ни по одному адаптеру: {nc.Line()}");
                    continue;
                }
                if (nc.SwitchedAdapter) Journal.Event($"🔀 NetCheck: живой адаптер — {nc.SwitchedTo}");

                if (S.SmartWatch && S.Engine == 0)
                {
                    var ctx = WatchBrain.Ctx(Active?.Quic() == true ? "UDP" : "-", Physical.Kind(), Active?.Quic() == true);
                    var pick = Brain.Choose(true, ctx, canRespawn: ActiveViaXray && _lastXrayCfg != null);
                    if (pick != null)
                    {
                        Journal.Parse($"🧠 WatchBrain: {WatchBrain.Word(pick.Action)} ({pick.Why})");
                        switch (pick.Action)
                        {
                            case WatchBrain.Act.Wait:
                                fails = 1;
                                continue;
                            case WatchBrain.Act.Reset:
                                await Box.Clash.CloseAllConnectionsAsync();
                                fails = 1;
                                continue;
                            case WatchBrain.Act.Respawn when _lastXrayCfg != null:
                                if (S.ShaperMode == "auto" && await ReshapeAsync("WatchBrain", allowReconnect: false) == 1) { fails = 1; continue; }
                                await Box.Clash.CloseAllConnectionsAsync();
                                var cfg = (JsonObject)_lastXrayCfg.DeepClone();
                                var ok = await Task.Run(() => Xray.Start(cfg, l => Journal.Core(l), keepPort: true));
                                Journal.Event(ok ? "🧠 WatchBrain: Xray перезапущен без разрыва TUN" : $"🧠 WatchBrain: Xray не встал ({Xray.LastError})");
                                fails = 1;
                                continue;
                            case WatchBrain.Act.Rebuild:
                                if (S.AutoRe && !_userStop) { _ = ReconnectAsync("WatchBrain: переподъём туннеля"); return; }
                                continue;
                        }
                    }
                }
                if (S.AutoRe && !_userStop) { _ = ReconnectAsync("канал молчит"); return; }
            }
        }
    }

    private LineContext Context()
    {
        var n = Active;
        return new LineContext(Physical.Kind(), n, ActiveAwg, ActiveViaXray, S.DpiOn, _fragOverride ?? S.FragOn, _armorOverride ?? S.Armor, WarpOn,
            CanRespawnXray: ActiveViaXray && _lastXrayCfg != null,
            CanSwitchCore: n != null && CoreSelector.BothPossible(n) && !CoreSelector.XrayHandles(n),
            CanReshape: n != null && !n.Wl,
            CanWarp: S.Engine == 0 && n != null);
    }

    private async Task ApplyRemedyAsync(Remedy r)
    {
        try
        {
            switch (r)
            {
                case Remedy.RespawnXray when _lastXrayCfg != null:
                    await Box.Clash.CloseAllConnectionsAsync();
                    var cfg = (JsonObject)_lastXrayCfg.DeepClone();
                    var ok = await Task.Run(() => Xray.Start(cfg, l => Journal.Core(l), keepPort: true));
                    Journal.Log(ok ? "🧠 Xray перезапущен на том же порту — туннель не рвали" : $"🧠 Xray не перезапустился: {Xray.LastError}");
                    if (!ok) await ReconnectAsync("нейро: Xray не встал");
                    break;
                case Remedy.SwitchCore:
                    _forceXray = !ActiveViaXray;
                    await ReconnectAsync($"нейро: другое ядро ({(_forceXray == true ? "Xray" : "sing-box")})");
                    break;
                case Remedy.ToggleFrag:
                    _fragOverride = !(_fragOverride ?? S.FragOn);
                    await ReconnectAsync($"нейро: нарезка приветствия {(_fragOverride == true ? "вкл" : "выкл")}");
                    break;
                case Remedy.NextShieldPreset:
                    S.DpiStrat = (S.DpiStrat + 1) % ZapretEngine.Presets.Count;
                    S.Save();
                    var zok = await Task.Run(() => Zapret.Start(S.DpiStrat, _zIf, _zExclude, l => Journal.Core(l)));
                    Journal.Log($"🧠 Щит: стратегия «{ZapretEngine.Presets[S.DpiStrat].Name}» {(zok ? "поднята" : "не поднялась")}");
                    break;
                case Remedy.ReshapePackets:
                    if (await ReshapeAsync("нейро", allowReconnect: true) > 0) break;
                    // ПЕРЕСБОРКА ПАКЕТОВ НА ЛЕТУ (06.12.2026) — вместо «другой ноды».
                    // Та же нода, другая форма трафика: броня (шум перед
                    // рукопожатием Hysteria, Reality целым приветствием, keepalive
                    // вразнобой) вкл/выкл, конфиг собирается заново, ядро
                    // перезапускается — заодно новый поток (новый исходный порт).
                    _armorOverride = !(_armorOverride ?? S.Armor);
                    Journal.Log($"🧠 Пересобираю пакеты: броня {(_armorOverride == true ? "вкл" : "выкл")} — нода та же «{Active?.Name}»");
                    await ReconnectAsync($"нейро: пересборка пакетов (броня {(_armorOverride == true ? "вкл" : "выкл")})");
                    break;
                case Remedy.WarpExit:
                    if (await EnsureWarpAsync()) { _warpOverride = true; await ReconnectAsync("нейро: выход через WARP"); }
                    break;
                case Remedy.Reconnect:
                    await ReconnectAsync("нейро: полный переподъём");
                    break;
            }
        }
        catch (Exception e) { Journal.Warn($"🧠 Лечение «{ZenNeuro.Name(r)}» сорвалось: {e.Message}"); }
    }

    // ------------------------------------------------------------ самопроверка и утечки
    public Task<SelfAudit.AuditResult> AuditAsync() =>
        SelfAudit.RunAsync(new SelfAudit.Snapshot(
            S,
            TunnelUp: On && State == TunnelState.Connected,
            XrayPort: ActiveViaXray && Xray.Running ? Xray.Port : 0,
            ProbePort: Box.Running ? _probePort : 0,
            ClashPort: Box.Running ? Box.Clash.Port : 0,
            Compat3067Active: _compat3067Active,
            LastSingBoxConfig: Box.LastConfig,
            LastXrayConfig: ActiveViaXray ? Xray.LastConfig : null));

    public async Task<List<string>> LeaksAsync()
    {
        var res = new List<string>();
        try
        {
            using var phys = NetHttp.Physical(TimeSpan.FromSeconds(10));
            var p = J.ParseObj(await phys.GetStringAsync("https://ipwho.is/?lang=ru"));
            res.Add($"Мимо туннеля (провайдер): {p.S("ip")} · {p.S("country")}, {p.S("city")} · {p.O("connection").S("isp")}");
        }
        catch (Exception e) { res.Add($"Мимо туннеля: не узнал ({e.GetBaseException().Message})"); }
        if (On)
        {
            try
            {
                using var http = PathClient(10);
                var tr = await Warp.TraceAsync(http);
                if (tr != null) res.Add($"Через туннель: {tr.Value.ip} · {tr.Value.loc}{(tr.Value.warp ? " · WARP" : "")}");
                var ai = await Warp.AiBlockedAsync(http);
                res.Add(ai switch { true => "⚠️ OpenAI режет регион выхода — включите WARP для ИИ", false => "OpenAI регион выхода пускает ✓", _ => "OpenAI: не достучался" });
            }
            catch (Exception e) { res.Add($"Через туннель: не узнал ({e.GetBaseException().Message})"); }
        }
        try
        {
            using var v6 = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(5) };
            var s = await v6.GetStringAsync("https://api64.ipify.org");
            res.Add(s.Contains(':') ? $"⚠️ IPv6 наружу открыт: {s}" : $"IPv6 наружу не выходит (виден {s}) ✓");
        }
        catch { res.Add("IPv6 наружу не выходит ✓"); }
        res.Add($"DNS в туннеле: {S.DohUrl()} · мимо: {S.DirectDohUrl()} · Fake-IP: {(S.FakeIp ? "вкл" : "выкл")}");
        res.Add($"Режим: {(S.Geo ? "Правила (РУ и программы-исключения мимо)" : "Глобально (весь трафик в туннель)")}");
        res.Add(S.KillSwitch ? "Kill switch: включён ✓" : "Kill switch: выключен (fail-closed до 90 с при реконнекте)");
        return res;
    }

    public void Shutdown()
    {
        _userStop = true;
        _cts?.Cancel();
        CancelFailClosedTimer();
        StopAll(releaseKs: true);
        S.Save();
        Neuro.Save();
        Brain.Save();
    }
}
