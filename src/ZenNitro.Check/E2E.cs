using System.Diagnostics;
using System.Net;
using ZenNitro.Core;
using ZenNitro.Core.Config;
using ZenNitro.Core.Engines;
using ZenNitro.Core.Net;
using ZenNitro.Core.Neuro;
using ZenNitro.Core.Parsing;
using System.Text.Json.Nodes;

namespace ZenNitro.Check;

// Сквозной тест без TUN (спец. п. 3 — все 3 проверки hardening + PcTunnel):
//  1. локальные серверы (sing-box Shadowsocks 2022, Xray VLESS-XHTTP, SOCKS5 «телефон»);
//  2. подключение SS и VLESS-XHTTP, проверка fail-closed selector (block ↔ proxy);
//  3. полный SelfAudit (Exposure check): 0 дыр, Clash API без секрета = 401,
//     локальные порты без пароля отказывают;
//  4. режим «Через телефон» (Engine == 2) с проверкой канала и SelfAudit;
//  5. отмена подключения посреди мёртвой ноды + мягкая остановка по Ctrl+C;
//  6. шейпер вживую: Reality-XHTTP через Xray, пересборка пакетов на лету (тот же порт, трафик идёт).
public static class E2E
{
    public static async Task<int> Run(string root)
    {
        Paths.Override(root);
        var tmp = Path.Combine(Path.GetTempPath(), "zen-e2e-" + Environment.ProcessId);
        Directory.CreateDirectory(tmp);
        Paths.DataOverride = Path.Combine(tmp, "data");
        var procs = new List<Process>();
        var fails = 0;
        void Ok(bool ok, string what) { if (!ok) fails++; Console.WriteLine((ok ? "  ✔ " : "  ✖ ") + what); }
        Journal.Added += l => { if (l.Kind is LogKind.Error or LogKind.Warn || l.Text.StartsWith("└") || l.Text.StartsWith("┌")) Console.WriteLine("    · " + l.Text); };

        try
        {
            // --- локальные серверы ---
            const string ssKey = "MTIzNDU2Nzg5MDEyMzQ1Ng==";
            var ssPort = PortPool.ClaimRandom(41000, 2000);
            var phonePort = PortPool.ClaimRandom(47000, 2000);
            var ssCfg = Path.Combine(tmp, "ss-server.json");
            File.WriteAllText(ssCfg, """
            {"log":{"level":"warn"},"inbounds":[
              {"type":"shadowsocks","listen":"127.0.0.1","listen_port":@SSPORT@,"method":"2022-blake3-aes-128-gcm","password":"@SSKEY@"},
              {"type":"socks","listen":"127.0.0.1","listen_port":@PHPORT@,"users":[{"username":"zen","password":"phonepw123"}]}
            ],"outbounds":[{"type":"direct"}]}
            """.Replace("@SSPORT@", ssPort.ToString()).Replace("@SSKEY@", ssKey).Replace("@PHPORT@", phonePort.ToString()));

            var srvBox = Path.Combine(tmp, "srv-sing-box.exe");
            var srvXray = Path.Combine(tmp, "srv-xray.exe");
            File.Copy(Paths.SingBox, srvBox, true);
            // libcronet.dll была только у официальной сборки sing-box (naive); с 3.9.8 её нет.
            var cronet = Path.Combine(Paths.Cores, "libcronet.dll");
            if (File.Exists(cronet)) File.Copy(cronet, Path.Combine(tmp, "libcronet.dll"), true);
            File.Copy(Paths.Xray, srvXray, true);
            procs.Add(Start(srvBox, $"run -c \"{ssCfg}\""));

            var xPort = PortPool.ClaimRandom(43000, 2000);
            var xCfg = Path.Combine(tmp, "xray-server.json");
            const string uuid = "6f8b6d4e-1c2a-4b3d-9e8f-0a1b2c3d4e5f";
            File.WriteAllText(xCfg, """
            {"log":{"loglevel":"warning"},"inbounds":[{"listen":"127.0.0.1","port":@XPORT@,"protocol":"vless",
              "settings":{"clients":[{"id":"@UUID@"}],"decryption":"none"},
              "streamSettings":{"network":"xhttp","security":"none","xhttpSettings":{"path":"/zen/","mode":"auto"}}}],
             "outbounds":[{"protocol":"freedom"}]}
            """.Replace("@XPORT@", xPort.ToString()).Replace("@UUID@", uuid));
            procs.Add(Start(srvXray, $"run -c \"{xCfg}\""));
            await Task.Delay(1500);
            Ok(procs.All(p => !p.HasExited), $"локальные серверы: SS :{ssPort}, VLESS-XHTTP :{xPort}, Phone-SOCKS :{phonePort}");

            // --- клиент ---
            var t = Tunnel.I;
            t.Init();
            t.S.TunnelMode = "proxy"; t.S.SystemProxy = false; t.S.VpnOn = true; t.S.DpiOn = false; t.S.Engine = 0;
            t.S.KillSwitch = false; t.S.AutoRe = false; t.S.LocalAuth = true;
            t.S.ProxyEnv = false; t.S.Compat3067 = false; t.S.WarpAuto = false;
            var ssLink = "ss://" + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("2022-blake3-aes-128-gcm:" + ssKey)) + $"@127.0.0.1:{ssPort}#E2E-SS";
            var xLink = $"vless://{uuid}@127.0.0.1:{xPort}?type=xhttp&security=none&path=%2Fzen%2F&mode=auto#E2E-XHTTP";
            t.S.ManualLinks = new List<string> { ssLink, xLink };
            t.S.Save();
            await t.RefreshSubsAsync(ping: false);
            Ok(t.Nodes.Count == 2, $"ссылки разобраны: {t.Nodes.Count} ноды");

            foreach (var name in new[] { "E2E-SS", "E2E-XHTTP" })
            {
                var n = t.Nodes.First(x => x.Name == name);
                t.S.SelKey = n.Key; t.S.Save();
                await t.ConnectAsync();
                Ok(t.State == TunnelState.Connected, $"{name}: подключено через {(t.ActiveViaXray ? "Xray → sing-box" : "sing-box")}, пинг канала {t.Ping} мс");
                if (t.State == TunnelState.Connected)
                {
                    using var http = NetHttp.ViaProxy(Settings.ProxyPort, t.S.LocalUser, t.S.LocalPass, TimeSpan.FromSeconds(15));
                    try
                    {
                        var r = await http.GetAsync("http://cp.cloudflare.com/generate_204");
                        Ok(r.StatusCode == HttpStatusCode.NoContent, $"{name}: запрос через локальный прокси 127.0.0.1:{Settings.ProxyPort} (с паролем) → HTTP {(int)r.StatusCode}");
                    }
                    catch (Exception e) { Ok(false, $"{name}: запрос через прокси упал: {e.Message}"); }

                    // Тест 1 спец. п. 3: Blackhole / Fail-Closed check через selector block ↔ proxy!
                    var curSel = await t.Box.Clash.SelectedAsync(SingBoxConfig.SelectorTag);
                    Ok(curSel == "proxy", $"{name}: selector {SingBoxConfig.SelectorTag} открыт на «{curSel}» после health-check");
                    var blockedSet = await t.Box.Clash.SelectAsync(SingBoxConfig.SelectorTag, SingBoxConfig.BlockTag);
                    await t.Box.Clash.CloseAllConnectionsAsync();
                    var dropped = false;
                    try
                    {
                        using var bhHttp = NetHttp.ViaProxy(Settings.ProxyPort, t.S.LocalUser, t.S.LocalPass, TimeSpan.FromSeconds(4));
                        using var rb = await bhHttp.GetAsync("http://cp.cloudflare.com/generate_204");
                        dropped = rb.StatusCode != HttpStatusCode.NoContent && rb.StatusCode != HttpStatusCode.OK;
                    }
                    catch { dropped = true; }
                    await t.Box.Clash.SelectAsync(SingBoxConfig.SelectorTag, "proxy");
                    Ok(blockedSet && dropped, $"{name}: fail-closed (selector=block) реально дропает трафик, утечки в direct нет");

                    // Тест 3 спец. п. 3: Exposure check (SelfAudit) — 0 дыр!
                    var audit = await t.AuditAsync();
                    Ok(audit.BadCount == 0, $"{name}: SelfAudit (audit) — дыр: {audit.BadCount}");
                    if (audit.BadCount > 0)
                        foreach (var l in audit.Lines) Console.WriteLine("      " + l);

                    // Clash API без секрета — обязан вернуть 401/403
                    using (var rawHttp = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(4) })
                    {
                        using var unauth = await rawHttp.GetAsync($"http://127.0.0.1:{t.Box.Clash.Port}/version");
                        Ok((int)unauth.StatusCode is 401 or 403, $"{name}: Clash API без секрета отказывает → HTTP {(int)unauth.StatusCode}");
                    }

                    using var noAuth = NetHttp.ViaProxy(Settings.ProxyPort, "", "", TimeSpan.FromSeconds(8));
                    try { var r2 = await noAuth.GetAsync("http://cp.cloudflare.com/generate_204"); Ok(r2.StatusCode == HttpStatusCode.ProxyAuthenticationRequired, $"{name}: без пароля прокси отказывает → HTTP {(int)r2.StatusCode}"); }
                    catch (Exception e) { Ok(true, $"{name}: без пароля прокси отказывает ({e.GetType().Name})"); }

                    // Тестовые серверы выходят в интернет прямо с этого компьютера: что
                    // недоступно мимо туннеля (сеть стенда режет), то и через него не
                    // откроется — берём адрес trace, который сеть пропускает.
                    var traceErr = "";
                    var traced = false;
                    foreach (var tu in new[] { "https://www.cloudflare.com/cdn-cgi/trace", "https://1.1.1.1/cdn-cgi/trace" })
                    {
                        try
                        {
                            var trace = await http.GetStringAsync(tu);
                            var ip = trace.Split('\n').FirstOrDefault(l => l.StartsWith("ip="))?[3..] ?? "?";
                            Ok(trace.Contains("ip="), $"{name}: HTTPS через туннель ({new Uri(tu).Host} trace) → выход {ip}");
                            traced = true; break;
                        }
                        catch (Exception e) { traceErr += $"{new Uri(tu).Host}: {e.GetBaseException().Message}; "; }
                    }
                    if (!traced) Ok(false, $"{name}: HTTPS через туннель упал: {traceErr}");

                    await Task.Delay(3000);
                    if (await DirectOk("https://ipwho.is/"))
                        Ok(t.ExitIp.Length > 0, $"{name}: адрес выхода в статусе: {t.ExitPlace} · {t.ExitIp}");
                    else Console.WriteLine($"    · {name}: адрес выхода не проверяю — ipwho.is недоступен и мимо туннеля (сеть стенда)");
                    var api = await t.Box.Clash.AliveAsync();
                    Ok(api, $"{name}: Clash API отвечает (порт {t.Box.Clash.Port}, с секретом)");
                }
                var sw = Stopwatch.StartNew();
                await t.DisconnectAsync();
                Ok(t.State == TunnelState.Off && !t.Box.Running && !t.Xray.Running, $"{name}: отключено за {sw.ElapsedMilliseconds} мс, ядра погашены");
            }

            // --- Шейпер вживую: Reality-XHTTP через Xray, пересборка пакетов на лету ---
            {
                var kx = RunOut(srvXray, "x25519");
                string KeyOf(string pfx) => kx.Split('\n').Select(l => l.Trim()).FirstOrDefault(l => l.StartsWith(pfx))?.Split(':', 2)[1].Trim() ?? "";
                var priv = KeyOf("PrivateKey"); var pub = KeyOf("Password"); if (pub.Length == 0) pub = KeyOf("Public key");
                var rPort = PortPool.ClaimRandom(45000, 2000);
                var rCfg = Path.Combine(tmp, "xray-reality.json");
                File.WriteAllText(rCfg, """
                {"log":{"loglevel":"warning"},"inbounds":[{"listen":"127.0.0.1","port":@RPORT@,"protocol":"vless",
                  "settings":{"clients":[{"id":"@UUID@"}],"decryption":"none"},
                  "streamSettings":{"network":"xhttp","security":"reality","xhttpSettings":{"path":"/zr/","mode":"auto"},
                    "realitySettings":{"target":"www.microsoft.com:443","serverNames":["www.microsoft.com"],"privateKey":"@PRIV@","shortIds":["ab12"]}}}],
                 "outbounds":[{"protocol":"freedom"}]}
                """.Replace("@RPORT@", rPort.ToString()).Replace("@UUID@", uuid).Replace("@PRIV@", priv));
                procs.Add(Start(srvXray, $"run -c \"{rCfg}\""));
                await Task.Delay(1200);
                Ok(priv.Length > 0 && pub.Length > 0 && !procs[^1].HasExited, $"шейпер: локальный сервер VLESS-XHTTP-Reality :{rPort}");
                var rLink = $"vless://{uuid}@127.0.0.1:{rPort}?type=xhttp&security=reality&pbk={pub}&sid=ab12&sni=www.microsoft.com&fp=chrome&path=%2Fzr%2F&mode=auto#E2E-REALITY";
                t.S.Engine = 0; t.S.ManualLinks = new List<string> { ssLink, xLink, rLink };
                t.S.ShaperMode = "auto"; t.S.Armor = true; t.S.AntiMl = true; t.S.Save();
                await t.RefreshSubsAsync(ping: false);
                var rn = t.Nodes.First(x => x.Name == "E2E-REALITY");
                t.S.SelKey = rn.Key; t.S.Save();
                await t.ConnectAsync();
                var lv = Shaper.Current;
                Ok(t.State == TunnelState.Connected && t.ActiveViaXray && lv != null,
                    $"шейпер: Reality-XHTTP поднят через Xray, форма: {lv?.Shape.Text(lv.Space) ?? "нет"}");
                var liveFp = t.Xray.LastConfig?.A("outbounds")?.OfType<JsonObject>().FirstOrDefault(o => o.S("tag") == "proxy")?.O("streamSettings")?.O("realitySettings").S("fingerprint");
                Ok(t.S.PqNodes.Contains(LightHello.PqKey(rn)) && liveFp == "chrome",
                    $"PQ вживую: сервер REALITY (Xray 26.11) отверг лёгкое приветствие → та же нода с полным Chrome ({liveFp}), нода запомнена");
                if (t.State == TunnelState.Connected && lv != null)
                {
                    var port0 = t.Xray.Port;
                    var said = await t.ReshapeNowAsync();
                    var lv2 = Shaper.Current;
                    Ok(lv2 != null && lv2.Shape.Key != lv.Shape.Key && lv2.Shape.Fp == lv.Shape.Fp && t.Xray.Running && t.Xray.Port == port0,
                        $"шейпер: «{said}» → {lv2?.Shape.Text(lv2.Space)}; Xray на том же порту {t.Xray.Port}, отпечаток прежний");
                    var px = t.Xray.LastConfig?.A("outbounds")?.OfType<JsonObject>().FirstOrDefault(o => o.S("tag") == "proxy")?.O("streamSettings");
                    var tout = px?.O("sockopt")?["tcpUserTimeout"]?.GetValue<int>() ?? 0;
                    var xm = px?.O("xhttpSettings")?.O("xmux");
                    Ok(lv2 != null && tout == lv2.Shape.Reroll && (lv2.Shape.Xmux == 0 || xm != null),
                        $"шейпер: в живом конфиге Xray новая форма (tcpUserTimeout={tout}, xmux={(xm == null ? "как собран" : xm.ToJsonString())})");
                    for (var i = 0; i < 3; i++)
                    {
                        using var http = NetHttp.ViaProxy(Settings.ProxyPort, t.S.LocalUser, t.S.LocalPass, TimeSpan.FromSeconds(15));
                        try
                        {
                            var r = await http.GetAsync("http://cp.cloudflare.com/generate_204");
                            Ok(r.StatusCode == HttpStatusCode.NoContent, $"шейпер: после пересборки {i + 1} трафик идёт → HTTP {(int)r.StatusCode}");
                        }
                        catch (Exception e) { Ok(false, $"шейпер: после пересборки {i + 1} трафик встал: {e.GetBaseException().Message}"); }
                        if (i < 2) Console.WriteLine("    · " + await t.ReshapeNowAsync());
                    }
                }
                await t.DisconnectAsync();
                Ok(Shaper.Current == null && !t.Xray.Running, "шейпер: отключено — сеанс формы закрыт, Xray погашен");
                t.S.ManualLinks = new List<string> { ssLink, xLink }; t.S.Save();
                await t.RefreshSubsAsync(ping: false);
            }

            // --- Режим «Через телефон» (Engine == 2) ---
            t.S.Engine = 2; t.S.PhoneHost = "127.0.0.1"; t.S.PhonePort = phonePort; t.S.PhoneUser = "zen"; t.S.PhonePass = "phonepw123";
            t.S.Save();
            await t.ConnectAsync();
            Ok(t.State == TunnelState.Connected, $"Phone-Tunnel (Engine=2): подключено через 127.0.0.1:{phonePort}, пинг {t.Ping} мс");
            if (t.State == TunnelState.Connected)
            {
                using var http = NetHttp.ViaProxy(Settings.ProxyPort, t.S.LocalUser, t.S.LocalPass, TimeSpan.FromSeconds(15));
                try
                {
                    var r = await http.GetAsync("http://cp.cloudflare.com/generate_204");
                    Ok(r.StatusCode == HttpStatusCode.NoContent, $"Phone-Tunnel: трафик через прокси телефона → HTTP {(int)r.StatusCode}");
                }
                catch (Exception e) { Ok(false, $"Phone-Tunnel: запрос упал: {e.Message}"); }
                var pa = await t.AuditAsync();
                Ok(pa.BadCount == 0, $"Phone-Tunnel: SelfAudit — дыр: {pa.BadCount}");
            }
            await t.DisconnectAsync();
            t.S.Engine = 0; t.S.Save();

            // --- Залипание кнопки: «Отключить» посреди подключения к мёртвой ноде ---
            var deadPort = PortPool.ClaimRandom(45000, 2000);
            var deadLink = "ss://" + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("2022-blake3-aes-128-gcm:" + ssKey)) + $"@127.0.0.1:{deadPort}#E2E-DEAD";
            t.S.ManualLinks.Add(deadLink); t.S.Save();
            await t.RefreshSubsAsync(ping: false);
            var dead = t.Nodes.First(x => x.Name == "E2E-DEAD");
            t.S.SelKey = dead.Key; t.S.AutoSwitchNode = false; t.S.Save();
            var connecting = t.ConnectAsync();
            await Task.Delay(2500);
            var wasBusy = t.State is TunnelState.Connecting;
            var sw2 = Stopwatch.StartNew();
            await t.DisconnectAsync();
            var tookMs = sw2.ElapsedMilliseconds;
            var finished = await Task.WhenAny(connecting, Task.Delay(8000)) == connecting;
            Ok(wasBusy && tookMs < 6000 && t.State == TunnelState.Off && finished && !t.Box.Running,
                $"«Отключить» посреди подключения: {tookMs} мс, подключение свернулось {(finished ? "сразу" : "НЕ свернулось за 8 с")}, состояние {t.State}");
            t.Shutdown();

            // Мягкая остановка ядер (Ctrl+C)
            foreach (var p in procs.ToList())
            {
                var name = Path.GetFileName(p.StartInfo.FileName);
                var sw3 = Stopwatch.StartNew();
                var soft = ProcEngine.Graceful(p, 5000);
                Ok(soft, $"мягкая остановка {name} по Ctrl+C: {(soft ? $"вышел сам за {sw3.ElapsedMilliseconds} мс" : "не вышел — пришлось бы Kill")}");
            }
        }
        finally
        {
            foreach (var p in procs) { try { p.Kill(true); } catch { } }
            try { Directory.Delete(tmp, true); } catch { }
        }
        Console.WriteLine(fails == 0 ? "\nСквозной тест: всё прошло" : $"\nСквозной тест: провалов {fails}");
        return fails == 0 ? 0 : 1;
    }

    private static async Task<bool> DirectOk(string url)
    {
        try
        {
            using var h = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(6) };
            using var r = await h.GetAsync(url);
            return true;
        }
        catch { return false; }
    }

    private static string RunOut(string exe, string args)
    {
        using var p = Process.Start(new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true })!;
        var o = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
        p.WaitForExit(10000);
        return o;
    }

    private static Process Start(string exe, string args)
    {
        var p = Process.Start(new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true })!;
        p.OutputDataReceived += (_, _) => { }; p.ErrorDataReceived += (_, e) => { if (e.Data?.Contains("ERROR") == true || e.Data?.Contains("[Error]") == true) Console.WriteLine("    [srv] " + e.Data); };
        p.BeginOutputReadLine(); p.BeginErrorReadLine();
        ProcessJob.Shared.Add(p);
        return p;
    }
}
