using System.Diagnostics;
using System.Net;
using ZenNitro.Core;
using ZenNitro.Core.Config;
using ZenNitro.Core.Engines;
using ZenNitro.Core.Net;

namespace ZenNitro.Check;

// Сквозной тест без TUN (спец. п. 3 — все 3 проверки hardening + PcTunnel):
//  1. локальные серверы (sing-box Shadowsocks 2022, Xray VLESS-XHTTP, SOCKS5 «телефон»);
//  2. подключение SS и VLESS-XHTTP, проверка fail-closed selector (block ↔ proxy);
//  3. полный SelfAudit (Exposure check): 0 дыр, Clash API без секрета = 401,
//     локальные порты без пароля отказывают;
//  4. режим «Через телефон» (Engine == 2) с проверкой канала и SelfAudit;
//  5. отмена подключения посреди мёртвой ноды + мягкая остановка по Ctrl+C.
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
            File.Copy(Path.Combine(Paths.Cores, "libcronet.dll"), Path.Combine(tmp, "libcronet.dll"), true);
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

                    try
                    {
                        var trace = await http.GetStringAsync("https://www.cloudflare.com/cdn-cgi/trace");
                        var ip = trace.Split('\n').FirstOrDefault(l => l.StartsWith("ip="))?[3..] ?? "?";
                        Ok(trace.Contains("ip="), $"{name}: HTTPS через туннель (cloudflare trace) → выход {ip}");
                    }
                    catch (Exception e) { Ok(false, $"{name}: HTTPS через туннель упал: {e.GetBaseException().Message}"); }

                    await Task.Delay(3000);
                    Ok(t.ExitIp.Length > 0, $"{name}: адрес выхода в статусе: {t.ExitPlace} · {t.ExitIp}");
                    var api = await t.Box.Clash.AliveAsync();
                    Ok(api, $"{name}: Clash API отвечает (порт {t.Box.Clash.Port}, с секретом)");
                }
                var sw = Stopwatch.StartNew();
                await t.DisconnectAsync();
                Ok(t.State == TunnelState.Off && !t.Box.Running && !t.Xray.Running, $"{name}: отключено за {sw.ElapsedMilliseconds} мс, ядра погашены");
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

    private static Process Start(string exe, string args)
    {
        var p = Process.Start(new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true })!;
        p.OutputDataReceived += (_, _) => { }; p.ErrorDataReceived += (_, e) => { if (e.Data?.Contains("ERROR") == true || e.Data?.Contains("[Error]") == true) Console.WriteLine("    [srv] " + e.Data); };
        p.BeginOutputReadLine(); p.BeginErrorReadLine();
        ProcessJob.Shared.Add(p);
        return p;
    }
}
