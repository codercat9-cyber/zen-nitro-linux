using System.Text.Json.Nodes;
using ZenNitro.Core.Net;
using ZenNitro.Core.Parsing;

namespace ZenNitro.Core.Config;

// Режим «Через телефон (USB/Wi-Fi)» — порт Android 3.9.5 PcTunnel.kt +
// client hardening (fail-closed selector, IPv6 reject, split-DNS, probe-in и
// Clash API с секретом). Телефон с Zen Nitro раздаёт SOCKS5 на :2080 с паролем,
// ПК поднимает свой TUN и гонит весь трафик и DNS в прокси телефона.
public static class PcTunnelConfig
{
    public sealed class Options
    {
        public string PhoneHost = "192.168.42.129";
        public int PhonePort = 2080;
        public string PhoneUser = "zen";
        public string PhonePass = "";
        public string TunName = Physical.TunName;
        public string TunStack = "mixed";
        public bool TunIpv6 = true;
        public bool ProxyMode;
        public bool StartBlocked = true;
        public int ClashPort = 9095;
        public string ClashSecret = "";
        public int ProbePort = 31001;
        public string ProbeUser = "", ProbePass = "";
        public string LocalUser = "", LocalPass = "";
        public bool LocalProxy;
        public bool Compat3067;
    }

    public static JsonObject Build(Options o)
    {
        var socks = new JsonObject
        {
            ["type"] = "socks",
            ["tag"] = "zen",
            ["server"] = o.PhoneHost.Trim(),
            ["server_port"] = o.PhonePort,
            ["version"] = "5"
        };
        if (o.PhonePass.Length > 0)
        {
            socks["username"] = o.PhoneUser.Length > 0 ? o.PhoneUser : "zen";
            socks["password"] = o.PhonePass;
        }

        var outbounds = new JsonArray();
        if (o.StartBlocked)
        {
            outbounds.Add(new JsonObject
            {
                ["type"] = "selector",
                ["tag"] = SingBoxConfig.SelectorTag,
                ["outbounds"] = J.Arr(new[] { SingBoxConfig.BlockTag, "zen" }),
                ["default"] = SingBoxConfig.BlockTag
            });
            outbounds.Add(new JsonObject { ["type"] = "block", ["tag"] = SingBoxConfig.BlockTag });
        }
        outbounds.Add(socks);
        outbounds.Add(new JsonObject { ["type"] = "direct", ["tag"] = "direct" });

        var finalTag = o.StartBlocked ? SingBoxConfig.SelectorTag : "zen";

        var rules = new JsonArray
        {
            new JsonObject { ["action"] = "sniff" },
            new JsonObject { ["protocol"] = "dns", ["action"] = "hijack-dns" }
        };
        if (o.StartBlocked)
            rules.Add(new JsonObject { ["inbound"] = J.Arr(new[] { "probe-in" }), ["outbound"] = "zen" });
        // Сам телефон и локальная сеть — напрямую, иначе петля: прокси через прокси.
        rules.Add(new JsonObject { ["ip_is_private"] = true, ["outbound"] = "direct" });
        rules.Add(new JsonObject { ["ip_version"] = 6, ["action"] = "reject" });
        if (Physical.IsIp(o.PhoneHost))
        {
            var cidr = o.PhoneHost.Contains(':') ? o.PhoneHost.Trim('[', ']') + "/128" : o.PhoneHost.Trim() + "/32";
            rules.Add(new JsonObject { ["ip_cidr"] = J.Arr(new[] { cidr }), ["outbound"] = "direct" });
        }

        var dns = new JsonObject
        {
            ["servers"] = new JsonArray
            {
                // Имена — через телефон (DoH/TCP через прокси): провайдер ПК не видит запросы.
                new JsonObject { ["tag"] = "remote", ["type"] = "tcp", ["server"] = "1.1.1.1", ["detour"] = "zen" },
                new JsonObject { ["tag"] = SingBoxConfig.Boot, ["type"] = "https", ["server"] = "9.9.9.9" },
                new JsonObject { ["tag"] = SingBoxConfig.Sys, ["type"] = "local" }
            },
            ["rules"] = new JsonArray
            {
                new JsonObject { ["domain_suffix"] = J.Arr(SingBoxConfig.LocalDomains), ["server"] = SingBoxConfig.Sys }
            },
            ["final"] = "remote",
            ["strategy"] = "ipv4_only"
        };

        var inbounds = new JsonArray();
        var mixed = new JsonObject
        {
            ["type"] = "mixed", ["tag"] = "mixed-in", ["listen"] = "127.0.0.1", ["listen_port"] = Settings.ProxyPort
        };
        if (o.LocalPass.Length > 0)
            mixed["users"] = new JsonArray(new JsonObject { ["username"] = o.LocalUser.Length > 0 ? o.LocalUser : "zen", ["password"] = o.LocalPass });

        if (o.ProxyMode) inbounds.Add(mixed);
        else
        {
            var addrs = new List<string> { "172.31.66.1/30" };
            if (o.TunIpv6) addrs.Add("fdfe:dcba:9876::1/126");
            var stack = o.TunStack is "gvisor" or "system" or "mixed" ? o.TunStack : "mixed";
            var tun = new JsonObject
            {
                ["type"] = "tun", ["tag"] = "tun-in", ["interface_name"] = o.TunName,
                ["address"] = J.Arr(addrs),
                ["auto_route"] = true, ["strict_route"] = true, ["stack"] = stack
            };
            if (stack != "system") tun["endpoint_independent_nat"] = true;
            inbounds.Add(tun);
            if (o.LocalProxy) inbounds.Add(mixed);
        }
        if (o.Compat3067)
            inbounds.Add(new JsonObject { ["type"] = "mixed", ["tag"] = "compat-3067", ["listen"] = "127.0.0.1", ["listen_port"] = 3067 });

        var probe = new JsonObject
        {
            ["type"] = "mixed", ["tag"] = "probe-in", ["listen"] = "127.0.0.1", ["listen_port"] = o.ProbePort
        };
        if (o.ProbeUser.Length > 0)
            probe["users"] = new JsonArray(new JsonObject { ["username"] = o.ProbeUser, ["password"] = o.ProbePass });
        inbounds.Add(probe);

        var clash = new JsonObject { ["external_controller"] = $"127.0.0.1:{o.ClashPort}" };
        if (o.ClashSecret.Length > 0) clash["secret"] = o.ClashSecret;

        return new JsonObject
        {
            ["log"] = new JsonObject { ["level"] = "info", ["timestamp"] = true },
            ["dns"] = dns,
            ["inbounds"] = inbounds,
            ["outbounds"] = outbounds,
            ["route"] = new JsonObject
            {
                ["rules"] = rules,
                ["final"] = finalTag,
                ["auto_detect_interface"] = true,
                ["default_domain_resolver"] = new JsonObject { ["server"] = SingBoxConfig.Boot, ["strategy"] = "ipv4_only" }
            },
            ["experimental"] = new JsonObject { ["clash_api"] = clash }
        };
    }
}
