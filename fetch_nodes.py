import json, base64, re, sys, urllib.parse, subprocess

subs_file = '/home/cat-operator/Рабочий стол/ВПН-ы/RKNSOSILINUX/subscriptions.json'

# Схемы прямых конфигов: если "подписка" начинается с них — это не URL для curl,
# а сам сервер. Парсим напрямую.
DIRECT_SCHEMES = ("vless://", "hysteria2://", "hy2://", "trojan://", "ss://", "tuic://")


def _b64pad(s):
    s = s.strip()
    pad = len(s) % 4
    if pad:
        s += "=" * (4 - pad)
    return s


def _params(qs):
    return dict(urllib.parse.parse_qsl(qs))


# ---------------------------------------------------------------- парсеры

def parse_vless(line):
    m = re.match(r"vless://([^@]+)@([^:]+):(\d+)\?([^#]*)#?(.*)", line)
    if not m:
        return None
    uuid, addr, port, qs, name = m.groups()
    p = _params(qs)
    return {
        "type": "VLESS", "name": urllib.parse.unquote(name or addr), "addr": addr, "port": int(port),
        "uuid": uuid, "sni": p.get("sni", ""), "pbk": p.get("pbk", ""),
        "sid": p.get("sid", ""), "flow": p.get("flow", ""),
        "type_transport": p.get("type", "tcp"),
        "path": p.get("path", ""), "host": p.get("host", ""),
        "serviceName": p.get("serviceName", ""),
        "alpn": p.get("alpn", ""), "security": p.get("security", "tls"),
        "fp": p.get("fp", ""), "insecure": p.get("allowInsecure", p.get("insecure", "")),
    }


def parse_hysteria2(line):
    line = line.replace("hy2://", "hysteria2://", 1)
    m = re.match(r"hysteria2://([^@]+)@([^:]+):(\d+)/?\?([^#]*)#?(.*)", line)
    if not m:
        return None
    auth, addr, port, qs, name = m.groups()
    p = _params(qs)
    return {
        "type": "Hysteria2", "name": urllib.parse.unquote(name or addr), "addr": addr, "port": int(port),
        "auth": auth, "sni": p.get("sni", ""), "obfs": p.get("obfs", ""),
        "obfs_pw": p.get("obfs-password", ""), "insecure": p.get("insecure", ""),
    }


def parse_tuic(line):
    # tuic://UUID:PASSWORD@addr:port?params#name
    m = re.match(r"tuic://([^:@]+):([^@]*)@([^:]+):(\d+)/?\?([^#]*)#?(.*)", line)
    if not m:
        return None
    uuid, pw, addr, port, qs, name = m.groups()
    p = _params(qs)
    return {
        "type": "TUIC", "name": urllib.parse.unquote(name or addr), "addr": addr, "port": int(port),
        "uuid": uuid, "password": urllib.parse.unquote(pw), "sni": p.get("sni", ""),
        "alpn": p.get("alpn", "h3"), "cc": p.get("congestion_control", p.get("congestion", "bbr")),
        "udp_relay": p.get("udp_relay_mode", "native"),
        "insecure": p.get("allow_insecure", p.get("insecure", "")),
    }


def parse_trojan(line):
    m = re.match(r"trojan://([^@]+)@([^:]+):(\d+)(?:\?([^#]*))?#?(.*)", line)
    if not m:
        return None
    pw, addr, port, qs, name = m.groups()
    p = _params(qs or "")
    return {
        "type": "Trojan", "name": urllib.parse.unquote(name or addr), "addr": addr, "port": int(port),
        "password": pw, "sni": p.get("sni", p.get("peer", "")),
        "type_transport": p.get("type", "tcp"), "path": p.get("path", ""), "host": p.get("host", ""),
        "alpn": p.get("alpn", ""), "fp": p.get("fp", ""),
        "insecure": p.get("allowInsecure", p.get("insecure", "")),
    }


def parse_ss(line):
    # ss://BASE64(method:password)@addr:port#name  ИЛИ  ss://BASE64(method:password@addr:port)#name
    body = line[len("ss://"):]
    name = ""
    if "#" in body:
        body, name = body.split("#", 1)
        name = urllib.parse.unquote(name)
    try:
        if "@" in body:
            userinfo, hostpart = body.rsplit("@", 1)
            # userinfo может быть base64 или plain
            try:
                dec = base64.urlsafe_b64decode(_b64pad(userinfo)).decode("utf-8")
                method, password = dec.split(":", 1)
            except Exception:
                method, password = urllib.parse.unquote(userinfo).split(":", 1)
            addr, port = hostpart.split(":")
        else:
            dec = base64.urlsafe_b64decode(_b64pad(body)).decode("utf-8")
            methodpw, hostpart = dec.split("@", 1)
            method, password = methodpw.split(":", 1)
            addr, port = hostpart.split(":")
        port = int(re.match(r"(\d+)", port).group(1))
        return {"type": "Shadowsocks", "name": name or addr, "addr": addr, "port": port,
                "method": method, "password": password}
    except Exception:
        return None


def parse_line(line):
    line = line.strip()
    if line.startswith("vless://"):
        return parse_vless(line)
    if line.startswith("hysteria2://") or line.startswith("hy2://"):
        return parse_hysteria2(line)
    if line.startswith("tuic://"):
        return parse_tuic(line)
    if line.startswith("trojan://"):
        return parse_trojan(line)
    if line.startswith("ss://"):
        return parse_ss(line)
    return None


# ---------------------------------------------------------------- сбор

nodes = []
urls = []
subs = []

if len(sys.argv) > 1:
    urls.append(sys.argv[1])
else:
    try:
        subs = json.load(open(subs_file))
        for sub in subs:
            urls.append(sub['url'])
    except Exception:
        pass

subs_updated = False

for url in urls:
    try:
        url = url.strip()

        # --- Прямой конфиг (vless://, tuic:// и т.п.): парсим без curl ---
        if url.lower().startswith(DIRECT_SCHEMES):
            node = parse_line(url)
            if node:
                nodes.append(node)
                # Обновим имя подписки из имени ноды, если было дефолтным
                for s in subs:
                    if s.get('url') == url and s.get('name') in (None, "", "Новая подписка", "Провайдер подписки"):
                        s['name'] = node['name']
                        subs_updated = True
            continue

        # --- Обычная подписка: тянем через curl ---
        h_res = subprocess.run(["curl", "-sI", "--max-time", "5", "--user-agent", "v2rayN", url],
                               capture_output=True, text=True)
        for line in h_res.stdout.splitlines():
            if line.lower().startswith("profile-title:"):
                val = line.split(":", 1)[1].strip()
                if val.startswith("base64:"):
                    try:
                        title = base64.b64decode(val[7:]).decode('utf-8')
                    except Exception:
                        title = None
                else:
                    title = urllib.parse.unquote(val)
                if title:
                    for s in subs:
                        if s.get('url') == url and s.get('name') != title:
                            s['name'] = title
                            subs_updated = True

        res = subprocess.run(["curl", "-s", "--max-time", "5", "--user-agent", "v2rayN", url],
                             capture_output=True, text=True)
        content = res.stdout
        if not content.strip():
            res = subprocess.run(["curl", "-s", "-x", "socks5h://127.0.0.1:10809", "--max-time", "5",
                                  "--user-agent", "v2rayN", url], capture_output=True, text=True)
            content = res.stdout
        if not content.strip():
            continue

        # Контент может быть base64 или уже plain-список ссылок
        text = content
        if not re.search(r"(vless|hysteria2|hy2|tuic|trojan|ss)://", content):
            try:
                text = base64.b64decode(_b64pad(content)).decode('utf-8')
            except Exception:
                text = content

        for line in text.splitlines():
            node = parse_line(line)
            if node:
                nodes.append(node)
    except Exception:
        pass


# ---------------------------------------------------------------- пинг

import socket, time
from concurrent.futures import ThreadPoolExecutor


def ping_node(node):
    try:
        addr = node.get('addr')
        port = node.get('port')
        if not addr or not port:
            return node
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2.0)
        start = time.time()
        s.connect((addr, int(port)))
        node['ping'] = int((time.time() - start) * 1000)
        s.close()
    except Exception:
        node['ping'] = 999
    return node


with ThreadPoolExecutor(max_workers=20) as executor:
    nodes = list(executor.map(ping_node, nodes))

if subs_updated:
    try:
        with open(subs_file, 'w') as f:
            json.dump(subs, f, indent=4, ensure_ascii=False)
    except Exception:
        pass

print(json.dumps(nodes))
