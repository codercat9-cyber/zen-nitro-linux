#!/bin/bash
# =============================================================================
#  zen-nitro-helper.sh — корневой помощник ZEN NITRO для Linux.
#
#  Ставится разовой настройкой (zen-nitro-setup.sh) в /usr/local/libexec/zen-nitro/
#  с владельцем root; sudoers разрешает пользователю запускать без пароля ТОЛЬКО
#  этот файл. Команды — белый список, каждый аргумент сверяется с шаблоном:
#  произвольного кода через помощника не выполнить.
#
#    ks-on [pid]      kill switch (nftables, таблица inet zen_nitro)
#    ks-off           снять kill switch
#    ks-state         on / off
#    awg-prep         каталог UAPI для amneziawg-go от имени пользователя
#    awg-up IFACE MTU ADDR[,ADDR…] [DNS[,DNS…]] [full|CIDR[,CIDR…]]  адреса, маршруты, DNS
#    awg-down IFACE   снять интерфейс AmneziaWG и его правила
#    link-del IFACE   убрать брошенный zentunN / zenawgN
#    dns-flush        сбросить кеш systemd-resolved
#    shield-on N IFACE [IP]  щит zapret2 (пресет 0–5) на интерфейсе, адрес ноды мимо
#    shield-off       снять щит
#
#  Без Python: bash, nft, ip, resolvectl.
# =============================================================================
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

MARK=0x5a4e          # метка исходящих ядер Zen (sing-box route.default_mark, fwmark AWG)
TABLE=zen_nitro
RT=51820             # таблица маршрутов AmneziaWG (как у wg-quick)

die() { echo "zen-nitro-helper: $*" >&2; exit 2; }
iface_ok() { [[ "$1" =~ ^zen(tun|awg)[0-9]$ ]]; }
cidr4() { [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}(/([0-9]|[12][0-9]|3[0-2]))?$ ]]; }
cidr6() { [[ "$1" =~ ^[0-9a-fA-F:]+(/([0-9]|[1-9][0-9]|1[01][0-9]|12[0-8]))?$ ]] && [[ "$1" == *:* ]]; }
ip_ok() { cidr4 "$1" || cidr6 "$1"; }

# Аргументы nfqws2 для пресета щита 0–5 (те же шесть, что ZapretEngine.Presets
# в Windows) → массив A. Пути — отдельными словами: папка может быть с пробелами.
shield_args() {
  local n="$1" Z="$2" fool="ip_autottl=-2,3-20:ip6_autottl=-2,3-20" rest
  A=("--lua-init=@$Z/lua/zapret-lib.lua" "--lua-init=@$Z/lua/zapret-antidpi.lua")
  case "$n" in
    0) A+=("--lua-init=@$Z/lua/zapret-auto.lua")
       rest="--filter-tcp=80,443 --filter-l7=http,tls --out-range=-s34228 --in-range=-s5556 --lua-desync=circular:fails=3 --in-range=x --payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld:strategy=1 --lua-desync=fake:blob=fake_default_tls:tcp_md5:repeats=6:strategy=2 --lua-desync=multidisorder:pos=midsld:strategy=2 --lua-desync=fake:blob=fake_default_tls:$fool:repeats=6:tls_mod=rnd,dupsid,sni=www.google.com:strategy=3 --lua-desync=fakedsplit:pos=midsld:$fool:strategy=3 --payload=http_req --lua-desync=multisplit:pos=method+2:strategy=1 --lua-desync=fake:blob=fake_default_http:tcp_md5:strategy=2 --lua-desync=multisplit:pos=host+1:strategy=2 --lua-desync=fakedsplit:pos=host+1:$fool:strategy=3" ;;
    1) rest="--filter-tcp=80,443 --filter-l7=http,tls --out-range=-d10 --payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld --payload=http_req --lua-desync=multisplit:pos=method+2" ;;
    2) rest="--filter-tcp=80,443 --filter-l7=http,tls --out-range=-d10 --payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:tcp_md5:repeats=6:tls_mod=rnd,dupsid --lua-desync=multidisorder:pos=1,midsld --payload=http_req --lua-desync=fake:blob=fake_default_http:tcp_md5 --lua-desync=fakedsplit:pos=host+1:tcp_md5" ;;
    3) rest="--filter-tcp=80,443 --filter-l7=http,tls --out-range=-d10 --payload=tls_client_hello --lua-desync=multisplit:pos=1,sniext+1,host+1,midsld,endhost-1 --payload=http_req --lua-desync=multisplit:pos=method+2,host+1,midsld" ;;
    4) rest="--filter-tcp=80,443 --filter-l7=http,tls --out-range=-d10 --payload=tls_client_hello --lua-desync=multisplit:pos=2 --payload=http_req --lua-desync=multisplit:pos=method+2" ;;
    5) rest="--filter-tcp=80,443 --filter-l7=http,tls --out-range=-d10 --payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:$fool:repeats=6:tls_mod=rnd,dupsid,sni=www.google.com --lua-desync=fakedsplit:pos=midsld:$fool --payload=http_req --lua-desync=fake:blob=fake_default_http:$fool --lua-desync=fakedsplit:pos=host+1:$fool" ;;
    *) die "пресет" ;;
  esac
  [ "$n" != 4 ] && rest="$rest --new --filter-udp=443 --filter-l7=quic --payload=quic_initial --lua-desync=fake:blob=fake_default_quic:repeats=6"
  local R; read -ra R <<<"$rest"
  A+=("${R[@]}")
}

cmd="${1:-}"; shift || true
case "$cmd" in

# --------------------------------------------------------------- kill switch
# Пока туннель лежит, наружу ходят только: петля, интерфейсы Zen, ядра Zen (по
# метке), сам клиент (по его cgroup, если запущен ярлыком в своём scope),
# системные службы и root (Yggdrasil — удалённый доступ, DHCP, обновления),
# группа novpn (метка 0x64 — скрытый канал владельца), ответы на входящие
# (сервер мессенджера), локальная сеть. Остальное — отказ сразу (reject), а не
# тишина: приложения не висят на таймаутах.
ks-on)
  pid="${1:-}"
  cg=""
  if [[ "$pid" =~ ^[0-9]+$ ]] && [ -r "/proc/$pid/cgroup" ]; then
    exe="$(readlink -f "/proc/$pid/exe" 2>/dev/null || true)"
    if [[ "$exe" == */ZenNitro ]]; then
      cg="$(sed -n 's|^0::/||p' "/proc/$pid/cgroup" | head -1)"
      # Только свой scope «zen-nitro…»: весь user.slice разрешать нельзя.
      [[ "$cg" == */zen-nitro*.scope ]] || cg=""
    fi
  fi
  lvl=0; [ -n "$cg" ] && lvl="$(awk -F/ '{print NF}' <<<"$cg")"
  {
    echo "table inet $TABLE {"
    echo "  chain out {"
    echo "    type filter hook output priority 0; policy accept;"
    echo "    oifname \"lo\" accept"
    echo "    oifname \"zentun*\" accept"
    echo "    oifname \"zenawg*\" accept"
    echo "    meta mark $MARK accept"
    echo "    meta mark 0x64 accept"
    echo "    meta skuid 0 accept"
    echo "    socket cgroupv2 level 1 \"system.slice\" accept"
    [ -n "$cg" ] && echo "    socket cgroupv2 level $lvl \"$cg\" accept"
    echo "    ct direction reply accept"
    echo "    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10, 224.0.0.0/4 } accept"
    echo "    ip6 daddr { fe80::/10, fc00::/7, ff00::/8 } accept"
    echo "    udp sport 68 udp dport 67 accept"
    echo "    reject with icmpx type admin-prohibited"
    echo "  }"
    echo "}"
  } > /run/zen-nitro-ks.nft
  nft delete table inet $TABLE 2>/dev/null || true
  nft -f /run/zen-nitro-ks.nft
  echo "on${cg:+ cgroup}"
  ;;
ks-off)
  nft delete table inet $TABLE 2>/dev/null || true
  echo off
  ;;
ks-state)
  nft list table inet $TABLE >/dev/null 2>&1 && echo on || echo off
  ;;

# --------------------------------------------------------------- AmneziaWG
awg-prep)
  [[ "${SUDO_UID:-}" =~ ^[0-9]+$ ]] || die "нужен запуск через sudo"
  install -d -m 0755 -o "$SUDO_UID" -g "${SUDO_GID:-$SUDO_UID}" /run/amneziawg
  ;;
awg-up)
  ifc="${1:-}"; mtu="${2:-}"; addrs="${3:-}"; dns="${4:-}"; routes="${5:-full}"
  iface_ok "$ifc" || die "имя интерфейса"
  [[ "$mtu" =~ ^[0-9]{3,4}$ ]] || die "mtu"
  ip link show "$ifc" >/dev/null 2>&1 || die "нет интерфейса $ifc (amneziawg-go не поднят)"
  v6=0
  IFS=',' read -ra A <<<"$addrs"
  [ ${#A[@]} -gt 0 ] || die "адрес"
  for a in "${A[@]}"; do ip_ok "$a" || die "адрес $a"; done
  ip link set "$ifc" mtu "$mtu" up
  for a in "${A[@]}"; do
    ip addr replace "$a" dev "$ifc"
    [[ "$a" == *:* ]] && v6=1
  done
  # Трафик — в туннель, кроме пакетов самого AWG (метка): как wg-quick. «full» —
  # весь, иначе только перечисленные сети (AllowedIPs профиля).
  if [ "$routes" = full ]; then
    ip -4 route replace default dev "$ifc" table $RT
  else
    IFS=',' read -ra R <<<"$routes"
    for r in "${R[@]}"; do
      ip_ok "$r" || die "маршрут $r"
      if [[ "$r" == *:* ]]; then ip -6 route replace "$r" dev "$ifc" table $RT; v6=1; else ip -4 route replace "$r" dev "$ifc" table $RT; fi
    done
  fi
  ip -4 rule del not fwmark $MARK table $RT 2>/dev/null || true
  ip -4 rule del table main suppress_prefixlength 0 2>/dev/null || true
  ip -4 rule add not fwmark $MARK table $RT
  ip -4 rule add table main suppress_prefixlength 0
  if [ "$v6" = 1 ]; then
    [ "$routes" = full ] && ip -6 route replace default dev "$ifc" table $RT
    ip -6 rule del not fwmark $MARK table $RT 2>/dev/null || true
    ip -6 rule del table main suppress_prefixlength 0 2>/dev/null || true
    ip -6 rule add not fwmark $MARK table $RT
    ip -6 rule add table main suppress_prefixlength 0
  fi
  if [ -n "$dns" ]; then
    IFS=',' read -ra D <<<"$dns"
    for d in "${D[@]}"; do ip_ok "$d" || die "dns $d"; done
    resolvectl dns "$ifc" "${D[@]}" || true
    resolvectl domain "$ifc" '~.' || true
    resolvectl default-route "$ifc" yes 2>/dev/null || true
  fi
  echo up
  ;;
awg-down)
  ifc="${1:-}"; iface_ok "$ifc" || die "имя интерфейса"
  for f in -4 -6; do
    ip $f rule del not fwmark $MARK table $RT 2>/dev/null || true
    ip $f rule del table main suppress_prefixlength 0 2>/dev/null || true
    ip $f route flush table $RT 2>/dev/null || true
  done
  ip link del "$ifc" 2>/dev/null || true
  echo down
  ;;

# --------------------------------------------------------------- щит zapret2
# nfqws2 (zapret2) + NFQUEUE на физическом интерфейсе. Пресеты — те же шесть,
# что в Windows (ZapretEngine.Presets), и живут ЗДЕСЬ: от пользователя приходит
# только номер. Свои ядра (метка) и адрес ноды (по желанию) — мимо щита.
shield-on)
  preset="${1:-}"; ifc="${2:-}"; excl="${3:-}"
  [[ "$preset" =~ ^[0-5]$ ]] || die "пресет"
  [[ "$ifc" =~ ^[A-Za-z0-9._-]{1,15}$ ]] || die "интерфейс"
  [ -z "$excl" ] || cidr4 "$excl" || die "адрес ноды"
  Z=/usr/local/libexec/zen-nitro/zapret2
  [ -x "$Z/nfqws2" ] || die "нет $Z/nfqws2 — запустите разовую настройку ещё раз"
  shield_args "$preset" "$Z"
  [ -f /run/zen-nitro-nfqws2.pid ] && kill "$(cat /run/zen-nitro-nfqws2.pid)" 2>/dev/null || true
  nft delete table inet zen_nitro_shield 2>/dev/null || true
  "$Z/nfqws2" --qnum=210 --fwmark=0x40000000 --daemon --pidfile=/run/zen-nitro-nfqws2.pid "${A[@]}"
  ex4=""; [ -n "$excl" ] && ex4="ip daddr != $excl"
  exs=""; [ -n "$excl" ] && exs="ip saddr != $excl"
  nft -f - <<EOF
table inet zen_nitro_shield {
  chain post {
    type filter hook postrouting priority mangle; policy accept;
    oifname "$ifc" meta mark & 0x40000000 == 0 meta mark != $MARK $ex4 tcp dport { 80, 443 } ct original packets 1-12 queue num 210 bypass
    oifname "$ifc" meta mark & 0x40000000 == 0 meta mark != $MARK $ex4 udp dport 443 ct original packets 1-6 queue num 210 bypass
  }
  chain pre {
    type filter hook prerouting priority mangle; policy accept;
    iifname "$ifc" $exs tcp sport { 80, 443 } ct reply packets 1-6 queue num 210 bypass
  }
}
EOF
  echo on
  ;;
shield-off)
  [ -f /run/zen-nitro-nfqws2.pid ] && kill "$(cat /run/zen-nitro-nfqws2.pid)" 2>/dev/null || true
  rm -f /run/zen-nitro-nfqws2.pid
  nft delete table inet zen_nitro_shield 2>/dev/null || true
  echo off
  ;;
shield-check)
  # Пресеты щита через nfqws2 --dry-run (без перехвата): shield-check [N] [папка].
  # От root — только своя копия в libexec; папку zapret2 можно указать лишь
  # без root (проверка сборки), иначе через sudo подсунули бы свой бинарник.
  only="${1:-}"; Z=/usr/local/libexec/zen-nitro/zapret2
  [ -z "$only" ] || [[ "$only" =~ ^[0-5]$ ]] || die "пресет"
  if [ "$(id -u)" != 0 ] && [ -n "${2:-}" ]; then Z="$2"; fi
  [ -x "$Z/nfqws2" ] || die "нет $Z/nfqws2"
  for n in ${only:-0 1 2 3 4 5}; do
    shield_args "$n" "$Z"
    out="$("$Z/nfqws2" --dry-run --qnum=210 "${A[@]}" 2>&1)" || die "пресет $n: $(tail -2 <<<"$out")"
  done
  echo ok
  ;;

# --------------------------------------------------------------- прочее
link-del)
  ifc="${1:-}"; iface_ok "$ifc" || die "имя интерфейса"
  ip link del "$ifc" 2>/dev/null || true
  ;;
dns-flush)
  resolvectl flush-caches 2>/dev/null || true
  ;;
*)
  die "неизвестная команда «$cmd»"
  ;;
esac
