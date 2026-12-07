#!/bin/bash
# =============================================================================
#  zen-nitro-setup.sh — разовая настройка прав ZEN NITRO для Linux.
#
#  Запуск (пароль спросят один раз):
#      pkexec bash "<папка ZEN NITRO>/linux/zen-nitro-setup.sh" "<папка ZEN NITRO>"
#  Удалить всё, что поставлено:
#      pkexec bash "<папка ZEN NITRO>/linux/zen-nitro-setup.sh" --remove
#
#  Что делает:
#    • копирует sing-box и amneziawg-go из cores/ в /usr/local/libexec/zen-nitro/
#      (владелец root) и даёт копиям CAP_NET_ADMIN/NET_RAW/NET_BIND_SERVICE —
#      ядро поднимает TUN и маршруты от имени пользователя, без root;
#    • ставит туда же корневой помощник zen-nitro-helper.sh (kill switch на
#      nftables, адреса и маршруты AmneziaWG, DNS) и разрешает пользователю
#      запускать без пароля ТОЛЬКО его (sudoers, проверка visudo).
#  Ядра обновились — запустить ещё раз: копии заменятся.
# =============================================================================
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LIB=/usr/local/libexec/zen-nitro
SUDOERS=/etc/sudoers.d/zen-nitro

[ "$(id -u)" = 0 ] || { echo "Нужен root: pkexec bash $0 <папка ZEN NITRO>"; exit 1; }

if [ "${1:-}" = "--remove" ]; then
  /bin/bash "$LIB/zen-nitro-helper.sh" ks-off >/dev/null 2>&1 || true
  rm -f "$SUDOERS"
  rm -rf "$LIB"
  echo "ZEN NITRO: права сняты, $LIB и $SUDOERS удалены."
  exit 0
fi

ROOT="${1:-$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)}"
[ -d "$ROOT/cores" ] || { echo "Не нашёл $ROOT/cores — передайте папку ZEN NITRO первым аргументом"; exit 1; }

# Кто попросил: pkexec кладёт PKEXEC_UID, sudo — SUDO_UID.
UID_REQ="${PKEXEC_UID:-${SUDO_UID:-}}"
[[ "$UID_REQ" =~ ^[0-9]+$ ]] && [ "$UID_REQ" != 0 ] || { echo "Запустите через pkexec от своего пользователя"; exit 1; }
USER_REQ="$(getent passwd "$UID_REQ" | cut -d: -f1)"
[ -n "$USER_REQ" ] || { echo "Нет пользователя с uid $UID_REQ"; exit 1; }

install -d -m 0755 -o root -g root "$LIB"

for core in sing-box amneziawg-go; do
  src="$ROOT/cores/$core"
  [ -f "$src" ] || { echo "· нет $src — пропускаю"; continue; }
  install -m 0755 -o root -g root "$src" "$LIB/$core"
  setcap cap_net_admin,cap_net_raw,cap_net_bind_service+ep "$LIB/$core"
  echo "· $core → $LIB/$core ($(sha256sum "$LIB/$core" | cut -c1-16)…, права: $(getcap "$LIB/$core" | sed 's/.* //'))"
done

# Щит zapret2: nfqws2 и Lua — тоже в корневую папку: помощник запускает щит
# от root, а файлы, доступные пользователю на запись, root исполнять не должен.
if [ -x "$ROOT/cores/zapret2/nfqws2" ]; then
  install -d -m 0755 -o root -g root "$LIB/zapret2" "$LIB/zapret2/lua"
  install -m 0755 -o root -g root "$ROOT/cores/zapret2/nfqws2" "$LIB/zapret2/nfqws2"
  for f in "$ROOT"/cores/zapret2/lua/*.lua; do install -m 0644 -o root -g root "$f" "$LIB/zapret2/lua/"; done
  echo "· щит zapret2 → $LIB/zapret2 ($("$LIB/zapret2/nfqws2" --version 2>&1 | grep -o 'v[0-9.]*' | head -1))"
fi

install -m 0755 -o root -g root "$ROOT/linux/zen-nitro-helper.sh" "$LIB/zen-nitro-helper.sh"
echo "· помощник → $LIB/zen-nitro-helper.sh"

T="$(mktemp)"
echo "$USER_REQ ALL=(root) NOPASSWD: $LIB/zen-nitro-helper.sh" > "$T"
chmod 0440 "$T"
visudo -cf "$T" >/dev/null || { rm -f "$T"; echo "sudoers не прошёл проверку — не ставлю"; exit 1; }
install -m 0440 -o root -g root "$T" "$SUDOERS"
rm -f "$T"
echo "· sudoers: $USER_REQ может без пароля только $LIB/zen-nitro-helper.sh"

echo
echo "ZEN NITRO: права настроены. Запускайте ZEN NITRO с ярлыка."
