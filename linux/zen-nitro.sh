#!/bin/bash
# =============================================================================
#  zen-nitro.sh — запуск ZEN NITRO для Linux.
#
#  Программа стартует в собственном systemd-scope (zen-nitro-<pid>.scope):
#  kill switch на nftables узнаёт её по этому scope и пропускает её проверки
#  (пинг нод, подписки, WARP), а весь остальной трафик держит под замком.
#  Нет пользовательского systemd — запускаем напрямую, всё остальное работает.
# =============================================================================
DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
APP="$DIR/ZenNitro"
[ -x "$APP" ] || { echo "Нет $APP"; exit 1; }
if [ -z "${ZEN_NO_SCOPE:-}" ] && command -v systemd-run >/dev/null 2>&1 \
   && systemctl --user show-environment >/dev/null 2>&1; then
  exec systemd-run --user --scope --quiet --collect --unit="zen-nitro-$$" -- "$APP" "$@"
fi
exec "$APP" "$@"
