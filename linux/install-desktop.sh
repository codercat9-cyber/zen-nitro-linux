#!/bin/bash
# =============================================================================
#  install-desktop.sh — ярлык ZEN NITRO в меню приложений и на рабочем столе.
#  Запуск от своего пользователя (без sudo):  bash linux/install-desktop.sh
#  Убрать ярлыки:                              bash linux/install-desktop.sh --remove
# =============================================================================
set -euo pipefail
ROOT="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
APPS="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
DESK="$(xdg-user-dir DESKTOP 2>/dev/null || echo "$HOME/Desktop")"
NAME=zen-nitro.desktop

if [ "${1:-}" = "--remove" ]; then
  rm -f "$APPS/$NAME" "$DESK/$NAME"
  echo "Ярлыки ZEN NITRO убраны."
  exit 0
fi

chmod +x "$ROOT/ZenNitro" "$ROOT/zen-nitro.sh" 2>/dev/null || true
mkdir -p "$APPS"
cat > "$APPS/$NAME" <<DESKTOP
[Desktop Entry]
Type=Application
Name=ZEN NITRO
GenericName=VPN-клиент
Comment=VLESS / Hysteria2 / AmneziaWG / WARP, kill switch и щит zapret2
Exec="$ROOT/zen-nitro.sh"
Icon=$ROOT/zen-nitro.png
Terminal=false
Categories=Network;Security;
Keywords=vpn;vless;reality;hysteria;amnezia;wireguard;warp;zapret;
StartupWMClass=ZenNitro
SingleMainWindow=true
DESKTOP
chmod +x "$APPS/$NAME"
command -v update-desktop-database >/dev/null && update-desktop-database "$APPS" >/dev/null 2>&1 || true

if [ -d "$DESK" ]; then
  cp "$APPS/$NAME" "$DESK/$NAME"
  chmod +x "$DESK/$NAME"
  # GNOME: «Разрешить запуск» без лишнего вопроса.
  command -v gio >/dev/null && gio set "$DESK/$NAME" metadata::trusted true 2>/dev/null || true
fi
echo "Ярлык ZEN NITRO: меню приложений${DESK:+ и $DESK}."
