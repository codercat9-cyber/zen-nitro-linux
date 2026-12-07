#!/bin/bash
# =============================================================================
#  build-linux.sh — комплект ZEN NITRO для Linux x86-64.
#
#      build-linux.sh <папка ядер cores> [папка правил rules]
#
#  В папке ядер: sing-box, xray, amneziawg-go, zapret2/nfqws2, zapret2/lua/*.lua,
#  VERSIONS.txt, licenses/. Нужен .NET 9 SDK (переменная DOTNET — путь к dotnet).
#  Итог: dist/ZEN NITRO/ и dist/ZenNitro-Linux-<версия>-x64.tar.gz (+ .sha256).
# =============================================================================
set -euo pipefail
HERE="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
ROOT="$HERE"; [ -d "$ROOT/src" ] || ROOT="$(cd "$HERE/.." && pwd)"
CORES="${1:?укажите папку ядер (cores)}"
RULES="${2:-$CORES/../rules}"
DOTNET="${DOTNET:-dotnet}"
VER="$(grep -oP 'public static string Version = "\K[0-9.]+' "$ROOT/src/ZenNitro.Core/Subscriptions.cs")"
for f in sing-box xray amneziawg-go zapret2/nfqws2; do
  [ -x "$CORES/$f" ] || { echo "нет $CORES/$f"; exit 1; }
done

DIST="$ROOT/dist"; OUT="$DIST/ZEN NITRO"; PUB="$DIST/publish"
rm -rf "$OUT" "$PUB"; mkdir -p "$OUT" "$PUB"
nice -n 10 "$DOTNET" publish "$ROOT/src/ZenNitro.Desktop/ZenNitro.Desktop.csproj" -c Release -r linux-x64 \
  --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true \
  -p:EnableCompressionInSingleFile=true -p:DebugType=none -p:DebugSymbols=false -o "$PUB"

install -m 0755 "$PUB/ZenNitro" "$OUT/ZenNitro"
install -m 0755 "$ROOT/linux/zen-nitro.sh" "$OUT/zen-nitro.sh"
install -m 0644 "$ROOT/src/ZenNitro.Desktop/Assets/icon.png" "$OUT/zen-nitro.png"
install -m 0644 "$ROOT/linux/README-LINUX.txt" "$OUT/README-LINUX.txt"
install -m 0644 "$ROOT/LICENSE" "$OUT/LICENSE.txt"
mkdir -p "$OUT/linux"
for f in zen-nitro-setup.sh zen-nitro-helper.sh install-desktop.sh; do install -m 0755 "$ROOT/linux/$f" "$OUT/linux/$f"; done
cp -a "$CORES" "$OUT/cores"
[ -d "$RULES" ] && cp -a "$RULES" "$OUT/rules"
# Права как положено (папка ядер может лежать на NTFS, где всё 777).
find "$OUT" -type d -exec chmod 0755 {} +
find "$OUT" -type f -exec chmod 0644 {} +
chmod 0755 "$OUT/ZenNitro" "$OUT/zen-nitro.sh" "$OUT"/linux/*.sh "$OUT/cores/sing-box" "$OUT/cores/xray" "$OUT/cores/amneziawg-go" "$OUT/cores/zapret2/nfqws2"
rm -rf "$PUB"

TGZ="ZenNitro-Linux-$VER-x64.tar.gz"
tar -C "$DIST" --owner=0 --group=0 -czf "$DIST/$TGZ" "ZEN NITRO"
( cd "$DIST" && sha256sum "$TGZ" > "$TGZ.sha256" )
echo "готово: $DIST/$TGZ ($(du -h "$DIST/$TGZ" | cut -f1)), $(cut -c1-16 "$DIST/$TGZ.sha256")…"
