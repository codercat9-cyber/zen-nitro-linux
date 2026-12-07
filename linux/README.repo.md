# ZEN NITRO для Linux

Антицензурный VPN-клиент для Linux x86-64 — тот же ZEN NITRO, что на Android и
Windows: одно ядро с Windows-версией (`ZenNitro.Core`, C# / .NET 9) и окно на
Avalonia, внешне один в один с Windows и Android.

> Источник кода — общее решение [zen-nitro-windows](https://github.com/codercat9-cyber/zen-nitro-windows)
> (Windows и Linux на одном ядре). Здесь — снимок того, что нужно для сборки под Linux
> (`tools/sync-linux-repo.sh` там). Прежний клиент на C++/Qt — в истории, метка `qt-legacy`.

## Что умеет

- VLESS (Reality, Vision, gRPC, WS, XHTTP), Hysteria2, TUIC, Trojan, Shadowsocks, VMess — sing-box 1.14 и Xray 26.11;
- AmneziaWG 1.0 / 1.5 / 2.0 / 3 (amneziawg-go v3.1), WARP одной кнопкой;
- подписки (в том числе группы провайдера с балансировщиком), пинг и проверка линии;
- «кольчуга» против резки UDP: смена исходного порта Hysteria2 каждые 10–25 с;
- лёгкое TLS-приветствие (без постквантового ключа — влезает в один пакет);
- kill switch на nftables, fail-closed при подъёме и смене ноды;
- щит zapret2 (nfqws2 + Lua, 6 пресетов и автоподбор);
- ZEN NEURO: следит за линией и лечит её сама — **ноды не меняет никогда**;
- шейпер формы пакетов (ансамбль нейросетей): подбирает нарезку приветствия, паузы, переброс соединения, mux/xmux и прыжки портов под твою сеть; на заморозке пересобирает пакеты на лету — нода и отпечаток прежние;
- постквантовое приветствие для нод, чей сервер REALITY (Xray ≥ 26.9) отвергает лёгкое, — само, по ответу сервера;
- журнал с разбором ошибок ядра по байтам, терминал `zen>`, самопроверка на утечки;
- 8 тем, готическая надпись, трей.

## Установка

Скачайте `ZenNitro-Linux-<версия>-x64.tar.gz` из [релизов](../../releases), распакуйте и
следуйте `README-LINUX.txt`: разовая настройка прав через `pkexec`, затем ярлык.

## Сборка

```bash
./build-linux.sh <папка ядер cores> [папка rules]
```

Нужен .NET 9 SDK. Ядра (sing-box, xray, amneziawg-go, zapret2/nfqws2) — Linux x86-64.

## Устройство

См. [docs/LINUX.md](docs/LINUX.md): права (помощник через `sudo -n`, ядра с
CAP_NET_ADMIN), kill switch, AmneziaWG через UAPI, щит zapret2.

Лицензия — GPL-3.0.
