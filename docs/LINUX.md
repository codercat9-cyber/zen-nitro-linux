# ZEN NITRO для Linux — на общем ядре с Windows

Решение от 06.12.2026: Linux-клиент живёт в этом же решении и использует то же
ядро `ZenNitro.Core`, что Windows. Логика (подписки, конфиги sing-box/Xray,
каскад, сторож, ZEN NEURO, журнал, терминал, audit) одна на обе системы, а не
«похожая». Различается только системный слой и окно.

## Устройство

```
src/
  ZenNitro.Core/            net9.0-windows + net9.0 (Linux); ветки по OperatingSystem.IsWindows()
    Engines/LinuxRoot.cs    вызов корневого помощника через sudo -n (без пароля, без зависаний)
    Engines/SystemProxyLinux.cs  gsettings + ~/.config/environment.d
  ZenNitro.App/             WPF — Windows
  ZenNitro.Desktop/         Avalonia — Linux (и при желании Windows): тот же дизайн
  ZenNitro.Check/           проверки ядра
linux/
  zen-nitro-setup.sh        разовая настройка прав (через pkexec)
  zen-nitro-helper.sh       корневой помощник: белый список команд, ничего лишнего
  zen-nitro.sh              запуск в своём systemd-scope (по нему kill switch пропускает программу)
  install-desktop.sh        ярлык в меню и на рабочем столе
  README-LINUX.txt          инструкция в комплект
```

Сборка Linux: `dotnet publish src/ZenNitro.Desktop -c Release -r linux-x64
--self-contained -p:PublishSingleFile=true` → один файл `ZenNitro`, .NET ставить не надо.

## Права на Linux (без Python и без пароля на каждое подключение)

Разовая настройка `zen-nitro-setup.sh` (через pkexec, пароль один раз):

- Копирует `sing-box` и `amneziawg-go` в `/usr/local/libexec/zen-nitro/`:
  - владелец — root;
  - копиям даётся `setcap cap_net_admin,cap_net_raw,cap_net_bind_service+ep`.
  
  Ядро поднимает TUN и маршруты от имени пользователя. Корень ядру не нужен, поэтому корнем нельзя что-то записать через `cache_file`.
- Ставит `zen-nitro-helper.sh` там же, владелец root, с `sudoers` NOPASSWD только на этот файл. Команды помощника:
  - `ks-on` / `ks-off` — kill switch на nftables. Таблица `inet zen_nitro`:
    - reject всего исходящего, кроме lo, `zentun*`/`zenawg*`, метки ядер 0x5a4e (sing-box `route.default_mark`, AWG fwmark), root, system.slice, scope самой программы и ответов (ct reply);
    - DHCP и локальная сеть проходят.
  - `awg-prep` / `awg-up` / `awg-down` — UAPI-папка, адреса, маршруты (таблица 51820 + «not fwmark», как wg-quick) и DNS интерфейса AmneziaWG. Аргументы проверяются по шаблонам.
  - `dns-flush` — `resolvectl flush-caches`.
- Щит zapret2: `shield-on` / `shield-off` — nfqws2 из `libexec/zapret2` (root-копия) на NFQUEUE 210, таблица `inet zen_nitro_shield`. Если уже работает системная `zen-nfqws.service` — щит не дублируется.

## Сопоставление системного слоя

| Windows | Linux |
|---|---|
| KillSwitch (WFP) | nftables через помощника |
| wintun (TUN ядра) | TUN sing-box `auto_route` + `strict_route` (ядро с CAP_NET_ADMIN) |
| AwgEngine: wintun + netsh | amneziawg-go (CAP_NET_ADMIN) + UAPI-сокет + помощник: адрес и маршруты |
| ProcessJob (Job Object) | группа процессов + PR_SET_PDEATHSIG, погасить всё при выходе |
| ProcEngine: Ctrl+C | SIGINT → SIGTERM → SIGKILL |
| SystemProxy (WinINet, реестр) | gsettings org.gnome.system.proxy + переменные в ~/.config/environment.d |
| TunJanitor (призраки wintun) | удалить брошенные zentun*/zenawg* (`ip link del` через помощника) |
| VpnCleaner (чужие VPN) | `/proc`: процессы чужих VPN, интерфейсы tun*/wg*; DNS — resolvectl |
| Physical (iphlpapi, IP_UNICAST_IF) | NetworkInterface + `/proc/net/route`, SO_BINDTODEVICE |
| Paths: *.exe | без .exe; данные — рядом с программой (data/), как на Windows |
| ZapretEngine: winws2 | nfqws2 + Lua через помощника (shield-on), те же 6 пресетов |

## Чек-лист

- [x] Ядро на два таргета; Win-файлы — в Platform/Win; сборка Windows не изменилась.
- [x] Platform/Linux: KillSwitch, Physical, ProcessJob, ProcEngine, SystemProxy, TunJanitor, VpnCleaner, AwgEngine, Paths.
- [x] ZapretEngine для Linux: nfqws2 + Lua через помощника (shield-on, проверка shield-check — те же 6 пресетов).
- [x] linux/: setup, helper, ярлык.
- [x] ZenNitro.Desktop (Avalonia): главная с кольцом, шторка серверов, настройки плитками, журнал и терминал, трей, 8 тем, готика.
- [x] ZenNitro.Check проходит под Linux: sing-box check, xray -test, nfqws2 --dry-run — 214 из 214 (07.12.2026); с шейпером — 233 из 233 (3.9.8).
- [x] Комплект: ZenNitro + cores/ (Linux-бинарники) + rules/; ярлык на рабочем столе; старая сборка — в архив.
