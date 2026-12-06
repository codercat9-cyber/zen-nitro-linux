# ZEN NITRO для Linux

Антицензурный VPN-клиент для Linux (C++ / Qt 5 / QML) из семейства ZEN NITRO:
[Android](https://github.com/codercat9-cyber/zen-nitro) · Windows (`zen-nitro-windows`) · Linux.

Состояние на 06.12.2026 — **шаг 1 из лесенки** (подробно — `ИЗМЕНЕНИЯ.md`):

- ядра: sing-box 1.14.6, Xray 26.11.9; DPI-щит — zapret2 v1.0.8 (`nfqws2`, Lua-стратегии);
- конфиг как у Android 3.9.6: лёгкий TLS-отпечаток, DNS по DoH (имя сервера —
  шифрованно), split-DNS для `.local/.lan`, обход РУ только по согласию, IPv6 в TUN
  и отказ, QUIC к TCP-ноде — отказ, Clash API с секретом, Xray: sniff, слеш XHTTP,
  переброс потока (`tcpUserTimeout`).

Идёт перепись клиента целиком на C++ без Python — в паритете с Android и Windows:
подписки, kill switch на nftables, кольчуга против резки UDP, сторож, разбор ошибок
ядра по байтам. Нейросеть ноды не переключает — только настройки и форма пакетов.

Сборка: `cmake . && make` (нужны Qt 5.15: Core, Quick).

Лицензия — GPL-3.0.
