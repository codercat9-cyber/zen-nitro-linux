ZEN NITRO для Linux (x86-64)
============================

То же ядро, что у Windows-версии (ZenNitro.Core), и тот же вид, что у Android
и Windows: кольцо подключения, серверы по подпискам, журнал и терминал «zen>»,
WARP одной кнопкой, ZEN NEURO, kill switch, щит zapret2.

Установка — три шага
--------------------
1. Распакуйте архив куда угодно, например в ~/Приложения/ZEN NITRO
   (настройки и журнал лежат рядом, в папке data — программа переносная).

2. Разовая настройка прав (пароль спросят один раз):

       pkexec bash "<папка ZEN NITRO>/linux/zen-nitro-setup.sh" "<папка ZEN NITRO>"

   Или просто запустите программу и нажмите кольцо — она предложит то же
   сама (Настройки → Права Linux).

   Что делает настройка: кладёт sing-box и amneziawg-go в
   /usr/local/libexec/zen-nitro с правом CAP_NET_ADMIN (TUN без root) и
   маленький помощник zen-nitro-helper.sh (kill switch на nftables, адреса и
   маршруты AmneziaWG, DNS, щит zapret2). sudoers разрешает без пароля только
   его — проверка visudo. Снять всё:

       pkexec bash "<папка ZEN NITRO>/linux/zen-nitro-setup.sh" --remove

3. Ярлык в меню и на рабочем столе:

       bash "<папка ZEN NITRO>/linux/install-desktop.sh"

Запуск — с ярлыка или ./zen-nitro.sh (он кладёт программу в свой
systemd-scope, по нему kill switch пропускает её собственные проверки).

Что нужно в системе
-------------------
• systemd, nftables (nft), iproute2 (ip), sudo, pkexec (polkit);
• resolvectl (systemd-resolved) — для DNS профилей AmneziaWG;
• значок в трее: KDE, XFCE, Cinnamon — сразу; GNOME — с расширением
  «AppIndicator and KStatusNotifierItem Support».

Папки
-----
ZenNitro         программа (.NET 9, Avalonia, всё внутри)
zen-nitro.sh     запуск
cores/           sing-box, xray, amneziawg-go, zapret2/nfqws2 (+ lua), VERSIONS.txt
rules/           geosite-ru, geoip-ru, geosite-ads (.srs)
linux/           настройка прав, помощник, ярлык
data/            появится при первом запуске: настройки, ноды, журнал

Лицензия — GPL-3.0 (LICENSE.txt), лицензии ядер — cores/licenses.
