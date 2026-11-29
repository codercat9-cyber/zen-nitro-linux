#include <QGuiApplication>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QProcess>
#include <QObject>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QFile>
#include <QDir>
#include <QFileInfo>
#include <QVariantList>
#include <QElapsedTimer>
#include <QNetworkAccessManager>
#include <QNetworkRequest>
#include <QNetworkReply>
#include <QNetworkProxy>
#include <QUrl>
#include <QVariantMap>
#include <QTimer>
#include <QRegularExpression>
#include <QHostInfo>
#include <QHostAddress>
#include <QTcpSocket>
#include <QDateTime>
#include <QTextStream>
#include <QPointer>
#include <QProcessEnvironment>
#include <QSettings>
#include <QRandomGenerator>
#include <csignal>
#include <sys/types.h>

// =============================================================================
//  ZEN DPI BLASTER — ядро
//
//  ПРАВИЛА БЕЗОПАСНОСТИ (нарушать нельзя — можно потерять связь с машиной):
//   1. Никаких pkill/killall по имени "sing-box" — так убивается ЧУЖОЙ VPN
//      (например Karing), через который пользователь подключён к машине.
//      Убиваем только собственные дочерние процессы по их PID.
//   2. fix-vpn.sh НЕ запускается автоматически: внутри killall -9 sing-box
//      и удаление интерфейсов.
//   3. TUN-режим блокируется, если в системе уже поднят чужой туннель:
//      auto_route/strict_route перехватят весь трафик и оборвут удалённый сеанс.
// =============================================================================

namespace Zen {

static const QString BASE_DIR   = QStringLiteral("/home/cat-operator/Рабочий стол/ВПН-ы/RKNSOSILINUX");
static const QString CFG_PATH   = BASE_DIR + QStringLiteral("/gui_config.json");
static const QString SUBS_PATH  = BASE_DIR + QStringLiteral("/subscriptions.json");
static const QString FETCH_PY   = QStringLiteral("/home/cat-operator/Рабочий стол/ВПН-ы/zen-cpp/fetch_nodes.py");
static const QString AUTOHOSTS  = BASE_DIR + QStringLiteral("/autohostlist.txt");
static const QString AWG_STORE  = BASE_DIR + QStringLiteral("/awg_configs.json");
static const QString AWG_IFACE  = QStringLiteral("zenwg0");                 // НЕ awg0 (серверный)
static const QString AWG_CONF   = BASE_DIR + QStringLiteral("/zenwg0.conf"); // имя файла = имя интерфейса

// Xray-core — 4-й движок для XHTTP (sing-box его НЕ умеет). geoip.dat/geosite.dat рядом.
static const QString XRAY_BIN   = BASE_DIR + QStringLiteral("/xray");
static const QString XRAY_CFG   = BASE_DIR + QStringLiteral("/xray_config.json");

// Нативный hysteria — движок для Gecko-обфускации (sing-box умеет только salamander,
// gecko добавлен в apernet/hysteria v2.9.2; sing-box issue #4171 ещё открыт).
static const QString HYST_BIN   = BASE_DIR + QStringLiteral("/hysteria");
static const QString HYST_CFG   = BASE_DIR + QStringLiteral("/hysteria_config.yaml");

// Гео-роутинг: rule-set от SagerNet. КАЧАЕМ ЛОКАЛЬНО и грузим как type:local —
// github raw заблокирован РКН на прямом пути, remote+download_detour:direct
// вешает старт sing-box (context deadline). Локальный кэш надёжнее.
static const QString GEO_DIR = BASE_DIR + QStringLiteral("/geo");
struct RuleSet { const char *tag; const char *url; };
static const RuleSet GEO_SETS[] = {
    { "geosite-ads",   "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs" },
    { "geoip-ru",      "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs" },
    { "geosite-ru",    "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ru.srs" },
};
static const int GEO_SET_COUNT = int(sizeof(GEO_SETS) / sizeof(GEO_SETS[0]));
static QString geoFile(const QString &tag) { return GEO_DIR + "/" + tag + ".srs"; }

static const int PORT_MIXED = 10808;   // sing-box mixed (SOCKS+HTTP)
static const int PORT_DPI   = 10809;   // tpws socks
static const int PORT_CLASH = 9095;    // clash_api (9090 может быть занят чужим клиентом)

static const QString TUN_NAME = QStringLiteral("zentun0"); // НЕ tun1: его удаляет fix-vpn.sh

// Интерфейсы, которые нам не принадлежат: их наличие = чужой активный туннель.
static const QStringList FOREIGN_IFACE_PREFIXES = { "tun", "wg", "awg", "proton", "nordlynx" };

// Стратегии обхода DPI.
//
// profile — имя профиля системного nfqws (Zapret 2). Это ОСНОВНОЙ щит: он
//   работает на уровне пакетов и прикрывает весь трафик машины.
// tpws    — аргументы SOCKS-прокси tpws. Он нужен ТОЛЬКО как цепочка для
//   хендшейка самого ядра, когда VPN идёт поверх щита. Как самостоятельный
//   щит он бесполезен: в SOCKS-прокси никто не ходит, пока приложение не
//   настроено на него вручную — именно поэтому «только DPI» раньше не давал
//   работающего YouTube.
struct DpiStrategy { const char *name; const char *profile; const char *tpws; };
static const DpiStrategy DPI_STRATEGIES[] = {
    { "Бронебойная (по умолчанию)", "default", "--tlsrec=midsld --split-pos=midsld --disorder --oob" },
    { "YouTube и Google",           "youtube", "--split-pos=1,midsld,sniext+1 --disorder --oob" },
    { "Без QUIC — видео по TCP",    "noquic",  "--split-pos=1,midsld,sniext+1 --disorder --oob" },
    { "Мягкая (ничего не ломает)",  "soft",    "--tlsrec=midsld" },
    { "Тяжёлая (badseq)",           "hard",    "--split-pos=1,midsld --disorder --oob" },
};
static const QString NFQWS_SERVICE = QStringLiteral("zen-nfqws.service");
static const int DPI_STRATEGY_COUNT = int(sizeof(DPI_STRATEGIES) / sizeof(DPI_STRATEGIES[0]));

// Домены и зоны, которые ходят мимо VPN.
static QStringList ruDomainSuffixes() {
    return QStringList() << ".ru" << ".рф" << ".su" << ".by" << "yandex.net" << "yandex.ru"
                         << "vk.com" << "vk.ru" << "mail.ru" << "ok.ru" << "gosuslugi.ru"
                         << "sberbank.ru" << "tinkoff.ru" << "avito.ru" << "wildberries.ru"
                         << "ozon.ru" << "2gis.com" << "rutube.ru";
}

// ЛЁГКОЕ ПРИВЕТСТВИЕ (как в Android 3.9.6, core/LightHello.kt).
//
// В sing-box 1.14.6 приветствие Reality с chrome/firefox/safari/random(ized)
// несёт постквантовый ключ X25519MLKEM768 и весит 1,5–1,9 КБ — два TCP-пакета.
// Такие ТСПУ глушит с 10.11.2026. edge и ios — 517 байт, как раньше. Замер на
// этом ПК: tools/hello-size.sh в репозитории Zen Nitro. Без Reality тяжёлым
// был и раньше только chrome — его не трогаем (так делает и Android).
static QString lightFp(const QString &fp, bool reality) {
    const QString f = fp.toLower();
    if (f.isEmpty()) return QStringLiteral("edge");
    static const QStringList heavyReality = { "chrome", "firefox", "safari", "random", "randomized" };
    static const QStringList heavyTls     = { "firefox", "safari", "random", "randomized" };
    if ((reality ? heavyReality : heavyTls).contains(f)) return QStringLiteral("edge");
    return f;
}

// Отпечаток для Xray (как XrayEngine.xrayFp в Android): у его uTLS chrome,
// firefox и safari уже с постквантовым ключом. hellochrome_120 — настоящий
// Chrome без ключа, 517–596 байт. «android» не умеет TLS 1.3 — Reality с ним
// не стартует вовсе.
static QString xrayFp(const QString &fp, bool reality) {
    const QString f = fp.toLower();
    if (f.isEmpty() || f == "chrome" || f == "firefox" || f == "safari" || f == "edge"
        || f == "random" || f == "randomized") return QStringLiteral("hellochrome_120");
    if (f == "android" && reality) return QStringLiteral("hellochrome_120");
    return f;
}

// Случайная строка для паролей локальных входов и секрета Clash API.
static QString randomToken(int len) {
    static const char abc[] = "abcdefghijkmnpqrstuvwxyz23456789";
    QString s;
    for (int i = 0; i < len; i++) s += QChar(abc[QRandomGenerator::system()->bounded(int(sizeof(abc) - 1))]);
    return s;
}

} // namespace Zen

// Короткий бейдж протокола/транспорта для разделения серверов в списке.
static QString protoBadge(const QJsonObject &n) {
    const QString t = n["type"].toString();
    if (t == "VLESS") {
        const bool reality = !n["pbk"].toString().isEmpty();
        const QString tr = n["type_transport"].toString();
        if (reality) {
            return n["flow"].toString().contains("vision") ? QStringLiteral("Reality-Vision")
                                                           : QStringLiteral("Reality");
        }
        if (tr == "ws")    return QStringLiteral("VLESS-WS");
        if (tr == "grpc")  return QStringLiteral("VLESS-gRPC");
        if (tr == "xhttp" || tr == "http") return QStringLiteral("VLESS-XHTTP");
        return QStringLiteral("VLESS-TLS");
    }
    if (t == "Hysteria2") {
        const QString ob = n["obfs"].toString();
        if (ob == "gecko") return QStringLiteral("Hy2-Gecko");   // нативный движок
        return ob.isEmpty() ? QStringLiteral("Hysteria2") : QStringLiteral("Hy2-Salamander");
    }
    if (t == "TUIC")        return QStringLiteral("TUIC");
    if (t == "Trojan")      return QStringLiteral("Trojan");
    if (t == "Shadowsocks") return QStringLiteral("SS");
    if (t == "AmneziaWG")   return QStringLiteral("AWG-2.0");
    return t;
}

// Достаёт Endpoint host:port из текста AmneziaWG .conf.
static void awgEndpoint(const QString &conf, QString &host, int &port) {
    host.clear(); port = 0;
    const QRegularExpression re(QStringLiteral("(?im)^\\s*Endpoint\\s*=\\s*(.+?):(\\d+)\\s*$"));
    const QRegularExpressionMatch m = re.match(conf);
    if (m.hasMatch()) { host = m.captured(1).trimmed(); port = m.captured(2).toInt(); }
}


class Backend : public QObject {
    Q_OBJECT
    Q_PROPERTY(QVariantList serverList READ serverList NOTIFY serversLoaded)
    Q_PROPERTY(int selectedServer READ selectedServer WRITE setSelectedServer NOTIFY selectedServerChanged)
    Q_PROPERTY(bool dpiEnabled READ dpiEnabled WRITE setDpiEnabled NOTIFY settingsChanged)
    Q_PROPERTY(bool tunEnabled READ tunEnabled WRITE setTunEnabled NOTIFY settingsChanged)
    Q_PROPERTY(QString currentServerInfo READ currentServerInfo NOTIFY currentServerInfoChanged)

    Q_PROPERTY(bool autoOptimize READ autoOptimize WRITE setAutoOptimize NOTIFY settingsChanged)
    Q_PROPERTY(int protocolMode READ protocolMode WRITE setProtocolMode NOTIFY settingsChanged)
    Q_PROPERTY(bool useCustomConfig READ useCustomConfig WRITE setUseCustomConfig NOTIFY settingsChanged)
    Q_PROPERTY(QString customConfigText READ customConfigText WRITE setCustomConfigText NOTIFY settingsChanged)
    Q_PROPERTY(QString subUrl READ subUrl WRITE setSubUrl NOTIFY settingsChanged)
    Q_PROPERTY(int ipStrategy READ ipStrategy WRITE setIpStrategy NOTIFY settingsChanged)

    Q_PROPERTY(QString pingStr READ pingStr NOTIFY statsChanged)
    Q_PROPERTY(int connectionState READ connectionState NOTIFY statusChanged)
    Q_PROPERTY(QString speedStr READ speedStr NOTIFY statsChanged)
    Q_PROPERTY(bool tunMode READ tunMode WRITE setTunMode NOTIFY settingsChanged)

    // Новое: выбор стратегии обхода DPI + предупреждение о чужом туннеле.
    Q_PROPERTY(int dpiStrategy READ dpiStrategy WRITE setDpiStrategy NOTIFY settingsChanged)
    Q_PROPERTY(QStringList dpiStrategyList READ dpiStrategyList CONSTANT)
    Q_PROPERTY(QString guardWarning READ guardWarning NOTIFY statusChanged)
    // Что проверяется прямо сейчас — текст под кольцом, пока крутится комета.
    Q_PROPERTY(QString stage READ stage NOTIFY statusChanged)
    // Чем именно мы подключены: 0 — ничем, 1 — VPN, 2 — только щит DPI, 3 — оба.
    // Раньше этого различия не было, и при поднятом ОДНОМ щите интерфейс
    // рапортовал «подключено к серверу», хотя никакого туннеля нет.
    Q_PROPERTY(int connKind READ connKind NOTIFY statusChanged)
    Q_PROPERTY(QString exitIp READ exitIp NOTIFY statusChanged)

    // Фичи в духе Karing.
    Q_PROPERTY(bool killSwitch READ killSwitch WRITE setKillSwitch NOTIFY settingsChanged)
    Q_PROPERTY(bool geoRouting READ geoRouting WRITE setGeoRouting NOTIFY settingsChanged)
    Q_PROPERTY(bool autoReconnect READ autoReconnect WRITE setAutoReconnect NOTIFY settingsChanged)
    Q_PROPERTY(bool killOthers READ killOthers WRITE setKillOthers NOTIFY settingsChanged)

public:
    explicit Backend(QObject *parent = nullptr)
        : QObject(parent),
          m_state(0), m_selected(0), m_dpi(false), m_tun(false),
          m_ping("-- ms"), m_speed("-- KB/s"),
          m_autoOptimize(true), m_protocolMode(0), m_useCustomConfig(false),
          m_tunMode(false), m_customConfigText(""), m_subUrl(""), m_ipStrategy(0),
          m_dpiStrategy(0),
          m_killSwitch(false), m_geoRouting(true), m_autoReconnect(true), m_killOthers(true),
          m_lastBytes(0), m_busy(false), m_dpiOwned(false), m_intentionalStop(false),
          m_awgActive(false), m_reconnectTries(0)
    {
        // Пароля в коде БОЛЬШЕ НЕТ.
        //
        // Здесь лежал root-пароль машины открытым текстом — он попадал в
        // собранный бинарник, а его раздают людям. Любой, у кого есть файл,
        // доставал пароль обычным `strings`.
        //
        // Теперь root-команды разрешены точечно и без пароля через
        // /etc/sudoers.d/zen-nfqws (служба щита) и /etc/sudoers.d/rknsosi
        // (ядро sing-box для TUN). Переменная ZEN_SUDO_PASS осталась только
        // как запасной путь для машин, где эти правила не установлены.
        m_sudoPass = QProcessEnvironment::systemEnvironment().value("ZEN_SUDO_PASS");

        sbProcess   = new QProcess(this);
        dpiProcess  = new QProcess(this);
        xrayProcess = new QProcess(this);
        hystProcess = new QProcess(this);
        netManager  = new QNetworkAccessManager(this);
        // Отдельный менеджер для DoH: ему нельзя ходить через прокси приложения —
        // адрес сервера нужен ДО того, как туннель поднят.
        dohManager  = new QNetworkAccessManager(this);
        dohManager->setProxy(QNetworkProxy::NoProxy);

        loadSettings();
        // Любое изменение настройки сразу уходит на диск: отдельной кнопки
        // «сохранить» нет и быть не должно.
        connect(this, &Backend::settingsChanged,       this, &Backend::saveSettings);
        connect(this, &Backend::selectedServerChanged, this, &Backend::saveSettings);

        wireProcessSignals();

        // Загрузку подписок откладываем до старта event-loop, иначе окно висит
        // до конца сетевого запроса (fetch_nodes.py может тянуться секунды).
        QTimer::singleShot(0, this, &Backend::loadServers);

        m_statsTimer = new QTimer(this);
        connect(m_statsTimer, &QTimer::timeout, this, &Backend::pollStats);
        m_statsTimer->start(2000);
    }

    ~Backend() override {
        // Гасим только своих детей, без системных pkill.
        m_intentionalStop = true;
        stopOwnProcess(sbProcess);
        stopOwnProcess(xrayProcess);
        stopOwnProcess(hystProcess);
        if (m_dpiOwned) stopOwnProcess(dpiProcess);
    }

    int connectionState() const { return m_state; }
    QVariantList serverList() const { return m_servers; }
    int selectedServer() const { return m_selected; }
    void setSelectedServer(int idx) {
        m_selected = idx;
        emit selectedServerChanged();
        emit currentServerInfoChanged(currentServerInfo());
    }
    bool dpiEnabled() const { return m_dpi; }
    void setDpiEnabled(bool v) { m_dpi = v; emit settingsChanged(); }
    bool tunEnabled() const { return m_tun; }
    void setTunEnabled(bool v) { m_tun = v; emit settingsChanged(); }
    bool autoOptimize() const { return m_autoOptimize; }
    void setAutoOptimize(bool v) { m_autoOptimize = v; emit settingsChanged(); }
    int protocolMode() const { return m_protocolMode; }
    void setProtocolMode(int v) { m_protocolMode = v; emit settingsChanged(); }
    bool useCustomConfig() const { return m_useCustomConfig; }
    void setUseCustomConfig(bool v) { m_useCustomConfig = v; emit settingsChanged(); }
    QString customConfigText() const { return m_customConfigText; }
    void setCustomConfigText(const QString &v) { m_customConfigText = v; emit settingsChanged(); }
    QString subUrl() const { return m_subUrl; }
    void setSubUrl(const QString &v) { m_subUrl = v; emit settingsChanged(); }
    int ipStrategy() const { return m_ipStrategy; }
    void setIpStrategy(int v) { m_ipStrategy = v; emit settingsChanged(); }
    bool tunMode() const { return m_tunMode; }
    void setTunMode(bool v) { m_tunMode = v; emit settingsChanged(); }
    QString pingStr() const { return m_ping; }
    QString speedStr() const { return m_speed; }
    QString stage() const { return m_stage; }
    int connKind() const {
        if (m_state != 2) return 0;
        if (m_tun && m_dpi) return 3;
        if (m_tun) return 1;
        if (m_dpi) return 2;
        return 0;
    }
    QString exitIp() const { return m_exitIp; }

    // Минимальная длительность этапа подключения.
    //
    // Проверки укладываются в секунду-две, а перелив кольца из аквы в кровь
    // идёт 4,2 с — и комета не успевала сделать даже оборота: подключение
    // заканчивалось раньше, чем анимация начиналась. Держим этап до конца
    // перелива. Это не искусственная пауза ради красоты: пока идёт ожидание,
    // счётчик уже показывает результаты замеров, а разрыв связи в первые
    // секунды успевает всплыть до того, как мы отрапортуем «подключено».
    static const int MIN_CONNECT_MS = 4600;

    void holdForAnimation() {
        if (!m_connectClock.isValid()) return;
        while (m_connectClock.elapsed() < MIN_CONNECT_MS && !m_intentionalStop)
            QThread_msleep(80);          // внутри крутится event-loop — анимация живёт
    }

    void setStage(const QString &s) {
        if (m_stage == s) return;
        m_stage = s;
        emit statusChanged();
        // Даём кадру отрисоваться: иначе все этапы промелькнут за один тик
        // и человек увидит только мгновенный скачок в «готово».
        QCoreApplication::processEvents(QEventLoop::AllEvents, 30);
    }

    int dpiStrategy() const { return m_dpiStrategy; }
    void setDpiStrategy(int v) {
        if (v >= 0 && v < Zen::DPI_STRATEGY_COUNT) { m_dpiStrategy = v; emit settingsChanged(); }
    }
    QStringList dpiStrategyList() const {
        QStringList l;
        for (int i = 0; i < Zen::DPI_STRATEGY_COUNT; i++) l << QString::fromUtf8(Zen::DPI_STRATEGIES[i].name);
        return l;
    }
    QString guardWarning() const { return m_guardWarning; }
    bool killSwitch() const { return m_killSwitch; }
    void setKillSwitch(bool v) { m_killSwitch = v; emit settingsChanged(); }
    bool geoRouting() const { return m_geoRouting; }
    void setGeoRouting(bool v) { m_geoRouting = v; emit settingsChanged(); }
    bool autoReconnect() const { return m_autoReconnect; }
    void setAutoReconnect(bool v) { m_autoReconnect = v; emit settingsChanged(); }
    bool killOthers() const { return m_killOthers; }
    void setKillOthers(bool v) { m_killOthers = v; emit settingsChanged(); }

public slots:
    Q_INVOKABLE void loadServers() {
        emit logMsg("Загружаю подписки...");
        QProcess p;
        p.start(QStringLiteral("/usr/bin/python3"), QStringList() << Zen::FETCH_PY);
        if (!p.waitForFinished(45000)) {
            p.kill();
            emit logMsg("❌ Таймаут загрузки подписок (45с).");
            return;
        }
        const QByteArray data = p.readAllStandardOutput();
        const QByteArray errData = p.readAllStandardError();
        if (!errData.trimmed().isEmpty())
            emit logMsg("[fetch] " + QString::fromUtf8(errData).trimmed());

        QJsonParseError perr {};
        const QJsonDocument doc = QJsonDocument::fromJson(data, &perr);
        if (perr.error != QJsonParseError::NoError || !doc.isArray()) {
            emit logMsg(QString("❌ Не смог разобрать список нод: %1").arg(perr.errorString()));
            return;
        }

        // Разделение серверов по конфигам: группируем по протоколу, внутри — по пингу.
        QList<QJsonObject> sorted;
        for (const QJsonValue &v : doc.array()) sorted.append(v.toObject());
        std::sort(sorted.begin(), sorted.end(), [](const QJsonObject &a, const QJsonObject &b) {
            const QString pa = protoBadge(a), pb = protoBadge(b);
            if (pa != pb) return pa < pb;
            int ta = a["ping"].toInt(), tb = b["ping"].toInt();
            if (ta <= 0 || ta >= 900) ta = 100000;
            if (tb <= 0 || tb >= 900) tb = 100000;
            return ta < tb;
        });

        m_servers.clear();
        m_nodes = QJsonArray();

        for (const QJsonObject &obj : sorted) {
            m_nodes.append(obj);
            QVariantMap smap;
            const QString name = obj["name"].toString();
            const QString badge = protoBadge(obj);
            smap["name"] = name;
            smap["proto"] = badge;
            smap["desc"] = badge + " · " + obj["addr"].toString();
            const int ping = obj["ping"].toInt();
            const QString pingTxt = (ping > 0 && ping < 900) ? QString::number(ping) + "ms"
                                                             : QStringLiteral("нет ответа");
            smap["display"] = "[" + badge + "]  " + name + "  ·  " + pingTxt;
            smap["ping"] = ping;
            m_servers.append(smap);
        }

        // Домешиваем сохранённые AmneziaWG-конфиги как отдельные ноды.
        const QJsonArray awg = readAwgArray();
        for (const QJsonValue &v : awg) {
            const QJsonObject a = v.toObject();
            const QString conf = a["conf"].toString();
            QString host; int port = 0;
            awgEndpoint(conf, host, port);
            QJsonObject node;
            node["type"] = "AmneziaWG";
            node["name"] = a["name"].toString();
            node["conf"] = conf;
            node["addr"] = host;
            node["port"] = port;
            node["ping"] = 0;
            m_nodes.append(node);
            QVariantMap smap;
            smap["name"] = a["name"].toString();
            smap["proto"] = QStringLiteral("AWG-2.0");
            smap["desc"] = QStringLiteral("AWG-2.0 · ") + host;
            smap["display"] = "[AWG-2.0]  " + a["name"].toString() + "  ·  " + host;
            smap["ping"] = 0;
            m_servers.append(smap);
        }

        if (m_selected >= m_servers.size()) m_selected = 0;

        emit serversLoaded();
        emit currentServerInfoChanged(currentServerInfo());
        emit logMsg(QString("Загружено серверов: %1.").arg(m_servers.size()));
    }

    Q_INVOKABLE QVariantList getSubscriptions() {
        QVariantList list;
        QFile file(Zen::SUBS_PATH);
        if (file.open(QIODevice::ReadOnly)) {
            const QJsonArray arr = QJsonDocument::fromJson(file.readAll()).array();
            file.close();
            for (int i = 0; i < arr.size(); i++) {
                const QJsonObject obj = arr[i].toObject();
                QVariantMap m;
                m["url"] = obj["url"].toString();
                m["name"] = obj["name"].toString();
                list.append(m);
            }
        }
        return list;
    }

    Q_INVOKABLE void addSubscription(const QString &url, const QString &name) {
        QJsonArray arr = readSubsArray();
        QJsonObject obj;
        obj["url"] = url;
        obj["name"] = name;
        arr.append(obj);
        writeSubsArray(arr);
    }

    Q_INVOKABLE void removeSubscription(int index) {
        QJsonArray arr = readSubsArray();
        if (index >= 0 && index < arr.size()) {
            arr.removeAt(index);
            writeSubsArray(arr);
        }
    }

    QString currentServerInfo() {
        if (m_selected >= 0 && m_selected < m_servers.size()) {
            const QVariantMap m = m_servers[m_selected].toMap();
            return m["name"].toString() + "\n" + m["desc"].toString();
        }
        return QStringLiteral("Сервер не выбран");
    }

    // ------------------------------------------------------ AmneziaWG (.conf)

    Q_INVOKABLE QVariantList getAwgConfigs() {
        QVariantList list;
        const QJsonArray arr = readAwgArray();
        for (const QJsonValue &v : arr) {
            const QJsonObject o = v.toObject();
            QVariantMap m;
            m["name"] = o["name"].toString();
            list.append(m);
        }
        return list;
    }

    // Принимает вставленный текст .conf. Имя берётся из аргумента или из Endpoint.
    Q_INVOKABLE void addAwgConfig(const QString &name, const QString &conf) {
        if (!conf.contains("[Interface]") || !conf.contains("[Peer]")) {
            emit logMsg("❌ Это не похоже на AmneziaWG .conf (нет [Interface]/[Peer]).");
            return;
        }
        QString host; int port = 0;
        awgEndpoint(conf, host, port);
        if (host.isEmpty() || port == 0) {
            emit logMsg("❌ В конфиге не найден Endpoint = host:port.");
            return;
        }
        QString nm = name.trimmed();
        if (nm.isEmpty()) nm = "AWG " + host;
        QJsonArray arr = readAwgArray();
        QJsonObject o;
        o["name"] = nm;
        o["conf"] = conf;
        arr.append(o);
        writeFile(Zen::AWG_STORE, QJsonDocument(arr).toJson());
        emit logMsg("✅ AmneziaWG-конфиг добавлен: " + nm);
        loadServers();
    }

    Q_INVOKABLE void removeAwgConfig(int index) {
        QJsonArray arr = readAwgArray();
        if (index >= 0 && index < arr.size()) {
            arr.removeAt(index);
            writeFile(Zen::AWG_STORE, QJsonDocument(arr).toJson());
            loadServers();
        }
    }

    // Karing-фича: выбрать живую ноду с минимальным пингом.
    Q_INVOKABLE void autoSelectBest() {
        int best = -1, bestPing = 100000;
        for (int i = 0; i < m_servers.size(); i++) {
            const int p = m_servers[i].toMap()["ping"].toInt();
            const QString proto = m_servers[i].toMap()["proto"].toString();
            if (proto == "AWG-2.0") continue;          // AWG не пингуется по TCP
            if (p > 0 && p < 900 && p < bestPing) { bestPing = p; best = i; }
        }
        if (best >= 0) {
            setSelectedServer(best);
            emit logMsg(QString("🚀 Авто-выбор: %1 (%2 ms)")
                            .arg(m_servers[best].toMap()["name"].toString()).arg(bestPing));
        } else {
            emit logMsg("⚠️ Нет живых нод для авто-выбора — нажмите «Обновить».");
        }
    }

    // Единственная точка входа из UI. Никакой рекурсии: строго connect/disconnect.
    Q_INVOKABLE void toggleConnection() {
        if (m_busy) {
            emit logMsg("⏳ Уже выполняется операция, подождите...");
            return;
        }
        if (m_state == 0) doConnect();
        else              doDisconnect(false);
    }

    // Диагностика: проверяет, что реально живо. Ничего не меняет.
    Q_INVOKABLE void runDiagnostics() {
        emit logMsg("──── ДИАГНОСТИКА ────");
        emit logMsg(QString("DPI-прокси (%1): %2").arg(Zen::PORT_DPI)
                        .arg(isSocksAlive(Zen::PORT_DPI) ? "✅ отвечает" : "❌ мёртв"));
        emit logMsg(QString("VPN-прокси (%1): %2").arg(Zen::PORT_MIXED)
                        .arg(isSocksAlive(Zen::PORT_MIXED) ? "✅ отвечает" : "❌ мёртв"));
        const QStringList foreign = foreignTunnels();
        if (foreign.isEmpty()) emit logMsg("Чужих туннелей не найдено.");
        else emit logMsg("⚠️ Активны чужие туннели: " + foreign.join(", ") + " — TUN-режим заблокирован.");
        emit logMsg("─────────────────────");
    }

signals:
    void statsChanged();
    void serversLoaded();
    void selectedServerChanged();
    void currentServerInfoChanged(const QString &info);
    void statusChanged();
    void settingsChanged();
    void logMsg(const QString &msg);

private:
    // ---------------------------------------------------------------- процессы

    void wireProcessSignals() {
        connect(sbProcess, &QProcess::readyReadStandardOutput, this, [this]() {
            handleSingBoxOutput(QString::fromUtf8(sbProcess->readAllStandardOutput()));
        });
        connect(sbProcess, &QProcess::readyReadStandardError, this, [this]() {
            handleSingBoxOutput(QString::fromUtf8(sbProcess->readAllStandardError()));
        });
        connect(sbProcess, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
                this, [this](int code, QProcess::ExitStatus) {
            if (m_intentionalStop || m_reconnecting) return;  // управляемая остановка — не краш
            if (m_state == 0) return;
            emit logMsg(QString("⚠️ Движок VPN завершился (код %1).").arg(code));
            if (m_killSwitch)
                emit logMsg("🔒 Kill-switch: прокси-порт мёртв — трафик приложений не утечёт напрямую.");
            if (m_autoReconnect || m_killSwitch) tryReconnect();
            else doDisconnect(true);
        });

        connect(dpiProcess, &QProcess::readyReadStandardOutput, this, [this]() {
            const QString s = QString::fromUtf8(dpiProcess->readAllStandardOutput()).trimmed();
            if (!s.isEmpty()) emit logMsg("[Zapret] " + s);
        });
        connect(dpiProcess, &QProcess::readyReadStandardError, this, [this]() {
            const QString s = QString::fromUtf8(dpiProcess->readAllStandardError()).trimmed();
            if (!s.isEmpty()) emit logMsg("[Zapret] " + s);
        });
        connect(dpiProcess, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
                this, [this](int code, QProcess::ExitStatus) {
            if (m_intentionalStop || m_state == 0) return;
            emit logMsg(QString("⚠️ DPI-щит завершился (код %1).").arg(code));
        });

        connect(xrayProcess, &QProcess::readyReadStandardOutput, this, [this]() {
            const QString s = QString::fromUtf8(xrayProcess->readAllStandardOutput()).trimmed();
            if (!s.isEmpty()) emit logMsg("[Xray] " + s);
        });
        connect(xrayProcess, &QProcess::readyReadStandardError, this, [this]() {
            const QString s = QString::fromUtf8(xrayProcess->readAllStandardError()).trimmed();
            if (!s.isEmpty()) emit logMsg("[Xray] " + s);
        });
        connect(xrayProcess, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
                this, [this](int code, QProcess::ExitStatus) {
            if (m_intentionalStop || m_reconnecting) return;
            if (m_state == 0) return;
            emit logMsg(QString("⚠️ Движок Xray завершился (код %1).").arg(code));
            if (m_autoReconnect || m_killSwitch) tryReconnect();
            else doDisconnect(true);
        });

        connect(hystProcess, &QProcess::readyReadStandardOutput, this, [this]() {
            const QString s = QString::fromUtf8(hystProcess->readAllStandardOutput()).trimmed();
            if (!s.isEmpty()) emit logMsg("[Hysteria] " + s);
        });
        connect(hystProcess, &QProcess::readyReadStandardError, this, [this]() {
            const QString s = QString::fromUtf8(hystProcess->readAllStandardError()).trimmed();
            if (!s.isEmpty()) emit logMsg("[Hysteria] " + s);
        });
        connect(hystProcess, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
                this, [this](int code, QProcess::ExitStatus) {
            if (m_intentionalStop || m_reconnecting) return;
            if (m_state == 0) return;
            emit logMsg(QString("⚠️ Движок Hysteria завершился (код %1).").arg(code));
            if (m_autoReconnect || m_killSwitch) tryReconnect();
            else doDisconnect(true);
        });
    }

    void handleSingBoxOutput(const QString &raw) {
        const QString out = raw.trimmed();
        if (out.isEmpty()) return;
        emit logMsg("[Sing-Box] " + out);

        if (m_state == 1 && (out.contains("sing-box started", Qt::CaseInsensitive) ||
                             out.contains("server started", Qt::CaseInsensitive))) {
            // «sing-box started» значит лишь, что процесс инициализировался.
            // Канала может не быть вовсе. Раньше отсюда сразу выставлялось
            // «подключено»: кольцо краснело за долю секунды, а проверки шли
            // уже поверх мнимого успеха. Состояние ставит doConnect — после них.
            m_reconnectTries = 0;      // успешно поднялись — сбрасываем счётчик
            startTrafficStream();
        }

        // Фатальные ошибки: гасим корректно, БЕЗ повторного toggle.
        if (out.contains("address already in use", Qt::CaseInsensitive)) {
            emit logMsg("❌ Порт занят. Останавливаю. Проверьте, не запущен ли второй экземпляр.");
            QTimer::singleShot(0, this, [this]() { doDisconnect(true); });
            return;
        }
        if (out.contains("FATAL", Qt::CaseInsensitive)) {
            emit logMsg("❌ Критическая ошибка движка. Останавливаю.");
            QTimer::singleShot(0, this, [this]() { doDisconnect(true); });
            return;
        }

        // Подсказки без автопереключений.
        //
        // Один и тот же диагноз повторяем не чаще раза в 20 секунд: ядро при
        // обрыве сыплет ошибку на каждую попытку соединения, и лог превращался
        // в десять одинаковых абзацев подряд.
        auto sayOnce = [this](const QString &key, const QStringList &lines) {
            const qint64 now = QDateTime::currentSecsSinceEpoch();
            if (m_lastDiag.value(key, 0) + 20 > now) return;
            m_lastDiag[key] = now;
            for (const QString &l : lines) emit logMsg(l);
        };

        if (out.contains("connection refused", Qt::CaseInsensitive)) {
            // Прежде чем винить ноду — проверяем, куда вообще уходит маршрут.
            // Если к серверу ведёт ЧУЖОЙ туннель, дело не в ноде: пакеты не
            // доходят до неё вовсе. Раньше в этом случае писалось «нода мертва»,
            // и человек перебирал исправные серверы один за другим.
            const QString via = routeIface(m_lastServerIp);
            if (!via.isEmpty() && isForeignTunnel(via)) {
                sayOnce("foreign", {
                    "[Диагноз] Маршрут к серверу идёт через ЧУЖОЙ туннель (" + via + ") и обрывается в нём.",
                    "   Нода тут ни при чём. На машине работает другой VPN-клиент, он забрал маршрутизацию себе.",
                    "   Отключите его — либо пользуйтесь режимом «Только обход DPI»."});
            } else {
                sayOnce("refused", {"[Диагноз] Сервер отказал в соединении — нода, скорее всего, мертва. Выберите другую."});
            }
        } else if (out.contains("timeout", Qt::CaseInsensitive) || out.contains("deadline", Qt::CaseInsensitive)) {
            if (out.contains("quic", Qt::CaseInsensitive) || out.contains("hysteria", Qt::CaseInsensitive))
                sayOnce("quic", {"[Диагноз] Блок QUIC/UDP. Включите obfs=salamander или перейдите на VLESS Reality (TCP)."});
            else
                sayOnce("tcpto", {"[Диагноз] TCP-таймаут: блок по IP или SNI. Включите DPI-щит."});
        } else if (out.contains("tls handshake", Qt::CaseInsensitive) ||
                   out.contains("bad certificate", Qt::CaseInsensitive)) {
            sayOnce("tls", {"[Диагноз] TLS перехвачен DPI. Включите DPI-щит (фрагментация SNI)."});
        }
    }

    // Останавливает ТОЛЬКО наш дочерний процесс. Без pkill/killall.
    void stopOwnProcess(QProcess *proc) {
        if (!proc || proc->state() == QProcess::NotRunning) return;
        proc->terminate();
        if (!proc->waitForFinished(3000)) {
            proc->kill();
            proc->waitForFinished(2000);
        }
    }

    // ------------------------------------------------------------ безопасность

    // Возвращает список чужих туннельных интерфейсов (наш собственный исключён).
    QStringList foreignTunnels() const {
        QStringList found;
        QDir netDir(QStringLiteral("/sys/class/net"));
        const QStringList ifaces = netDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot | QDir::System);
        for (const QString &iface : ifaces) {
            if (iface == Zen::TUN_NAME) continue;              // наш собственный
            for (const QString &pfx : Zen::FOREIGN_IFACE_PREFIXES) {
                if (iface.startsWith(pfx)) { found << iface; break; }
            }
        }
        return found;
    }

    bool isPortBusy(int port) const {
        QTcpSocket s;
        s.connectToHost(QHostAddress::LocalHost, quint16(port));
        return s.waitForConnected(400);
    }

    // Отключает КОНКУРИРУЮЩИЕ туннели/прокси перед подключением нашего VPN,
    // чтобы чужая маршрутизация не мешала.
    //
    // ⛔ ЖЁСТКО ЗАЩИЩЕНЫ (НИКОГДА не трогаем — иначе потеря связи с машиной):
    //    • tun0  — Yggdrasil, через него идёт удалённый доступ пользователя
    //    • awg0  — AmneziaWG-СЕРВЕР пользователя (к нему коннектятся клиенты)
    //    • zenwg0 — наш собственный AWG-интерфейс
    //    • lo / физический NIC
    //    • процесс yggdrasil и наши собственные движки
    void disconnectOthers() {
        emit logMsg("[Очистка] Отключаю конкурирующие туннели и прокси...");

        // Защищённые интерфейсы: их не опускаем ни при каких условиях.
        static const QStringList kProtectedIf = {
            "tun0", "awg0", Zen::AWG_IFACE, "lo", "enp2s0f1", "wlp3s0"
        };
        // Префиксы туннелей-конкурентов, которые можно опускать.
        // ВАЖНО: "tun" НЕ включён намеренно — tunX может быть связан с Yggdrasil
        // (lifeline). Гасим только явных конкурентов (amn0/wg0/proton/…).
        static const QStringList kTunPrefixes = {
            "amn", "wg", "proton", "nordlynx", "wgcf", "mullvad"
        };

        QDir netDir(QStringLiteral("/sys/class/net"));
        const QStringList ifaces = netDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot | QDir::System);
        for (const QString &iface : ifaces) {
            if (kProtectedIf.contains(iface)) continue;         // защита lifeline/сервера
            bool isTun = false;
            for (const QString &p : kTunPrefixes)
                if (iface.startsWith(p)) { isTun = true; break; }
            if (!isTun) continue;
            emit logMsg("[Очистка] Опускаю чужой туннель: " + iface);
            runRoot(QStringList() << "ip" << "link" << "set" << iface << "down", 3000);
        }

        // Гасим конкурирующие VPN/прокси-процессы. НЕ трогаем yggdrasil и наши движки.
        static const QStringList kCompetitors = {
            "AmneziaVPN", "amneziawg-go", "clash", "clash-meta", "mihomo",
            "v2ray", "nekoray", "nekobox", "hiddify", "throne", "wstunnel"
        };
        for (const QString &proc : kCompetitors)
            runRoot(QStringList() << "pkill" << "-f" << proc, 2000);

        emit logMsg("[Очистка] Готово. Yggdrasil (tun0) и сервер awg0 НЕ тронуты.");
    }

    // Полноценная проверка SOCKS5: рукопожатие, а не просто открытый порт.
    bool isSocksAlive(int port) const {
        QTcpSocket s;
        s.connectToHost(QHostAddress::LocalHost, quint16(port));
        if (!s.waitForConnected(500)) return false;
        s.write(QByteArray::fromHex("050100"));
        if (!s.waitForBytesWritten(500)) return false;
        if (!s.waitForReadyRead(1200)) return false;
        const QByteArray rep = s.read(2);
        return rep.size() == 2 && quint8(rep[0]) == 0x05;
    }

    // ------------------------------------------------------------- подключение

    void setState(int s) {
        if (m_state == s) return;
        m_state = s;
        emit statusChanged();
    }

    void doConnect() {
        if (!m_dpi && !m_tun) {
            emit logMsg("❌ Включите хотя бы один режим (VPN или DPI) в настройках.");
            return;
        }

        m_guardWarning.clear();
        m_busy = true;
        m_intentionalStop = false;
        m_reconnectTries = 0;
        if (m_geoRouting) ensureGeoFiles();   // самолечение кэша гео-правил
        setState(1);
        m_connectClock.start();               // отсюда считаем длительность этапа

        // Отключаем конкурирующие туннели/прокси (lifeline tun0/awg0 защищены).
        if (m_killOthers) disconnectOthers();

        // --- Защита туннеля: TUN-режим смертельно опасен при чужом туннеле ---
        if (m_tun && m_tunMode) {
            const QStringList foreign = foreignTunnels();
            if (!foreign.isEmpty()) {
                m_guardWarning = "TUN отключён: активен чужой туннель (" + foreign.join(", ") + ")";
                emit logMsg("🛡️ ЗАЩИТА: обнаружен чужой туннель — " + foreign.join(", "));
                emit logMsg("🛡️ TUN-режим перехватил бы весь трафик и оборвал удалённое подключение.");
                emit logMsg("🛡️ Переключаюсь на безопасный режим прокси (SOCKS/HTTP на "
                            + QString::number(Zen::PORT_MIXED) + ").");
                m_tunMode = false;
                emit settingsChanged();
            }
        }

        // --- DPI-щит ---
        if (m_dpi) {
            if (!startDpiShield()) {
                emit logMsg("❌ Не удалось поднять DPI-щит.");
                doDisconnect(true);
                return;
            }
        }

        // --- VPN ---
        if (m_tun) {
            if (!startVpn()) {
                doDisconnect(true);
                return;
            }
            // Процесс запущен — это ещё не «подключено». Проверяем канал.
            if (!verifyTunnel()) {
                if (!m_intentionalStop)
                    emit logMsg("❌ Туннель не поднялся. Смотрите диагноз выше.");
                doDisconnect(true);
                return;
            }
            if (m_intentionalStop) return;
            setState(2);      // вот теперь честно подключены
        } else {
            // Режим «только щит»: туннеля нет, но проверить надо не меньше —
            // раньше здесь стояло голое setState(2) без единой проверки.
            if (!verifyShield()) {
                doDisconnect(true);
                return;
            }
            setState(2);
        }

        m_busy = false;
        emit statusChanged();
    }

    // ------------------------------------------------------------ DPI-щит
    //
    // Щит — это системный nfqws (Zapret 2), работающий на уровне пакетов через
    // NFQUEUE. Он прикрывает ВЕСЬ трафик машины: браузер, приложения, всё.
    //
    // Раньше здесь поднимался «tpws --socks» на 10809 — обычный SOCKS-прокси.
    // В него никто не ходит, пока приложение вручную не настроено на прокси,
    // поэтому режим «только DPI» рапортовал об успехе, а YouTube в браузере
    // всё равно не открывался: трафик шёл мимо щита. tpws сохранён отдельно —
    // как цепочка для хендшейка ядра (startTpwsChain).

    // Выбранная стратегия с проверкой границ: индекс приходит из QML, а список
    // может измениться между версиями — выход за массив недопустим.
    struct DpiStrategyRef { QString name; QString profile; const char *tpws; };
    DpiStrategyRef strategyRef() const {
        const int i = qBound(0, m_dpiStrategy, Zen::DPI_STRATEGY_COUNT - 1);
        return { QString::fromUtf8(Zen::DPI_STRATEGIES[i].name),
                 QString::fromUtf8(Zen::DPI_STRATEGIES[i].profile),
                 Zen::DPI_STRATEGIES[i].tpws };
    }

    bool shieldRunning() const {
        QProcess p;
        p.start("systemctl", {"is-active", "--quiet", Zen::NFQWS_SERVICE});
        p.waitForFinished(3000);
        return p.exitCode() == 0;
    }

    // Пишет короткий текстовый файл рядом с ядром. Служба читает его при старте.
    static bool writeTextFile(const QString &path, const QString &text) {
        QFile f(path);
        if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text)) return false;
        f.write(text.toUtf8());
        f.close();
        return true;
    }

    // Команды, разрешённые без пароля через /etc/sudoers.d/zen-nfqws.
    // Пароль здесь не нужен и не передаётся.
    int runRootNoPass(const QStringList &argv, int timeoutMs = 20000) {
        QProcess p;
        p.start("sudo", QStringList{"-n"} + argv);
        if (!p.waitForStarted(4000)) return -1;
        if (!p.waitForFinished(timeoutMs)) { p.kill(); return -1; }
        return p.exitCode();
    }

    bool startDpiShield() {
        const DpiStrategyRef s = strategyRef();
        // Запоминаем, работал ли щит ДО нас: чужое (автозапуск) при отключении
        // гасить не будем.
        const bool wasRunning = shieldRunning();

        // Профиль кладём в файл: служба берёт его при старте. GUI таким образом
        // выбирает ИМЯ из готового списка, а не передаёт root-процессу
        // произвольные аргументы.
        if (!writeTextFile(Zen::BASE_DIR + "/nfqws-strategy", s.profile))
            emit logMsg("⚠️ Не удалось записать профиль щита — будет использован прежний.");

        emit logMsg("🛡️ Поднимаю системный щит Zapret 2 (nfqws): " + s.name);
        const int rc = runRootNoPass({"/usr/bin/systemctl", "restart", Zen::NFQWS_SERVICE});

        if (rc != 0) {
            emit logMsg("❌ Не удалось запустить службу " + Zen::NFQWS_SERVICE + ".");
            emit logMsg("   Проверьте, что установлен /etc/sudoers.d/zen-nfqws и сама служба:");
            emit logMsg("   sudo systemctl status " + Zen::NFQWS_SERVICE);
            // Щита нет — но приложение может работать через собственную цепочку.
            return startTpwsChain(/*asFallback=*/true);
        }

        // Служба могла подняться и тут же упасть — проверяем фактическое состояние.
        for (int i = 0; i < 12; i++) {
            if (shieldRunning()) {
                m_shieldOwned = !wasRunning;
                emit logMsg("✅ DPI-щит работает системно — прикрыт весь трафик машины.");
                // Цепочка нужна только вместе с VPN; в режиме «только DPI» она лишняя.
                if (m_tun) startTpwsChain(false);
                return true;
            }
            QThread_msleep(250);
        }
        emit logMsg("❌ Служба " + Zen::NFQWS_SERVICE + " не удержалась. Смотрите:");
        emit logMsg("   journalctl -u " + Zen::NFQWS_SERVICE + " -n 30");
        return startTpwsChain(/*asFallback=*/true);
    }

    // tpws как SOCKS на 10809. Сам по себе трафик системы НЕ прикрывает —
    // используется как detour для хендшейка ядра (и как запасной вариант,
    // если системный щит недоступен).
    bool startTpwsChain(bool asFallback) {
        if (isSocksAlive(Zen::PORT_DPI)) {
            m_dpiOwned = false;
            return true;
        }
        if (isPortBusy(Zen::PORT_DPI)) {
            emit logMsg(QString("⚠️ Порт %1 занят процессом, который не отвечает как SOCKS.").arg(Zen::PORT_DPI));
            return false;
        }
        const QString tpws = Zen::BASE_DIR + "/tpws";
        if (!QFile::exists(tpws)) {
            emit logMsg("⚠️ Не найден бинарник tpws: " + tpws);
            return false;
        }

        QStringList args;
        args << QString("--port=%1").arg(Zen::PORT_DPI) << "--socks";
        args << QString::fromUtf8(strategyRef().tpws).split(' ', Qt::SkipEmptyParts);

        dpiProcess->setWorkingDirectory(Zen::BASE_DIR);
        dpiProcess->start(tpws, args);
        if (!dpiProcess->waitForStarted(4000)) {
            emit logMsg("⚠️ tpws не запустился.");
            return false;
        }
        m_dpiOwned = true;

        for (int i = 0; i < 10; i++) {
            if (isSocksAlive(Zen::PORT_DPI)) {
                if (asFallback) {
                    emit logMsg("⚠️ Системный щит недоступен — работает только цепочка приложения.");
                    emit logMsg("   Браузер и другие программы при этом НЕ прикрыты.");
                }
                return true;
            }
            QThread_msleep(150);
        }
        emit logMsg("⚠️ tpws запущен, но SOCKS не отвечает.");
        return false;
    }

    // Сообщает щиту адрес активной ноды: её трафик должен идти мимо очереди,
    // иначе профиль «без QUIC» глушил бы наш же Hysteria2, а десинхронизация
    // трепала бы собственный хендшейк ядра.
    void updateShieldBypass(const QStringList &ips) {
        if (!m_dpi) return;
        writeTextFile(Zen::BASE_DIR + "/nfqws-bypass-ips", ips.join("\n"));
        runRootNoPass({"/usr/bin/systemctl", "start", "zen-nfqws-refresh.service"}, 8000);
    }

    bool startVpn() {
        // AmneziaWG идёт через нативный awg-quick (kernel), а не через sing-box.
        if (!m_useCustomConfig && m_selected >= 0 && m_selected < m_nodes.size()
                && m_nodes[m_selected].toObject()["type"].toString() == "AmneziaWG") {
            return startAwg(m_nodes[m_selected].toObject());
        }

        // XHTTP идёт через Xray-core — sing-box этот транспорт не поддерживает.
        if (!m_useCustomConfig && m_selected >= 0 && m_selected < m_nodes.size()) {
            const QJsonObject sel = m_nodes[m_selected].toObject();
            if (sel["type"].toString() == "VLESS" && sel["type_transport"].toString() == "xhttp")
                return startXray(sel);
            // Gecko-обфускация Hysteria2 → нативный hysteria (sing-box умеет только salamander).
            if (sel["type"].toString() == "Hysteria2" && sel["obfs"].toString() == "gecko")
                return startHysteria(sel);
        }

        if (isPortBusy(Zen::PORT_MIXED)) {
            // Скорее всего это НАШЕ же ядро, осиротевшее после прошлого сеанса:
            // если закрыть окно грубо, дочерний процесс переживает родителя и
            // продолжает держать порт. Приложение после этого отказывалось
            // подключаться, пока пользователь сам не найдёт и не снимет процесс.
            if (reapOrphanCore() ) {
                emit logMsg("♻️ Убрал ядро, оставшееся от прошлого запуска.");
                QThread_msleep(700);
            }
            if (isPortBusy(Zen::PORT_MIXED)) {
                emit logMsg(QString("❌ Порт %1 занят — вероятно, работает другой экземпляр движка.")
                                .arg(Zen::PORT_MIXED));
                return false;
            }
        }

        // Конфиг
        if (m_useCustomConfig && !m_customConfigText.trimmed().isEmpty()) {
            QJsonParseError perr {};
            QJsonDocument::fromJson(m_customConfigText.toUtf8(), &perr);
            if (perr.error != QJsonParseError::NoError) {
                emit logMsg("❌ RAW-конфиг содержит ошибку JSON: " + perr.errorString());
                return false;
            }
            if (!writeFile(Zen::CFG_PATH, m_customConfigText.toUtf8())) return false;
            emit logMsg("[RAW] Пользовательский конфиг загружен в ядро.");
        } else {
            if (m_selected < 0 || m_selected >= m_nodes.size()) {
                emit logMsg("❌ Сервер не выбран.");
                return false;
            }
            const QJsonObject srv = m_nodes[m_selected].toObject();
            emit logMsg(QString("Подключаюсь к %1...").arg(srv["name"].toString()));
            const QJsonObject cfg = buildConfig(srv);
            if (cfg.isEmpty()) return false;
            if (!writeFile(Zen::CFG_PATH, QJsonDocument(cfg).toJson())) return false;
        }

        const QString sb = Zen::BASE_DIR + "/sing-box";
        if (!QFile::exists(sb)) {
            emit logMsg("❌ Не найден бинарник sing-box: " + sb);
            return false;
        }

        // Проверяем конфиг ДО запуска — ловим ошибки заранее, а не в краш-петле.
        QProcess chk;
        chk.setWorkingDirectory(Zen::BASE_DIR);
        chk.start(sb, QStringList() << "check" << "-c" << Zen::CFG_PATH);
        if (chk.waitForFinished(10000) && chk.exitCode() != 0) {
            emit logMsg("❌ Конфиг не прошёл проверку sing-box:");
            emit logMsg(QString::fromUtf8(chk.readAllStandardError()).trimmed());
            return false;
        }

        sbProcess->setWorkingDirectory(Zen::BASE_DIR);
        if (m_tunMode) {
            // TUN требует root. Сюда попадаем только если чужих туннелей нет.
            emit logMsg("[VPN] Запуск в режиме TUN (нужны права root)...");
            sbProcess->start("sudo", QStringList() << "-S" << "-p" << ""
                             << sb << "run" << "-c" << Zen::CFG_PATH);
            if (!sbProcess->waitForStarted(5000)) {
                emit logMsg("❌ Не удалось запустить sing-box.");
                return false;
            }
            sbProcess->write((m_sudoPass + "\n").toUtf8());
        } else {
            sbProcess->start(sb, QStringList() << "run" << "-c" << Zen::CFG_PATH);
            if (!sbProcess->waitForStarted(5000)) {
                emit logMsg("❌ Не удалось запустить sing-box.");
                return false;
            }
        }
        emit logMsg("Движок VPN запускается...");

        // Страховка: если через 8 с не увидели "started" — считаем неудачей.
        QPointer<Backend> self(this);
        QTimer::singleShot(8000, this, [self]() {
            if (!self) return;
            if (self->m_state == 1) {
                self->emit logMsg("❌ Движок не вышел в рабочее состояние за 8 с. Останавливаю.");
                self->doDisconnect(true);
            }
        });
        return true;
    }

    // ------------------------------------------------- Hysteria (Gecko obfs)

    // YAML-конфиг нативного hysteria. Gecko оборачивает Salamander + дробит handshake.
    QString buildHysteriaYaml(const QJsonObject &srv) {
        auto esc = [](const QString &s) { QString r = s; r.replace("\"", "\\\""); return r; };
        QString sni = srv["sni"].toString();
        if (sni.isEmpty()) sni = srv["addr"].toString();
        const QString obfs = srv["obfs"].toString();     // gecko | salamander
        const QString obfsPw = srv["obfs_pw"].toString();

        QString y;
        y += QString("server: \"%1:%2\"\n").arg(esc(srv["addr"].toString())).arg(srv["port"].toInt());
        y += QString("auth: \"%1\"\n").arg(esc(srv["auth"].toString()));
        y += "tls:\n";
        y += QString("  sni: \"%1\"\n").arg(esc(sni));
        y += QString("  insecure: %1\n").arg(srv["insecure"].toString() == "1" ? "true" : "false");
        if (!obfs.isEmpty()) {
            y += "obfs:\n";
            y += QString("  type: %1\n").arg(obfs);        // gecko или salamander
            y += QString("  %1:\n").arg(obfs);
            y += QString("    password: \"%1\"\n").arg(esc(obfsPw));
        }
        y += "socks5:\n";
        y += QString("  listen: 127.0.0.1:%1\n").arg(Zen::PORT_MIXED);
        y += "fastOpen: true\n";
        y += "lazy: true\n";
        return y;
    }

    bool startHysteria(const QJsonObject &node) {
        if (isPortBusy(Zen::PORT_MIXED)) {
            emit logMsg(QString("❌ Порт %1 занят.").arg(Zen::PORT_MIXED));
            return false;
        }
        if (!QFile::exists(Zen::HYST_BIN)) {
            emit logMsg("❌ Не найден бинарник hysteria: " + Zen::HYST_BIN);
            return false;
        }
        emit logMsg(QString("[Hysteria] Подключаюсь к %1 (obfs=%2)...")
                        .arg(node["name"].toString(), node["obfs"].toString()));
        if (!writeFile(Zen::HYST_CFG, buildHysteriaYaml(node).toUtf8())) return false;

        hystProcess->setWorkingDirectory(Zen::BASE_DIR);
        hystProcess->start(Zen::HYST_BIN, QStringList() << "client" << "-c" << Zen::HYST_CFG);
        if (!hystProcess->waitForStarted(5000)) {
            emit logMsg("❌ hysteria не запустился.");
            return false;
        }
        m_hystActive = true;
        emit logMsg("Движок Hysteria (Gecko) запускается...");
        for (int i = 0; i < 20; i++) {
            if (isSocksAlive(Zen::PORT_MIXED)) {
                m_reconnectTries = 0;
                // НЕ переводим в «подключено» здесь: процесс поднялся —
                // это ещё не рабочий канал. Состояние ставит doConnect
                // после проверок, иначе кольцо краснело мгновенно и
                // анимацию было не увидеть.
                emit logMsg("✅ Hysteria поднят — Gecko дробит QUIC-handshake, ТСПУ слепнет.");
                return true;
            }
            QThread_msleep(150);
        }
        emit logMsg("❌ hysteria запущен, но socks не отвечает.");
        return false;
    }

    // ---------------------------------------------------------- Xray (XHTTP)

    // Строит конфиг Xray-core для XHTTP-ноды (VLESS + xhttp + reality/tls).
    QJsonObject buildXrayConfig(const QJsonObject &srv) {
        // Inbound socks на том же порту, что ждут приложения.
        QJsonObject sockIn;
        sockIn["tag"] = "socks-in";
        sockIn["listen"] = "127.0.0.1";
        sockIn["port"] = Zen::PORT_MIXED;
        sockIn["protocol"] = "socks";
        QJsonObject sockSettings; sockSettings["udp"] = true;
        sockIn["settings"] = sockSettings;
        // Распознавание имён в потоке (спецификация «client hardening», п. 2.2):
        // без него правила по доменам видят только IP. routeOnly — имя идёт в
        // маршрутизацию, но адрес назначения не подменяется.
        QJsonObject sniffing;
        sniffing["enabled"] = true;
        sniffing["destOverride"] = QJsonArray::fromStringList(QStringList() << "http" << "tls" << "quic");
        sniffing["routeOnly"] = true;
        sockIn["sniffing"] = sniffing;

        // Stream settings: xhttp + reality/tls.
        QJsonObject stream;
        stream["network"] = "xhttp";
        QJsonObject xhttp;
        // Путь ОБЯЗАН кончаться слешем: к нему ядро дописывает id сессии и номер
        // пакета. Без слеша сервер отвечает 404 — живая нода выглядит мёртвой
        // (Android 3.7, XrayEngine).
        QString xpath = srv["path"].toString().isEmpty() ? QStringLiteral("/") : srv["path"].toString();
        if (!xpath.endsWith('/')) xpath += '/';
        xhttp["path"] = xpath;
        if (!srv["host"].toString().isEmpty()) xhttp["host"] = srv["host"].toString();
        stream["xhttpSettings"] = xhttp;

        const QString sni = srv["sni"].toString().isEmpty() ? srv["addr"].toString() : srv["sni"].toString();
        const bool isReality = !srv["pbk"].toString().isEmpty();
        const QString fp = Zen::xrayFp(srv["fp"].toString(), isReality);
        if (isReality) {
            stream["security"] = "reality";
            QJsonObject reality;
            reality["serverName"] = sni;
            reality["publicKey"] = srv["pbk"];
            reality["shortId"] = srv["sid"];
            reality["fingerprint"] = fp;
            stream["realitySettings"] = reality;
        } else if (srv["security"].toString() != "none") {
            stream["security"] = "tls";
            QJsonObject tls;
            tls["serverName"] = sni;
            tls["fingerprint"] = fp;
            if (!srv["alpn"].toString().isEmpty())
                tls["alpn"] = QJsonArray::fromStringList(srv["alpn"].toString().split(",", Qt::SkipEmptyParts));
            stream["tlsSettings"] = tls;
        } else {
            stream["security"] = "none";
        }
        QJsonObject sockopt;
        // DPI-цепочка: тянем xhttp-хендшейк через tpws (socks 10809).
        if (m_dpi) sockopt["dialerProxy"] = "dpi";
        // ПЕРЕБРОС ПОТОКА ПРОТИВ ИИ-ФИЛЬТРА ТСПУ (Android 3.9.2): любимый вердикт
        // ТСПУ — тишина, пакеты съедены, а TCP ждёт минутами. Данные без
        // подтверждения дольше 12 с — ядро рвёт соединение, приложение открывает
        // новое: новый поток, новый бросок вероятностного фильтра.
        if (stream["security"].toString() != "none") sockopt["tcpUserTimeout"] = 12000;
        if (!sockopt.isEmpty()) stream["sockopt"] = sockopt;

        QJsonObject user;
        user["id"] = srv["uuid"];
        user["encryption"] = "none";
        if (!srv["flow"].toString().isEmpty()) user["flow"] = srv["flow"];
        QJsonObject vnext;
        vnext["address"] = srv["addr"];
        vnext["port"] = srv["port"];
        QJsonArray users; users.append(user);
        vnext["users"] = users;
        QJsonArray vnexts; vnexts.append(vnext);
        QJsonObject proxySettings; proxySettings["vnext"] = vnexts;

        QJsonObject proxyOut;
        proxyOut["tag"] = "proxy";
        proxyOut["protocol"] = "vless";
        proxyOut["settings"] = proxySettings;
        proxyOut["streamSettings"] = stream;

        QJsonArray outbounds;
        outbounds.append(proxyOut);
        QJsonObject directOut; directOut["tag"] = "direct"; directOut["protocol"] = "freedom";
        outbounds.append(directOut);
        QJsonObject blockOut; blockOut["tag"] = "block"; blockOut["protocol"] = "blackhole";
        outbounds.append(blockOut);
        if (m_dpi) {
            QJsonObject dpiOut;
            dpiOut["tag"] = "dpi";
            dpiOut["protocol"] = "socks";
            QJsonObject dpiSettings;
            QJsonObject dpiSrv; dpiSrv["address"] = "127.0.0.1"; dpiSrv["port"] = Zen::PORT_DPI;
            QJsonArray dpiServers; dpiServers.append(dpiSrv);
            dpiSettings["servers"] = dpiServers;
            dpiOut["settings"] = dpiSettings;
            outbounds.append(dpiOut);
        }

        // Роутинг: реклама → block, RU → direct, приватка → direct.
        QJsonArray rules;
        const bool haveGeo = QFile::exists(Zen::BASE_DIR + "/geosite.dat")
                             && QFile::exists(Zen::BASE_DIR + "/geoip.dat");
        if (m_geoRouting && haveGeo) {
            QJsonObject ads; ads["type"] = "field";
            ads["domain"] = QJsonArray::fromStringList(QStringList() << "geosite:category-ads-all");
            ads["outboundTag"] = "block";
            rules.append(ads);
            QJsonObject ruDom; ruDom["type"] = "field";
            ruDom["domain"] = QJsonArray::fromStringList(QStringList() << "geosite:category-ru");
            ruDom["outboundTag"] = "direct";
            rules.append(ruDom);
            QJsonObject ruIp; ruIp["type"] = "field";
            ruIp["ip"] = QJsonArray::fromStringList(QStringList() << "geoip:ru" << "geoip:private");
            ruIp["outboundTag"] = "direct";
            rules.append(ruIp);
        } else {
            QStringList ruDomains;
            for (const QString &s : Zen::ruDomainSuffixes())
                ruDomains << ("domain:" + (s.startsWith(".") ? s.mid(1) : s));
            QJsonObject ruDom; ruDom["type"] = "field";
            ruDom["domain"] = QJsonArray::fromStringList(ruDomains);
            ruDom["outboundTag"] = "direct";
            rules.append(ruDom);
            QJsonObject priv; priv["type"] = "field";
            priv["ip"] = QJsonArray::fromStringList(QStringList() << "geoip:private");
            priv["outboundTag"] = "direct";
            // geoip:private требует geoip.dat; при отсутствии — пропустим приватку
            if (haveGeo) rules.append(priv);
        }

        QJsonObject routing;
        routing["domainStrategy"] = "IPIfNonMatch";
        routing["rules"] = rules;

        QJsonObject log; log["loglevel"] = "warning";
        QJsonArray inbounds; inbounds.append(sockIn);
        QJsonObject root;
        root["log"] = log;
        root["inbounds"] = inbounds;
        root["outbounds"] = outbounds;
        root["routing"] = routing;
        return root;
    }

    bool startXray(const QJsonObject &node) {
        if (isPortBusy(Zen::PORT_MIXED)) {
            emit logMsg(QString("❌ Порт %1 занят — другой движок уже работает.").arg(Zen::PORT_MIXED));
            return false;
        }
        if (!QFile::exists(Zen::XRAY_BIN)) {
            emit logMsg("❌ Не найден бинарник xray: " + Zen::XRAY_BIN);
            return false;
        }
        // DPI-щит нужен, если включена цепочка.
        if (m_dpi && !isSocksAlive(Zen::PORT_DPI)) {
            emit logMsg("⚠️ DPI-цепочка включена, но tpws на 10809 не отвечает.");
        }

        emit logMsg(QString("[Xray] Подключаюсь к %1 (XHTTP)...").arg(node["name"].toString()));
        const QJsonObject cfg = buildXrayConfig(node);
        if (!writeFile(Zen::XRAY_CFG, QJsonDocument(cfg).toJson())) return false;

        // Проверка конфига до запуска.
        QProcess chk;
        chk.setWorkingDirectory(Zen::BASE_DIR);
        QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
        env.insert("XRAY_LOCATION_ASSET", Zen::BASE_DIR);
        chk.setProcessEnvironment(env);
        chk.start(Zen::XRAY_BIN, QStringList() << "run" << "-test" << "-c" << Zen::XRAY_CFG);
        if (chk.waitForFinished(10000) && chk.exitCode() != 0) {
            emit logMsg("❌ Xray-конфиг не прошёл проверку:");
            emit logMsg(QString::fromUtf8(chk.readAllStandardOutput()).trimmed().right(300));
            return false;
        }

        xrayProcess->setWorkingDirectory(Zen::BASE_DIR);
        xrayProcess->setProcessEnvironment(env);
        xrayProcess->start(Zen::XRAY_BIN, QStringList() << "run" << "-c" << Zen::XRAY_CFG);
        if (!xrayProcess->waitForStarted(5000)) {
            emit logMsg("❌ Xray не запустился.");
            return false;
        }
        m_xrayActive = true;
        emit logMsg("Движок Xray запускается (XHTTP)...");

        // Ждём, пока socks реально поднимется.
        for (int i = 0; i < 20; i++) {
            if (isSocksAlive(Zen::PORT_MIXED)) {
                m_reconnectTries = 0;
                // НЕ переводим в «подключено» здесь: процесс поднялся —
                // это ещё не рабочий канал. Состояние ставит doConnect
                // после проверок, иначе кольцо краснело мгновенно и
                // анимацию было не увидеть.
                startTrafficStream();
                emit logMsg("✅ Xray поднят — XHTTP-нода работает.");
                return true;
            }
            QThread_msleep(150);
        }
        emit logMsg("❌ Xray запущен, но socks на " + QString::number(Zen::PORT_MIXED) + " не отвечает.");
        return false;
    }

    // AmneziaWG 2.0 через нативный awg-quick. Полнотуннельный kernel-интерфейс.
    bool startAwg(const QJsonObject &node) {
        // ЖЁСТКИЙ ГАРД: full-tunnel AWG перехватит маршрут и оборвёт чужой туннель.
        const QStringList foreign = foreignTunnels();
        if (!foreign.isEmpty()) {
            m_guardWarning = "AmneziaWG заблокирован: активен чужой туннель (" + foreign.join(", ") + ")";
            emit logMsg("🛡️ ЗАЩИТА: AmneziaWG — это full-tunnel. Обнаружен чужой туннель: " + foreign.join(", "));
            emit logMsg("🛡️ Подъём AWG перехватил бы весь трафик и оборвал удалённое подключение. Отменяю.");
            emit statusChanged();
            return false;
        }

        const QString conf = node["conf"].toString();
        if (conf.trimmed().isEmpty()) {
            emit logMsg("❌ Пустой AmneziaWG-конфиг.");
            return false;
        }
        // Пишем .conf; имя файла (zenwg0) = имя интерфейса для awg-quick.
        if (!writeFile(Zen::AWG_CONF, conf.toUtf8())) return false;
        QFile::setPermissions(Zen::AWG_CONF, QFileDevice::ReadOwner | QFileDevice::WriteOwner);

        emit logMsg(QString("[AmneziaWG] Поднимаю интерфейс %1 (%2)...")
                        .arg(Zen::AWG_IFACE, node["name"].toString()));

        // На всякий случай гасим прежний свой интерфейс (down не тронет awg0/tun0).
        runRoot(QStringList() << "awg-quick" << "down" << Zen::AWG_CONF, 4000);

        const int rc = runRoot(QStringList() << "awg-quick" << "up" << Zen::AWG_CONF, 15000);
        if (rc != 0) {
            emit logMsg("❌ awg-quick up завершился с ошибкой. Проверьте конфиг.");
            return false;
        }
        m_awgActive = true;
        emit logMsg("✅ AmneziaWG 2.0 поднят — трафик обфусцирован junk-пакетами, DPI не видит WG.");
        holdForAnimation();
        setState(2);
        return true;
    }

    void stopAwg() {
        if (!m_awgActive) return;
        emit logMsg("[AmneziaWG] Опускаю интерфейс " + Zen::AWG_IFACE + "...");
        runRoot(QStringList() << "awg-quick" << "down" << Zen::AWG_CONF, 8000);
        m_awgActive = false;
    }

    // Запуск команды с root. Блокирующий.
    //
    // Сначала пробуем без пароля (правила в /etc/sudoers.d). Пароль шлём только
    // если беспарольный путь не разрешён И пользователь сам задал ZEN_SUDO_PASS.
    // Раньше пароль отправлялся всегда и был зашит в исходник — см. конструктор.
    int runRoot(const QStringList &argv, int timeoutMs) {
        {
            QProcess q;
            q.start("sudo", QStringList{"-n"} + argv);
            if (q.waitForStarted(4000) && q.waitForFinished(timeoutMs)) {
                const QString e = QString::fromUtf8(q.readAllStandardError());
                // «требуется пароль» = правила нет; остальные коды — настоящий результат.
                if (!e.contains("password") && !e.contains("пароль")) return q.exitCode();
            } else { q.kill(); }
        }
        if (m_sudoPass.isEmpty()) {
            // Об одном и том же говорим ОДИН раз за сессию. «Очистка» перебирает
            // десяток команд подряд, и раньше каждая писала свою строку — лог
            // превращался в простыню, за которой не видно настоящих ошибок.
            if (!m_rootWarned) {
                m_rootWarned = true;
                emit logMsg("ℹ️ Часть действий требует root и будет пропущена "
                            "(отключение чужих туннелей, ручной запуск ядра).");
                emit logMsg("   Это не мешает работе: щит и подключение root не требуют.");
            }
            return -1;
        }
        QProcess p;
        QStringList full;
        full << "-S" << "-p" << "" << argv;
        p.start("sudo", full);
        if (!p.waitForStarted(4000)) return -1;
        p.write((m_sudoPass + "\n").toUtf8());
        p.closeWriteChannel();
        if (!p.waitForFinished(timeoutMs)) { p.kill(); return -1; }
        const QString err = QString::fromUtf8(p.readAllStandardError()).trimmed();
        if (!err.isEmpty() && !err.contains("[sudo]")) emit logMsg("[sudo] " + err);
        return p.exitCode();
    }

    // Фоновая докачка недостающих гео-файлов (github raw блокируется РКН напрямую,
    // поэтому при живом DPI-прокси тянем через него). Не блокирует UI.
    void ensureGeoFiles() {
        QDir().mkpath(Zen::GEO_DIR);
        const bool viaProxy = isSocksAlive(Zen::PORT_DPI);
        for (int i = 0; i < Zen::GEO_SET_COUNT; i++) {
            const QString tag = Zen::GEO_SETS[i].tag;
            const QString path = Zen::geoFile(tag);
            if (QFile::exists(path) && QFileInfo(path).size() > 100) continue;
            QStringList args;
            args << "-s" << "-L" << "-o" << path << "--max-time" << "25";
            if (viaProxy) args << "-x" << QString("socks5h://127.0.0.1:%1").arg(Zen::PORT_DPI);
            args << Zen::GEO_SETS[i].url;
            QProcess::startDetached("curl", args);
            emit logMsg(QString("⤓ Докачиваю гео-файл %1%2...").arg(tag, viaProxy ? " (через DPI)" : ""));
        }
    }

    // Karing-фича: авто-реконнект с ротацией на следующую живую ноду.
    void tryReconnect() {
        if (m_reconnectTries >= 3) {
            emit logMsg("❌ Реконнект не удался после 3 попыток. Отключаюсь.");
            m_reconnectTries = 0;
            m_reconnecting = false;
            doDisconnect(true);
            return;
        }
        m_reconnectTries++;
        m_reconnecting = true;
        rotateToNextAlive();
        emit logMsg(QString("🔄 Авто-реконнект %1/3 → %2")
                        .arg(m_reconnectTries).arg(currentNodeName()));
        setState(1);
        QPointer<Backend> self(this);
        QTimer::singleShot(1500, this, [self]() {
            if (!self) return;
            self->stopOwnProcess(self->sbProcess);
            self->m_reconnecting = false;   // дальше finished снова активен
            if (!self->startVpn()) {
                QTimer::singleShot(2500, self, [self]() { if (self) self->tryReconnect(); });
            }
        });
    }

    void rotateToNextAlive() {
        const int n = m_servers.size();
        if (n == 0) return;
        for (int step = 1; step <= n; step++) {
            const int idx = (m_selected + step) % n;
            const QVariantMap m = m_servers[idx].toMap();
            if (m["proto"].toString() == "AWG-2.0") continue;
            const int p = m["ping"].toInt();
            if (p > 0 && p < 900) { setSelectedServer(idx); return; }
        }
    }

    QString currentNodeName() const {
        if (m_selected >= 0 && m_selected < m_servers.size())
            return m_servers[m_selected].toMap()["name"].toString();
        return QStringLiteral("?");
    }

    void doDisconnect(bool silent) {
        if (m_state == 0 && !m_busy) return;
        m_busy = true;
        m_intentionalStop = true;

        if (!silent) emit logMsg("Отключаюсь...");

        stopTrafficStream();
        stopOwnProcess(sbProcess);
        stopOwnProcess(xrayProcess);
        stopOwnProcess(hystProcess);
        m_xrayActive = false;
        m_hystActive = false;
        stopAwg();

        // Гасим DPI только если поднимали его сами. Чужой/systemd не трогаем.
        if (m_dpiOwned) {
            stopOwnProcess(dpiProcess);
            m_dpiOwned = false;
        }
        // Системный щит: если он работал ДО нас (включён в автозапуске) —
        // оставляем. Гасим только то, что подняли сами.
        if (m_shieldOwned) {
            runRootNoPass({"/usr/bin/systemctl", "stop", Zen::NFQWS_SERVICE}, 10000);
            m_shieldOwned = false;
            emit logMsg("🛡️ Системный щит выключен.");
        } else if (m_dpi && shieldRunning()) {
            emit logMsg("🛡️ Системный щит оставлен работать (он был включён до запуска).");
        }

        m_lastBytes = 0;
        m_ping = "-- ms";
        m_speed = "-- KB/s";
        m_stage.clear();
        m_exitIp.clear();
        setState(0);
        emit statsChanged();
        m_busy = false;
        m_intentionalStop = false;
        emit logMsg("Отключено.");
    }

    // Через какой интерфейс система пошлёт пакет на этот адрес.
    // Пусто — если адреса нет или ip недоступен.
    static QString routeIface(const QString &ip) {
        if (ip.isEmpty()) return QString();
        QProcess p;
        p.start("ip", {"route", "get", ip});
        if (!p.waitForStarted(2000) || !p.waitForFinished(3000)) { p.kill(); return QString(); }
        const QString out = QString::fromUtf8(p.readAllStandardOutput());
        const QRegularExpression re(QStringLiteral("\\bdev\\s+(\\S+)"));
        const auto m = re.match(out);
        return m.hasMatch() ? m.captured(1) : QString();
    }

    // Туннель, который нам не принадлежит (чужой VPN-клиент).
    static bool isForeignTunnel(const QString &iface) {
        if (iface == Zen::TUN_NAME || iface == Zen::AWG_IFACE) return false;   // наши
        for (const QString &p : Zen::FOREIGN_IFACE_PREFIXES)
            if (iface.startsWith(p)) return true;
        return false;
    }

    // ------------------------------------------------- уборка чужого/своего
    //
    // Снимает ядро, оставшееся от прошлого сеанса. Ключевое здесь — проверка
    // ПУТИ бинарника: убиваем только процесс, запущенный из нашей папки.
    // По имени «sing-box» искать нельзя ни при каких условиях — под этим же
    // именем работает клиент, через который идёт удалённый доступ к машине.
    bool reapOrphanCore() {
        const QString ourSb   = QFileInfo(Zen::BASE_DIR + "/sing-box").canonicalFilePath();
        const QString ourXray = QFileInfo(Zen::XRAY_BIN).canonicalFilePath();
        const QString ourHy   = QFileInfo(Zen::HYST_BIN).canonicalFilePath();
        if (ourSb.isEmpty() && ourXray.isEmpty() && ourHy.isEmpty()) return false;

        bool killed = false;
        QDir proc(QStringLiteral("/proc"));
        for (const QString &entry : proc.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
            bool ok = false;
            const qint64 pid = entry.toLongLong(&ok);
            if (!ok || pid == QCoreApplication::applicationPid()) continue;
            // /proc/PID/exe читается без root только для своих процессов —
            // чужие (в том числе root-овые) просто не откроются. Это и нужно.
            const QString exe = QFileInfo(QStringLiteral("/proc/%1/exe").arg(pid)).canonicalFilePath();
            if (exe.isEmpty()) continue;
            if (exe != ourSb && exe != ourXray && exe != ourHy) continue;
            ::kill(pid_t(pid), SIGTERM);
            killed = true;
        }
        return killed;
    }

    // ----------------------------------------------------- хранение настроек
    //
    // Настройки не сохранялись ВООБЩЕ — ни строчки. Каждый запуск начинался с
    // чистого листа: сбрасывался режим работы, выбранный сервер, стратегия
    // щита. Пользователь включал «Только VPN», закрывал окно, открывал снова —
    // и приложение встречало его отказом «включите хотя бы один режим».
    // Со стороны это и выглядит как «программа сдохла».

    void loadSettings() {
        QSettings s;
        m_dpi           = s.value("mode/dpi",        false).toBool();
        m_tun           = s.value("mode/vpn",        true ).toBool();
        m_tunMode       = s.value("mode/tun",        false).toBool();
        m_dpiStrategy   = s.value("dpi/strategy",    0    ).toInt();
        m_selected      = s.value("server/selected", 0    ).toInt();
        m_protocolMode  = s.value("net/protocol",    0    ).toInt();
        m_ipStrategy    = s.value("net/ipStrategy",  0    ).toInt();
        m_autoOptimize  = s.value("net/autoOptimize",   true ).toBool();
        m_geoRouting    = s.value("route/geo",          true ).toBool();
        m_killSwitch    = s.value("route/killSwitch",   false).toBool();
        m_autoReconnect = s.value("route/autoReconnect",true ).toBool();
        // Гашение чужих туннелей по умолчанию ВЫКЛЮЧЕНО: на машине может
        // работать VPN, через который идёт удалённый доступ. Включает вручную
        // тот, кто понимает, что делает.
        m_killOthers    = s.value("route/killOthers",   false).toBool();
        m_useCustomConfig = s.value("cfg/useCustom", false).toBool();
        m_customConfigText = s.value("cfg/customText", QString()).toString();
        m_subUrl        = s.value("cfg/subUrl", QString()).toString();
    }

    void saveSettings() {
        QSettings s;
        s.setValue("mode/dpi",        m_dpi);
        s.setValue("mode/vpn",        m_tun);
        s.setValue("mode/tun",        m_tunMode);
        s.setValue("dpi/strategy",    m_dpiStrategy);
        s.setValue("server/selected", m_selected);
        s.setValue("net/protocol",    m_protocolMode);
        s.setValue("net/ipStrategy",  m_ipStrategy);
        s.setValue("net/autoOptimize",   m_autoOptimize);
        s.setValue("route/geo",          m_geoRouting);
        s.setValue("route/killSwitch",   m_killSwitch);
        s.setValue("route/autoReconnect",m_autoReconnect);
        s.setValue("route/killOthers",   m_killOthers);
        s.setValue("cfg/useCustom",   m_useCustomConfig);
        s.setValue("cfg/customText",  m_customConfigText);
        s.setValue("cfg/subUrl",      m_subUrl);
    }

    // ----------------------------------------------------------- проверки
    //
    // Раньше приложение объявляло «ПОДКЛЮЧЕНО» сразу после запуска процесса —
    // не проверив ни ноду, ни туннель, ни щит. Отсюда две беды: экран врал
    // (ядро могло тут же умереть), и кольцо перескакивало в готовое состояние
    // мгновенно — комету было просто не видно.
    //
    // Теперь после старта идёт та же последовательность, что в Android-версии:
    // ядро → канал → пробой блокировок → DNS. Она занимает пару секунд, и
    // ровно это время крутится комета, а цвет плывёт с аквы в кровь.

    // Замер до URL. viaProxy — тянуть через локальный вход ядра (то есть
    // ЧЕРЕЗ туннель), иначе напрямую (так проверяется щит DPI).
    int probeDelay(const QString &url, bool viaProxy, int timeoutMs = 5000) {
        QNetworkAccessManager nam;
        if (viaProxy)
            nam.setProxy(QNetworkProxy(QNetworkProxy::Socks5Proxy,
                                       QStringLiteral("127.0.0.1"), quint16(Zen::PORT_MIXED)));
        else
            nam.setProxy(QNetworkProxy::NoProxy);

        QNetworkRequest req{QUrl(url)};
        req.setAttribute(QNetworkRequest::CacheLoadControlAttribute, QNetworkRequest::AlwaysNetwork);
        req.setAttribute(QNetworkRequest::HTTP2AllowedAttribute, false);
        req.setHeader(QNetworkRequest::UserAgentHeader, QStringLiteral("ZenNitro/1.0"));

        QElapsedTimer t; t.start();
        QNetworkReply *rep = nam.get(req);
        QEventLoop loop;
        QTimer to; to.setSingleShot(true);
        connect(&to,  &QTimer::timeout,         &loop, &QEventLoop::quit);
        connect(rep,  &QNetworkReply::finished, &loop, &QEventLoop::quit);
        to.start(timeoutMs);
        loop.exec();

        const bool ok = rep->isFinished() && rep->error() == QNetworkReply::NoError;
        if (!rep->isFinished()) rep->abort();
        rep->deleteLater();
        return ok ? int(t.elapsed()) : -1;
    }

    // Проверка туннеля. Возвращает false, если канала нет — тогда честно
    // показываем отключённое состояние, а не мнимое «подключено».
    bool verifyTunnel() {
        setStage("Поднимаю ядро…");
        bool up = false;
        for (int i = 0; i < 25 && !m_intentionalStop; i++) {
            if (isSocksAlive(Zen::PORT_MIXED)) { up = true; break; }
            QThread_msleep(200);
        }
        if (!up) { emit logMsg("⚠️ Локальный вход ядра не поднялся."); return false; }

        setStage("Проверяю канал…");
        int delay = -1;
        for (int attempt = 1; attempt <= 3 && !m_intentionalStop; attempt++) {
            delay = probeDelay(QStringLiteral("http://cp.cloudflare.com/generate_204"), true);
            if (delay > 0) break;
            setStage(QString("Проверяю канал… (%1/3)").arg(attempt));
            QThread_msleep(600);
        }
        if (delay <= 0) { emit logMsg("❌ Канала нет — трафик через туннель не идёт."); return false; }
        m_ping = QString::number(delay) + " ms";
        emit logMsg(QString("✅ Канал живой: %1 мс").arg(delay));
        setStage(QString("Канал живой · %1 мс").arg(delay));
        QThread_msleep(400);

        // Главное: пробивается ли блокировка. Дёргаем заблокированный ресурс
        // ЧЕРЕЗ туннель — если ответил, обход реально работает.
        setStage("Проверяю обход блокировок…");
        const int yt = probeDelay(QStringLiteral("https://www.youtube.com/generate_204"), true, 7000);
        if (yt > 0) {
            emit logMsg(QString("✅ Обход блокировок работает (YouTube: %1 мс)").arg(yt));
            setStage(QString("Блокировки пробиты · %1 мс").arg(yt));
        } else {
            emit logMsg("⚠️ Канал есть, но YouTube не ответил — смените сервер или стратегию.");
            setStage("Канал есть, обход под вопросом");
        }
        QThread_msleep(500);

        setStage("Проверяю DNS…");
        const int dns = probeDelay(QStringLiteral("https://dns.google/generate_204"), true);
        emit logMsg(dns > 0 ? QString("✅ DNS через туннель: %1 мс").arg(dns)
                            : QStringLiteral("⚠️ DNS-проверка не прошла"));

        setStage("Узнаю внешний адрес…");
        m_exitIp = fetchExitIp();
        if (!m_exitIp.isEmpty()) emit logMsg("✅ Внешний адрес: " + m_exitIp);

        holdForAnimation();
        setStage("Готово");
        QThread_msleep(350);
        setStage("");
        return true;
    }

    // Проверка щита DPI. Здесь туннеля нет — ходим напрямую и смотрим,
    // открывается ли то, что без щита не открывается.
    bool verifyShield() {
        setStage("Поднимаю щит…");
        bool up = false;
        for (int i = 0; i < 20 && !m_intentionalStop; i++) {
            if (shieldRunning()) { up = true; break; }
            QThread_msleep(250);
        }
        if (!up) { emit logMsg("❌ Служба щита не поднялась."); return false; }

        setStage("Проверяю правила…");
        QThread_msleep(300);
        const bool rules = shieldChainAttached();
        emit logMsg(rules ? "✅ Правила перехвата на месте."
                          : "⚠️ Служба идёт, но цепочка перехвата не подключена.");

        setStage("Проверяю обход блокировок…");
        const int yt = probeDelay(QStringLiteral("https://www.youtube.com/generate_204"), false, 7000);
        if (yt > 0) {
            emit logMsg(QString("✅ Пробой работает (YouTube: %1 мс)").arg(yt));
            setStage(QString("Блокировки пробиты · %1 мс").arg(yt));
        } else {
            emit logMsg("⚠️ YouTube не ответил. Смените стратегию щита — «YouTube и Google» или «Без QUIC».");
            setStage("Щит поднят, пробой под вопросом");
        }
        QThread_msleep(500);
        holdForAnimation();
        setStage("Готово");
        QThread_msleep(350);
        setStage("");
        return true;
    }

    // Подключена ли наша цепочка перехвата к OUTPUT.
    //
    // Правила iptables без root не видны, поэтому спрашиваем сам скрипт —
    // команда «state» только читает и разрешена без пароля отдельным правилом
    // sudoers. Ответ «up …» означает: процесс жив И цепочка на месте.
    bool shieldChainAttached() {
        QProcess p;
        p.start("sudo", {"-n", "/bin/bash", "/opt/zen-nitro/nfqws-control.sh", "state"});
        if (!p.waitForStarted(3000) || !p.waitForFinished(5000)) { p.kill(); return false; }
        return QString::fromUtf8(p.readAllStandardOutput()).trimmed().startsWith("up");
    }

    QString fetchExitIp() {
        QNetworkAccessManager nam;
        nam.setProxy(QNetworkProxy(QNetworkProxy::Socks5Proxy,
                                   QStringLiteral("127.0.0.1"), quint16(Zen::PORT_MIXED)));
        QNetworkRequest req{QUrl(QStringLiteral("https://api.ipify.org"))};
        req.setAttribute(QNetworkRequest::HTTP2AllowedAttribute, false);
        QNetworkReply *rep = nam.get(req);
        QEventLoop loop;
        QTimer to; to.setSingleShot(true);
        connect(&to, &QTimer::timeout,          &loop, &QEventLoop::quit);
        connect(rep, &QNetworkReply::finished,  &loop, &QEventLoop::quit);
        to.start(6000);
        loop.exec();
        QString ip;
        if (rep->isFinished() && rep->error() == QNetworkReply::NoError)
            ip = QString::fromUtf8(rep->readAll()).trimmed();
        else rep->abort();
        rep->deleteLater();
        return QHostAddress(ip).isNull() ? QString() : ip;
    }

    // -------------------------------------------------------- резолв адреса
    //
    // Системный резолвер на машине с активным перехватчиком DNS (Karing, Clash,
    // любой sing-box с fake-ip) отдаёт НЕ настоящий адрес, а выдуманный из
    // служебного диапазона. Живой пример, на котором клиент и умер:
    //     fi1.lunaire.cam → 198.20.0.15   (настоящий — 185.218.195.72)
    // Этот адрес запекался в конфиг ядра и в правило обхода. Ядро дозванивалось
    // до несуществующего хоста, пакеты уходили в чужой туннель и возвращались
    // «connection refused» — а в интерфейсе значилось «ПОДКЛЮЧЕНО».
    //
    // Поэтому адрес берём по DoH: это обычный HTTPS, его перехватчик DNS не
    // видит. Системный резолвер остаётся лишь как последний запасной вариант.

    // Диапазоны, из которых раздают подставные адреса. Настоящего сервера там нет.
    static bool looksFake(const QString &ip) {
        const QHostAddress a(ip);
        if (a.isNull() || a.protocol() != QAbstractSocket::IPv4Protocol) return false;
        return a.isInSubnet(QHostAddress("198.18.0.0"), 15)   // RFC2544 — штатный fake-ip
            || a.isInSubnet(QHostAddress("198.20.0.0"), 16)   // из него раздаёт Karing
            || a.isInSubnet(QHostAddress("240.0.0.0"), 4);    // class E, тоже частый выбор
    }

    QString resolveDoh(const QString &host) {
        if (!QHostAddress(host).isNull()) return host;              // уже IP
        if (m_dohCache.contains(host)) return m_dohCache.value(host);

        static const char *DOH[] = {
            "https://1.1.1.1/dns-query?type=A&name=",
            "https://8.8.8.8/resolve?type=A&name=",
            "https://9.9.9.9:5053/dns-query?type=A&name=",
        };
        for (const char *base : DOH) {
            QNetworkRequest req{QUrl(QString::fromLatin1(base) + host)};
            req.setRawHeader("accept", "application/dns-json");
            // HTTP/2 у Qt5 на этих серверах обрывает соединение сразу после
            // установки («Соединение закрыто»). По HTTP/1.1 всё работает.
            req.setAttribute(QNetworkRequest::HTTP2AllowedAttribute, false);
            req.setHeader(QNetworkRequest::UserAgentHeader, QStringLiteral("ZenNitro/1.0"));
            QNetworkReply *rep = dohManager->get(req);

            QEventLoop loop;
            QTimer to; to.setSingleShot(true);
            connect(&to,  &QTimer::timeout,          &loop, &QEventLoop::quit);
            connect(rep,  &QNetworkReply::finished,  &loop, &QEventLoop::quit);
            to.start(5000);
            loop.exec();

            const bool done = rep->isFinished();
            const QByteArray body = done ? rep->readAll() : QByteArray();
            const QString netErr = done ? rep->errorString() : QStringLiteral("таймаут");
            const bool failed = !done || rep->error() != QNetworkReply::NoError;
            if (!done) rep->abort();
            rep->deleteLater();
            if (failed || body.isEmpty()) {
                // Молчать нельзя: без DoH адрес сервера взять неоткуда, и
                // подключение развалится в другом месте с невнятной ошибкой.
                emit logMsg("   DoH " + QUrl(QString::fromLatin1(base)).host()
                            + " не ответил: " + netErr);
                continue;
            }

            const QJsonArray ans = QJsonDocument::fromJson(body).object()["Answer"].toArray();
            for (const QJsonValue &v : ans) {
                const QJsonObject a = v.toObject();
                if (a["type"].toInt() != 1) continue;               // только записи A
                const QString ip = a["data"].toString();
                if (QHostAddress(ip).isNull() || looksFake(ip)) continue;
                m_dohCache.insert(host, ip);
                return ip;
            }
        }
        // Запасной путь — curl. Сетевой стек Qt5 капризен (HTTP/2, версии
        // OpenSSL), а curl есть на любой машине и уже доказал, что достаёт
        // ответ там, где Qt сдаётся. Терять из-за этого подключение нельзя.
        return resolveViaCurl(host);
    }

    QString resolveViaCurl(const QString &host) {
        static const char *URLS[] = {
            "https://1.1.1.1/dns-query?type=A&name=",
            "https://8.8.8.8/resolve?type=A&name=",
        };
        for (const char *u : URLS) {
            QProcess p;
            p.start("curl", {"-s", "--max-time", "6", "-H", "accept: application/dns-json",
                             QString::fromLatin1(u) + host});
            if (!p.waitForStarted(3000)) return QString();     // curl нет — молча сдаёмся
            if (!p.waitForFinished(9000)) { p.kill(); continue; }
            const QJsonArray ans = QJsonDocument::fromJson(p.readAllStandardOutput())
                                       .object()["Answer"].toArray();
            for (const QJsonValue &v : ans) {
                const QJsonObject a = v.toObject();
                if (a["type"].toInt() != 1) continue;
                const QString ip = a["data"].toString();
                if (QHostAddress(ip).isNull() || looksFake(ip)) continue;
                emit logMsg("   DoH через curl: " + host + " → " + ip);
                m_dohCache.insert(host, ip);
                return ip;
            }
        }
        return QString();
    }

    // Возвращает адрес, пригодный для конфига ядра. Пустая строка = не вышло.
    QString resolveForCore(const QString &host) {
        const QString viaDoh = resolveDoh(host);
        if (!viaDoh.isEmpty()) {
            if (viaDoh != host) emit logMsg("🔎 " + host + " → " + viaDoh + " (DoH)");
            return viaDoh;
        }
        // DoH не дотянулся — пробуем систему, но ответу не доверяем вслепую.
        const QHostInfo info = QHostInfo::fromName(host);
        if (info.addresses().isEmpty()) {
            emit logMsg("⚠️ Не удалось резолвить " + host + " — использую имя как есть.");
            return QString();
        }
        const QString sys = info.addresses().first().toString();
        if (looksFake(sys)) {
            emit logMsg("⛔ Системный DNS вернул подставной адрес для " + host + ": " + sys);
            emit logMsg("   Так бывает, когда на машине уже поднят перехватчик DNS (Karing и подобные).");
            emit logMsg("   По такому адресу сервера нет — подключение не состоится. Нужен доступ к DoH.");
            return QString();
        }
        emit logMsg("🔎 " + host + " → " + sys + " (системный DNS, DoH недоступен)");
        return sys;
    }

    // ------------------------------------------------------------- конфиг

    QJsonObject buildOutbound(const QJsonObject &srv, const QString &tag,
                              QStringList &bypassIps, QStringList &bypassDomains) {
        QJsonObject out;
        const QString type = srv["type"].toString();

        QString proxyAddr = srv["addr"].toString();
        // Резолвим заранее и добавляем в обход — иначе трафик к самому серверу
        // уйдёт в туннель и получится петля.
        if (type != "DIRECT") {
            const QString ip = resolveForCore(proxyAddr);
            if (!ip.isEmpty()) { proxyAddr = ip; m_lastServerIp = ip; }

            if (QHostAddress(proxyAddr).isNull()) {
                if (!bypassDomains.contains(proxyAddr)) bypassDomains << proxyAddr;
            } else {
                if (!bypassIps.contains(proxyAddr)) bypassIps << proxyAddr;
            }
        }

        // Цепочка через DPI: ТОЛЬКО для TCP-протоколов. Hysteria2 — это QUIC/UDP,
        // а tpws даёт TCP-SOCKS: такой detour гарантированно рвёт соединение.
        const bool isUdpProto = (type == "Hysteria2" || type == "TUIC");
        const bool useDetour = m_dpi && !isUdpProto;
        if (m_dpi && isUdpProto)
            emit logMsg("ℹ️ Hysteria2/QUIC не заворачивается в TCP-цепочку DPI — иду напрямую (obfs справится).");

        if (type == "DIRECT") {
            out["type"] = m_dpi ? "socks" : "direct";
            out["tag"] = tag;
            if (m_dpi) { out["server"] = "127.0.0.1"; out["server_port"] = Zen::PORT_DPI; }
            return out;
        }

        out["tag"] = tag;
        out["server"] = proxyAddr;
        out["server_port"] = srv["port"];
        // domain_strategy на outbound удалён (deprecated в 1.12) — сервер уже IP,
        // а глобальный резолвер задан через route.default_domain_resolver.
        if (useDetour) out["detour"] = "dpi-socks";

        if (type == "VLESS") {
            out["type"] = "vless";
            out["uuid"] = srv["uuid"];

            const bool hasTls = (!srv.contains("security") || srv["security"].toString() != "none");
            if (hasTls) {
                QJsonObject tls;
                tls["enabled"] = true;
                QString sni = srv["sni"].toString();
                if (sni.isEmpty()) sni = srv["host"].toString();
                if (sni.isEmpty() && srv["addr"].toString().contains(".")) sni = srv["addr"].toString();
                tls["server_name"] = sni;

                if (srv.contains("alpn") && !srv["alpn"].toString().isEmpty()) {
                    const QStringList alpn = srv["alpn"].toString().split(",", Qt::SkipEmptyParts);
                    if (!alpn.isEmpty()) tls["alpn"] = QJsonArray::fromStringList(alpn);
                }

                // uTLS обязателен: маскирует TLS-отпечаток под браузер. Тяжёлый
                // (постквантовый, два пакета) меняем на лёгкий — см. Zen::lightFp.
                const bool reality = !srv["pbk"].toString().isEmpty();
                const QString want = srv["fp"].toString();
                const QString fp = Zen::lightFp(want, reality);
                if (!want.isEmpty() && fp != want.toLower())
                    emit logMsg(QString("🪶 Отпечаток %1 → %2: в sing-box 1.14.6 с ним постквантовый ключ, "
                                        "приветствие 1,5–1,9 КБ двумя пакетами — такие ТСПУ глушит").arg(want, fp));
                QJsonObject utls;
                utls["enabled"] = true;
                utls["fingerprint"] = fp;
                tls["utls"] = utls;

                if (reality) {
                    QJsonObject reality;
                    reality["enabled"] = true;
                    reality["public_key"] = srv["pbk"];
                    reality["short_id"] = srv["sid"];
                    tls["reality"] = reality;
                }
                out["tls"] = tls;
            }

            if (srv.contains("flow") && !srv["flow"].toString().isEmpty())
                out["flow"] = srv["flow"];

            const QString tType = srv["type_transport"].toString();
            if (!tType.isEmpty() && tType != "tcp") {
                QJsonObject tr;
                tr["type"] = (tType == "xhttp") ? "httpupgrade" : tType;
                const QString trType = tr["type"].toString();
                if (trType == "ws" || trType == "httpupgrade") {
                    tr["path"] = srv["path"].toString().isEmpty() ? "/" : srv["path"].toString();
                    if (!srv["host"].toString().isEmpty()) {
                        QJsonObject h; h["Host"] = srv["host"].toString();
                        tr["headers"] = h;
                    }
                } else if (trType == "grpc") {
                    tr["service_name"] = !srv["serviceName"].toString().isEmpty()
                                             ? srv["serviceName"].toString() : srv["path"].toString();
                } else if (trType == "http") {
                    tr["path"] = srv["path"].toString().isEmpty() ? "/" : srv["path"].toString();
                    if (!srv["host"].toString().isEmpty())
                        tr["host"] = QJsonArray::fromStringList(srv["host"].toString().split(",", Qt::SkipEmptyParts));
                }
                out["transport"] = tr;
            } else if (srv["flow"].toString().isEmpty()) {
                // mux с padding ломает эвристику DPI по размерам пакетов.
                // С flow=xtls-rprx-vision мультиплексирование несовместимо.
                QJsonObject mux;
                mux["enabled"] = true;
                mux["protocol"] = "h2mux";
                mux["max_connections"] = 4;
                mux["padding"] = true;
                out["multiplex"] = mux;
            }
        } else if (type == "Hysteria2") {
            out["type"] = "hysteria2";
            out["password"] = srv["auth"];
            QJsonObject tls;
            tls["enabled"] = true;
            QString sni = srv["sni"].toString();
            if (sni.isEmpty() && srv["addr"].toString().contains(".")) sni = srv["addr"].toString();
            tls["server_name"] = sni;
            if (srv["insecure"].toString() == "1") tls["insecure"] = true;
            out["tls"] = tls;
            // Salamander: обфускация QUIC-заголовка, без неё ТСПУ режет Hysteria2.
            const QString obfs = srv["obfs"].toString();
            if (!obfs.isEmpty()) {
                QJsonObject o;
                o["type"] = obfs;
                o["password"] = srv["obfs_pw"].toString();
                out["obfs"] = o;
            }
        } else if (type == "TUIC") {
            // TUIC v5 — бронебойный QUIC-протокол поверх TLS 1.3.
            out["type"] = "tuic";
            out["uuid"] = srv["uuid"];
            out["password"] = srv["password"];
            out["congestion_control"] = srv["cc"].toString().isEmpty() ? "bbr" : srv["cc"].toString();
            out["udp_relay_mode"] = srv["udp_relay"].toString().isEmpty() ? "native" : srv["udp_relay"].toString();
            QJsonObject tls;
            tls["enabled"] = true;
            QString sni = srv["sni"].toString();
            if (sni.isEmpty() && srv["addr"].toString().contains(".")) sni = srv["addr"].toString();
            tls["server_name"] = sni;
            const QString alpn = srv["alpn"].toString().isEmpty() ? "h3" : srv["alpn"].toString();
            tls["alpn"] = QJsonArray::fromStringList(alpn.split(",", Qt::SkipEmptyParts));
            if (srv["insecure"].toString() == "1") tls["insecure"] = true;
            out["tls"] = tls;
        } else if (type == "Trojan") {
            out["type"] = "trojan";
            out["password"] = srv["password"];
            QJsonObject tls, utls;
            tls["enabled"] = true;
            tls["server_name"] = srv["sni"].toString().isEmpty() ? srv["addr"].toString() : srv["sni"].toString();
            if (!srv["alpn"].toString().isEmpty())
                tls["alpn"] = QJsonArray::fromStringList(srv["alpn"].toString().split(",", Qt::SkipEmptyParts));
            utls["enabled"] = true;
            utls["fingerprint"] = Zen::lightFp(srv["fp"].toString(), false);
            tls["utls"] = utls;
            out["tls"] = tls;
        } else if (type == "Shadowsocks") {
            out["type"] = "shadowsocks";
            out["method"] = srv["method"];
            out["password"] = srv["password"];
        } else {
            emit logMsg("❌ Неподдерживаемый тип узла: " + type);
            return QJsonObject();
        }
        return out;
    }

    QJsonObject buildConfig(const QJsonObject &srv) {
        QStringList bypassIps, bypassDomains;
        QJsonArray outbounds;

        if (srv["type"].toString() == "AUTO") {
            emit logMsg("[Оптимизатор] Режим URLTest (авто-выбор лучшей ноды).");
            QStringList tags;
            for (int i = 0; i < m_nodes.size(); i++) {
                const QJsonObject n = m_nodes[i].toObject();
                const QString t = n["type"].toString();
                if (t == "AUTO" || t == "DIRECT") continue;
                const QString tag = "proxy-" + QString::number(i);
                const QJsonObject ob = buildOutbound(n, tag, bypassIps, bypassDomains);
                if (ob.isEmpty()) continue;
                tags << tag;
                outbounds.append(ob);
            }
            if (tags.isEmpty()) {
                emit logMsg("❌ Нет пригодных нод для авто-режима.");
                return QJsonObject();
            }
            QJsonObject ut;
            ut["type"] = "urltest";
            ut["tag"] = "proxy";
            ut["outbounds"] = QJsonArray::fromStringList(tags);
            ut["url"] = "https://www.gstatic.com/generate_204";
            ut["interval"] = "3m";
            ut["tolerance"] = 50;
            outbounds.append(ut);
        } else {
            const QJsonObject ob = buildOutbound(srv, "proxy", bypassIps, bypassDomains);
            if (ob.isEmpty()) return QJsonObject();
            outbounds.append(ob);
        }

        QJsonObject directOut;
        directOut["type"] = "direct";
        directOut["tag"] = "direct";
        outbounds.append(directOut);

        if (m_dpi) {
            QJsonObject d;
            d["type"] = "socks";
            d["tag"] = "dpi-socks";
            d["server"] = "127.0.0.1";
            d["server_port"] = Zen::PORT_DPI;
            outbounds.append(d);
        }

        // ------------------------------ маршрутизация
        QJsonArray rules;

        // sniff обязателен: без него правила по доменам не работают для SOCKS-по-IP.
        QJsonObject sniffRule;
        sniffRule["action"] = "sniff";
        rules.append(sniffRule);

        QJsonObject dnsHijack;
        dnsHijack["protocol"] = "dns";
        dnsHijack["action"] = "hijack-dns";
        rules.append(dnsHijack);

        // Тот же адрес сообщаем системному щиту: его трафик должен идти мимо
        // NFQUEUE, иначе профиль «без QUIC» заглушит наш же Hysteria2, а
        // десинхронизация потреплет собственный хендшейк ядра.
        updateShieldBypass(bypassIps);

        // Трафик к самому VPN-серверу — мимо туннеля (иначе петля).
        if (!bypassIps.isEmpty() || !bypassDomains.isEmpty()) {
            QJsonObject r;
            r["outbound"] = "direct";
            if (!bypassIps.isEmpty()) r["ip_cidr"] = QJsonArray::fromStringList(bypassIps);
            if (!bypassDomains.isEmpty()) r["domain"] = QJsonArray::fromStringList(bypassDomains);
            rules.append(r);
        }

        // tpws не должен ходить сам через себя.
        QJsonObject tpwsRule;
        tpwsRule["process_name"] = QJsonArray::fromStringList(QStringList() << "tpws");
        tpwsRule["outbound"] = "direct";
        rules.append(tpwsRule);

        // Приватные сети — всегда напрямую.
        QJsonObject privRule;
        privRule["ip_is_private"] = true;
        privRule["outbound"] = "direct";
        rules.append(privRule);

        // IPv6 ВЫКЛЮЧЕН — ОТКАЗ СРАЗУ, А НЕ ЧЕРЕЗ НОДУ (Android 3.6). TUN забирает
        // себе и ::/0 (см. входящие), иначе IPv6 ушёл бы мимо туннеля. Отказ, а
        // не таймаут: приложения без паузы идут по IPv4.
        if (m_ipStrategy != 2) {
            QJsonObject v6;
            v6["ip_version"] = 6;
            v6["action"] = "reject";
            rules.append(v6);
        }

        // Российские ресурсы мимо VPN — ТОЛЬКО по согласию (переключатель
        // гео-роутинга), как в Android с 3.7: раньше РУ уходило мимо туннеля
        // всегда, и сайты видели настоящий адрес и страну.
        if (m_geoRouting) {
            QJsonObject ruRule;
            ruRule["domain_suffix"] = QJsonArray::fromStringList(Zen::ruDomainSuffixes());
            ruRule["outbound"] = "direct";
            rules.append(ruRule);
        }

        // Гео-роутинг (Karing-стиль): локальные rule-set, добавляем только те,
        // чьи .srs реально скачаны — отсутствие файла НЕ ломает старт.
        QJsonArray ruleSets;
        if (m_geoRouting) {
            QStringList have;
            for (int i = 0; i < Zen::GEO_SET_COUNT; i++) {
                const QString tag = Zen::GEO_SETS[i].tag;
                if (!QFile::exists(Zen::geoFile(tag))) continue;
                have << tag;
                QJsonObject rs;
                rs["type"] = "local";
                rs["tag"] = tag;
                rs["format"] = "binary";
                rs["path"] = Zen::geoFile(tag);
                ruleSets.append(rs);
            }
            if (have.contains("geosite-ads")) {
                QJsonObject adsRule;
                adsRule["rule_set"] = QJsonArray::fromStringList(QStringList() << "geosite-ads");
                adsRule["action"] = "reject";
                rules.append(adsRule);
            }
            QStringList ruSets;
            if (have.contains("geoip-ru"))   ruSets << "geoip-ru";
            if (have.contains("geosite-ru")) ruSets << "geosite-ru";
            if (!ruSets.isEmpty()) {
                QJsonObject geoRu;
                geoRu["rule_set"] = QJsonArray::fromStringList(ruSets);
                geoRu["outbound"] = "direct";
                rules.append(geoRu);
            }
            if (have.isEmpty())
                emit logMsg("ℹ️ Гео-файлы не найдены — гео-роутинг пропущен (докачаю в фоне).");
        }

        // QUIC — ОТКАЗ СРАЗУ, ЕСЛИ НОДА НА TCP (Android 3.7). YouTube и всё от
        // Google сначала стучатся по QUIC (UDP/443); через VLESS поверх TCP
        // ответа нет, и приложение ждёт вместо того, чтобы уйти на HTTPS.
        // Отказ — и оно без паузы идёт по TCP. Российское напрямую — выше.
        const QString nodeType = srv["type"].toString();
        if (nodeType != "AUTO" && nodeType != "Hysteria2" && nodeType != "TUIC" && nodeType != "DIRECT") {
            QJsonObject quic;
            quic["network"] = "udp";
            quic["port"] = 443;
            quic["action"] = "reject";
            rules.append(quic);
        }

        const QString dnsStrat = (m_ipStrategy == 2) ? "ipv6_only" : "ipv4_only";
        QJsonObject route;
        route["rules"] = rules;
        if (!ruleSets.isEmpty()) route["rule_set"] = ruleSets;
        route["final"] = "proxy";
        // Для TUN обязателен автоподбор интерфейса, иначе пакеты зациклятся.
        route["auto_detect_interface"] = m_tunMode;
        // Глобальный резолвер (замена outbound domain_strategy в 1.12+): имена
        // серверов — шифрованным DNS напрямую (boot-dns), не открытым текстом.
        QJsonObject ddr;
        ddr["server"] = "boot-dns";
        ddr["strategy"] = dnsStrat;
        route["default_domain_resolver"] = ddr;

        // ------------------------------ DNS (как в Android 3.9.2)
        //   remote-dns — DoH 1.1.1.1 через туннель: всё по умолчанию;
        //   boot-dns   — DoH 9.9.9.9 напрямую: только имя самого сервера ноды
        //                (раньше — открытым UDP на 77.88.8.8: оператор видел,
        //                к какому VPN мы идём);
        //   ru-dns     — DoH 77.88.8.8 напрямую: российское при обходе РУ;
        //   sys-dns    — системный резолвер: .local/.lan/.home.arpa — домашние
        //                устройства не ищем по зарубежному DNS (split-DNS).
        QJsonArray dnsServers;
        auto dnsSrv = [&](const char *tag, const char *type, const char *server, const char *detour) {
            QJsonObject s;
            s["tag"] = tag; s["type"] = type;
            if (server) s["server"] = server;
            if (detour) s["detour"] = detour;
            dnsServers.append(s);
        };
        dnsSrv("remote-dns", "https", "1.1.1.1", "proxy");
        dnsSrv("boot-dns", "https", "9.9.9.9", nullptr);
        dnsSrv("ru-dns", "https", "77.88.8.8", nullptr);
        dnsSrv("sys-dns", "local", nullptr, nullptr);

        QJsonArray dnsRules;
        QJsonObject dnsLocal;
        dnsLocal["domain_suffix"] = QJsonArray::fromStringList(
            QStringList() << ".local" << ".lan" << ".home.arpa" << ".internal" << ".localdomain");
        dnsLocal["server"] = "sys-dns";
        dnsRules.append(dnsLocal);
        // Домен самого VPN-сервера резолвим напрямую — иначе тупик:
        // чтобы поднять прокси, нужен DNS, а DNS идёт через прокси.
        if (!bypassDomains.isEmpty()) {
            QJsonObject r;
            r["domain"] = QJsonArray::fromStringList(bypassDomains);
            r["server"] = "boot-dns";
            r["strategy"] = dnsStrat;         // strategy теперь на правиле, не на сервере
            dnsRules.append(r);
        }
        if (m_geoRouting) {
            QJsonObject dnsRu;
            dnsRu["domain_suffix"] = QJsonArray::fromStringList(Zen::ruDomainSuffixes());
            dnsRu["server"] = "ru-dns";
            dnsRu["strategy"] = dnsStrat;
            dnsRules.append(dnsRu);
        }

        QJsonObject dns;
        dns["servers"] = dnsServers;
        dns["rules"] = dnsRules;
        dns["final"] = "remote-dns";           // утечек нет: всё остальное через DoH в туннеле
        // independent_cache убран: в sing-box 1.14 он устарел (удалят в 1.16).
        dns["strategy"] = dnsStrat;

        // ------------------------------ входящие
        QJsonArray inbounds;
        QJsonObject mixedIn;
        mixedIn["type"] = "mixed";
        mixedIn["tag"] = "mixed-in";
        mixedIn["listen"] = "127.0.0.1";
        mixedIn["listen_port"] = Zen::PORT_MIXED;
        inbounds.append(mixedIn);

        if (m_tun && m_tunMode) {
            QJsonObject tunIn;
            tunIn["type"] = "tun";
            tunIn["tag"] = "tun-in";
            tunIn["interface_name"] = Zen::TUN_NAME;
            QJsonArray addrs;
            addrs.append("172.19.0.1/30");
            // IPv6 тоже в туннель: иначе он ушёл бы мимо, а так — отказ правилом
            // выше (или проход, если выбран IPv6).
            addrs.append("fdfe:dcba:9876::1/126");
            tunIn["address"] = addrs;           // новый формат (не legacy inet4_address)
            tunIn["auto_route"] = true;
            tunIn["strict_route"] = true;
            tunIn["stack"] = "mixed";
            tunIn["mtu"] = 1500;                // 9000 рвёт передачу на реальных каналах
            inbounds.append(tunIn);
        }

        QJsonObject log;
        log["disabled"] = false;
        log["level"] = "info";
        log["timestamp"] = true;

        // Управление ядром — с секретом, новым на каждый подъём (спецификация
        // «client hardening», п. 2.2): без него любой процесс на ПК читал бы
        // /connections — все адреса, включая адрес нашего сервера.
        if (m_clashSecret.isEmpty()) m_clashSecret = Zen::randomToken(24);
        QJsonObject clash;
        clash["external_controller"] = QString("127.0.0.1:%1").arg(Zen::PORT_CLASH);
        clash["secret"] = m_clashSecret;
        QJsonObject experimental;
        experimental["clash_api"] = clash;

        QJsonObject root;
        root["log"] = log;
        root["dns"] = dns;
        root["inbounds"] = inbounds;
        root["outbounds"] = outbounds;
        root["route"] = route;
        root["experimental"] = experimental;
        return root;
    }

    // ------------------------------------------------------------- статистика

    // Скорость берём из clash_api — работает и в прокси-режиме, не только в TUN.
    void startTrafficStream() {
        stopTrafficStream();
        QNetworkRequest req(QUrl(QString("http://127.0.0.1:%1/traffic").arg(Zen::PORT_CLASH)));
        if (!m_clashSecret.isEmpty()) req.setRawHeader("Authorization", ("Bearer " + m_clashSecret).toUtf8());
        m_trafficReply = netManager->get(req);
        connect(m_trafficReply, &QNetworkReply::readyRead, this, [this]() {
            if (!m_trafficReply) return;
            while (m_trafficReply->canReadLine()) {
                const QByteArray line = m_trafficReply->readLine().trimmed();
                if (line.isEmpty()) continue;
                const QJsonObject o = QJsonDocument::fromJson(line).object();
                const double down = o["down"].toDouble();
                const double up = o["up"].toDouble();
                m_speed = fmtSpeed(down) + " ↓ / " + fmtSpeed(up) + " ↑";
                emit statsChanged();
            }
        });
    }

    void stopTrafficStream() {
        if (m_trafficReply) {
            m_trafficReply->abort();
            m_trafficReply->deleteLater();
            m_trafficReply = nullptr;
        }
    }

    // Скорость AmneziaWG из /sys/class/net/zenwg0/statistics (clash_api тут нет).
    void updateAwgSpeed() {
        const QString base = "/sys/class/net/" + Zen::AWG_IFACE + "/statistics/";
        auto rd = [&](const QString &f) -> long long {
            QFile fh(base + f);
            if (!fh.open(QIODevice::ReadOnly)) return -1;
            const long long v = QString::fromUtf8(fh.readAll()).trimmed().toLongLong();
            fh.close();
            return v;
        };
        const long long rx = rd("rx_bytes"), tx = rd("tx_bytes");
        if (rx < 0 || tx < 0) { m_speed = "-- KB/s"; emit statsChanged(); return; }
        const long long total = rx + tx;
        if (m_lastBytes > 0 && total >= m_lastBytes) {
            const double bps = double(total - m_lastBytes) / 2.0; // интервал 2с
            m_speed = fmtSpeed(bps) + " ↕";
        } else {
            m_speed = "0 KB/s";
        }
        m_lastBytes = total;
        emit statsChanged();
    }

    static QString fmtSpeed(double bps) {
        if (bps > 1024.0 * 1024.0) return QString::number(bps / (1024.0 * 1024.0), 'f', 1) + " MB/s";
        if (bps > 1024.0) return QString::number(bps / 1024.0, 'f', 1) + " KB/s";
        return QString::number(int(bps)) + " B/s";
    }

    void pollStats() {
        if (m_state != 2) {
            if (m_ping != "-- ms") { m_ping = "-- ms"; m_speed = "-- KB/s"; emit statsChanged(); }
            return;
        }

        // AmneziaWG — full-tunnel в ядре: скорость берём из статистики интерфейса,
        // пинг идём напрямую (он и так уходит в туннель).
        if (m_awgActive) {
            updateAwgSpeed();
            netManager->setProxy(QNetworkProxy(QNetworkProxy::NoProxy));
        } else {
            QNetworkProxy pxy;
            if (m_tun && !m_tunMode) {
                pxy.setType(QNetworkProxy::Socks5Proxy);
                pxy.setHostName("127.0.0.1"); pxy.setPort(Zen::PORT_MIXED);
            } else if (!m_tun && m_dpi) {
                pxy.setType(QNetworkProxy::Socks5Proxy);
                pxy.setHostName("127.0.0.1"); pxy.setPort(Zen::PORT_DPI);
            } else {
                pxy.setType(QNetworkProxy::NoProxy);
            }
            netManager->setProxy(pxy);
        }

        QNetworkRequest request(QUrl("http://cp.cloudflare.com/generate_204"));
        request.setAttribute(QNetworkRequest::CacheLoadControlAttribute, QNetworkRequest::AlwaysNetwork);
#if QT_VERSION >= QT_VERSION_CHECK(5, 15, 0)
        request.setTransferTimeout(4000);
#endif
        QElapsedTimer t;
        t.start();
        QNetworkReply *reply = netManager->get(request);
        QPointer<QNetworkReply> guard(reply);
        QTimer::singleShot(4500, reply, [guard]() { if (guard && guard->isRunning()) guard->abort(); });

        connect(reply, &QNetworkReply::finished, this, [this, reply, t]() {
            reply->deleteLater();
            m_ping = (reply->error() == QNetworkReply::NoError)
                         ? QString::number(t.elapsed()) + " ms"
                         : QStringLiteral("нет ответа");
            emit statsChanged();
        });
    }

    // ------------------------------------------------------------- утилиты

    static void QThread_msleep(int ms) {
        QElapsedTimer t; t.start();
        while (t.elapsed() < ms) QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    }

    QJsonArray readSubsArray() const {
        QFile f(Zen::SUBS_PATH);
        if (!f.open(QIODevice::ReadOnly)) return QJsonArray();
        const QJsonArray a = QJsonDocument::fromJson(f.readAll()).array();
        f.close();
        return a;
    }

    QJsonArray readAwgArray() const {
        QFile f(Zen::AWG_STORE);
        if (!f.open(QIODevice::ReadOnly)) return QJsonArray();
        const QJsonArray a = QJsonDocument::fromJson(f.readAll()).array();
        f.close();
        return a;
    }

    bool writeSubsArray(const QJsonArray &arr) {
        return writeFile(Zen::SUBS_PATH, QJsonDocument(arr).toJson());
    }

    bool writeFile(const QString &path, const QByteArray &data) {
        QFile f(path);
        // Truncate обязателен: иначе остаток старого длинного конфига портит JSON.
        if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            emit logMsg("❌ Не могу записать файл: " + path);
            return false;
        }
        f.write(data);
        f.close();
        return true;
    }

private:
    int m_state;                 // 0 — выкл, 1 — подключение, 2 — работает
    QVariantList m_servers;
    int m_selected;
    bool m_dpi, m_tun;
    QString m_ping, m_speed;
    bool m_autoOptimize;
    int m_protocolMode;
    bool m_useCustomConfig;
    bool m_tunMode;
    QString m_customConfigText;
    QString m_subUrl;
    int m_ipStrategy;
    int m_dpiStrategy;
    QString m_guardWarning;
    QString m_sudoPass;
    QString m_clashSecret;          // секрет Clash API: один на запуск программы
    bool m_killSwitch;
    bool m_geoRouting;
    bool m_autoReconnect;
    bool m_killOthers;

    long long m_lastBytes;
    bool m_busy;                 // защита от повторного входа из UI
    bool m_dpiOwned;             // мы ли подняли tpws (чужой не гасим)
    bool m_shieldOwned = false;  // мы ли подняли системный nfqws (автозапуск не гасим)
    bool m_rootWarned = false;   // о нехватке прав говорим один раз, а не на каждую команду
    QString m_lastServerIp;      // адрес активной ноды — для разбора причин обрыва
    QHash<QString, qint64> m_lastDiag;   // когда какой диагноз печатали (антидубль)
    QString m_stage;             // что проверяем прямо сейчас (текст под кольцом)
    QElapsedTimer m_connectClock;// сколько идёт этап подключения (для анимации)
    QString m_exitIp;            // внешний адрес, увиденный через туннель
    bool m_intentionalStop;      // отличает наш стоп от краша
    bool m_awgActive;            // поднят ли наш AmneziaWG-интерфейс
    bool m_xrayActive = false;   // работает ли Xray-движок (XHTTP)
    bool m_hystActive = false;   // работает ли нативный hysteria (Gecko)
    bool m_reconnecting = false; // идёт управляемый перезапуск (не краш)
    int m_reconnectTries;

    QTimer *m_statsTimer = nullptr;
    QProcess *sbProcess = nullptr;
    QProcess *dpiProcess = nullptr;
    QProcess *xrayProcess = nullptr;
    QProcess *hystProcess = nullptr;
    QJsonArray m_nodes;
    QNetworkAccessManager *netManager = nullptr;
    QNetworkAccessManager *dohManager = nullptr;
    QPointer<QNetworkReply> m_trafficReply;
    QHash<QString, QString> m_dohCache;    // хост → IP, на время одной сессии
};

int main(int argc, char *argv[])
{
    QCoreApplication::setAttribute(Qt::AA_EnableHighDpiScaling);
    QGuiApplication app(argc, argv);
    // Нужны QSettings: без них настройки некуда писать.
    QCoreApplication::setOrganizationName(QStringLiteral("ZenNitro"));
    QCoreApplication::setApplicationName(QStringLiteral("ZenNitro"));

    QQmlApplicationEngine engine;

    Backend *backend = new Backend(&app);
    engine.rootContext()->setContextProperty("Backend", backend);

    QObject::connect(backend, &Backend::logMsg, [](const QString &msg) {
        QFile logFile(Zen::BASE_DIR + QStringLiteral("/zen_blaster.log"));   // раньше — прямо на рабочий стол
        if (logFile.open(QIODevice::WriteOnly | QIODevice::Append | QIODevice::Text)) {
            QTextStream out(&logFile);
            out << QDateTime::currentDateTime().toString("yyyy-MM-dd HH:mm:ss") << " " << msg << "\n";
            logFile.close();
        }
    });

    const QUrl url(QStringLiteral("qrc:/main.qml"));
    QObject::connect(&engine, &QQmlApplicationEngine::objectCreated,
                     &app, [url](QObject *obj, const QUrl &objUrl) {
        if (!obj && url == objUrl) QCoreApplication::exit(-1);
    }, Qt::QueuedConnection);
    engine.load(url);

    return app.exec();
}

#include "main.moc"
