#include "vpn.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QNetworkAccessManager>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QProcess>
#include <QRegularExpression>
#include <QTcpSocket>
#include <QThread>
#include <QTimer>
#include <QUrl>
#include <QUrlQuery>
#include <QStandardPaths>

#include <windows.h>
#include <tlhelp32.h>
#include <shellapi.h>

// ---------------------------------------------------------------------------
//  Вспомогательные функции разбора ссылок
// ---------------------------------------------------------------------------

static QString b64decodeToString(const QString &in)
{
    QString s = in.trimmed();
    // Base64url -> Base64, затем добиваем '=' до кратности четырём.
    s.replace('-', '+').replace('_', '/');
    while (s.endsWith('='))
        s.chop(1);
    const int pad = (4 - s.size() % 4) % 4;
    s += QString(pad, '=');
    const QByteArray raw = QByteArray::fromBase64(s.toLatin1());
    return QString::fromUtf8(raw);
}

// Разбирает "uuid@host:port" с поддержкой [IPv6]:port.
static bool splitHostPort(const QString &in, QString *host, int *port)
{
    QString s = in;
    if (s.startsWith('[')) {
        const int close = s.indexOf(']');
        if (close < 0) return false;
        *host = s.mid(1, close - 1);
        if (close + 1 >= s.size() || s[close + 1] != ':') return false;
        *port = s.mid(close + 2).toInt();
        return *port > 0;
    }
    const int colon = s.lastIndexOf(':');
    if (colon <= 0) return false;
    *host = s.left(colon);
    *port = s.mid(colon + 1).toInt();
    return *port > 0;
}

static QJsonObject makeStream(const QString &network, const QString &security,
                              const QUrlQuery &q, const QString &sni,
                              const QString &fp)
{
    QJsonObject stream;
    stream["network"] = network;
    stream["security"] = security;

    const QString allowInsecure = q.queryItemValue("allowInsecure");
    const bool insecure = (allowInsecure == "1" || allowInsecure.toLower() == "true");

    if (security == "reality") {
        QJsonObject r;
        r["show"] = false;
        r["fingerprint"] = fp;
        r["serverName"] = sni;
        r["publicKey"] = q.queryItemValue("pbk", QUrl::FullyDecoded);
        r["shortId"] = q.queryItemValue("sid", QUrl::FullyDecoded);
        r["spiderX"] = q.queryItemValue("spx", QUrl::FullyDecoded);
        stream["realitySettings"] = r;
    } else if (security == "tls") {
        QJsonObject t;
        t["serverName"] = sni;
        t["allowInsecure"] = insecure;
        t["fingerprint"] = fp;
        const QString alpn = q.queryItemValue("alpn", QUrl::FullyDecoded);
        if (!alpn.isEmpty()) {
            QJsonArray list;
            for (const QString &a : alpn.split(',', Qt::SkipEmptyParts))
                list.append(a.trimmed());
            t["alpn"] = list;
        }
        stream["tlsSettings"] = t;
    }

    if (network == "ws") {
        QJsonObject w;
        w["path"] = q.queryItemValue("path", QUrl::FullyDecoded).isEmpty()
                        ? QStringLiteral("/")
                        : q.queryItemValue("path", QUrl::FullyDecoded);
        QJsonObject h;
        QString wsHost = q.queryItemValue("host", QUrl::FullyDecoded);
        if (wsHost.isEmpty()) wsHost = sni;
        h["Host"] = wsHost;
        w["headers"] = h;
        stream["wsSettings"] = w;
    } else if (network == "grpc") {
        QJsonObject g;
        g["serviceName"] = q.queryItemValue("serviceName", QUrl::FullyDecoded);
        g["multiMode"] = q.queryItemValue("mode") == QLatin1String("multi");
        stream["grpcSettings"] = g;
    } else if (network == "http" || network == "h2") {
        QJsonObject h;
        h["path"] = q.queryItemValue("path", QUrl::FullyDecoded).isEmpty()
                        ? QStringLiteral("/")
                        : q.queryItemValue("path", QUrl::FullyDecoded);
        QJsonArray hosts;
        QString hh = q.queryItemValue("host", QUrl::FullyDecoded);
        hosts.append(hh.isEmpty() ? sni : hh);
        h["host"] = hosts;
        stream["httpSettings"] = h;
    }
    return stream;
}

static QJsonObject vlessOutbound(const QUrl &u, const ProxyServer &meta)
{
    QUrlQuery q(u);
    QString network = q.queryItemValue("type", QUrl::FullyDecoded);
    if (network.isEmpty()) network = q.queryItemValue("network", QUrl::FullyDecoded);
    if (network.isEmpty()) network = QStringLiteral("tcp");
    network = network.toLower();

    QString security = q.queryItemValue("security", QUrl::FullyDecoded);
    if (security.isEmpty()) security = QStringLiteral("none");
    security = security.toLower();

    QString sni = q.queryItemValue("sni", QUrl::FullyDecoded);
    if (sni.isEmpty()) sni = q.queryItemValue("serverName", QUrl::FullyDecoded);
    if (sni.isEmpty()) sni = meta.host;

    QString fp = q.queryItemValue("fp", QUrl::FullyDecoded);
    if (fp.isEmpty()) fp = q.queryItemValue("fingerprint", QUrl::FullyDecoded);
    if (fp.isEmpty()) fp = QStringLiteral("chrome");

    QJsonObject user;
    user["id"] = u.userName();
    user["encryption"] = q.queryItemValue("encryption", QUrl::FullyDecoded).isEmpty()
                             ? QStringLiteral("none")
                             : q.queryItemValue("encryption", QUrl::FullyDecoded);
    const QString flow = q.queryItemValue("flow", QUrl::FullyDecoded);
    if (!flow.isEmpty()) user["flow"] = flow;

    QJsonObject vnext;
    vnext["address"] = meta.host;
    vnext["port"] = meta.port;
    vnext["users"] = QJsonArray{user};

    QJsonObject settings;
    settings["vnext"] = QJsonArray{vnext};

    QJsonObject ob;
    ob["tag"] = QStringLiteral("proxy");
    ob["protocol"] = QStringLiteral("vless");
    ob["settings"] = settings;
    ob["streamSettings"] = makeStream(network, security, q, sni, fp);
    return ob;
}

static QJsonObject trojanOutbound(const QUrl &u, const ProxyServer &meta)
{
    QUrlQuery q(u);
    QString network = q.queryItemValue("type", QUrl::FullyDecoded);
    if (network.isEmpty()) network = QStringLiteral("tcp");
    network = network.toLower();

    QString sni = q.queryItemValue("sni", QUrl::FullyDecoded);
    if (sni.isEmpty()) sni = q.queryItemValue("peer", QUrl::FullyDecoded);
    if (sni.isEmpty()) sni = meta.host;

    QJsonObject server;
    server["address"] = meta.host;
    server["port"] = meta.port;
    server["password"] = u.userName();

    QJsonObject settings;
    settings["servers"] = QJsonArray{server};

    QJsonObject ob;
    ob["tag"] = QStringLiteral("proxy");
    ob["protocol"] = QStringLiteral("trojan");
    ob["settings"] = settings;
    ob["streamSettings"] = makeStream(network, QStringLiteral("tls"), q, sni,
                                      QStringLiteral("chrome"));
    return ob;
}

static QJsonObject vmessOutbound(const QString &uri, const ProxyServer &meta)
{
    const QString json = b64decodeToString(uri.mid(QStringLiteral("vmess://").size()));
    const QJsonObject d = QJsonDocument::fromJson(json.toUtf8()).object();

    const QString net = d.value("net").toString(QStringLiteral("tcp"));
    QString tls = d.value("tls").toString(QStringLiteral("none"));
    if (tls.isEmpty()) tls = QStringLiteral("none");
    QString sni = d.value("sni").toString();
    if (sni.isEmpty()) sni = d.value("host").toString();
    if (sni.isEmpty()) sni = meta.host;

    QJsonObject user;
    user["id"] = d.value("id").toString();
    user["alterId"] = d.value("aid").toInt(0);
    user["security"] = QStringLiteral("auto");

    QJsonObject vnext;
    vnext["address"] = meta.host;
    vnext["port"] = meta.port;
    vnext["users"] = QJsonArray{user};

    QJsonObject settings;
    settings["vnext"] = QJsonArray{vnext};

    QJsonObject stream;
    stream["network"] = net;
    stream["security"] = tls;
    if (tls == QLatin1String("tls")) {
        QJsonObject t;
        t["serverName"] = sni;
        stream["tlsSettings"] = t;
    }
    if (net == QLatin1String("ws")) {
        QJsonObject w;
        w["path"] = d.value("path").toString(QStringLiteral("/"));
        QJsonObject h;
        h["Host"] = sni;
        w["headers"] = h;
        stream["wsSettings"] = w;
    }
    if (net == QLatin1String("grpc")) {
        QJsonObject g;
        g["serviceName"] = d.value("path").toString();
        stream["grpcSettings"] = g;
    }

    QJsonObject ob;
    ob["tag"] = QStringLiteral("proxy");
    ob["protocol"] = QStringLiteral("vmess");
    ob["settings"] = settings;
    ob["streamSettings"] = stream;
    return ob;
}

static QJsonObject shadowsocksOutbound(const QString &uri, const ProxyServer &meta)
{
    // ss://base64(method:password)@host:port#tag  или  ss://base64(всё)
    QString raw = uri.mid(QStringLiteral("ss://").size());
    const int hash = raw.indexOf('#');
    if (hash >= 0) raw = raw.left(hash);

    QString method, password;
    if (raw.contains('@')) {
        const int at = raw.indexOf('@');
        const QString auth = b64decodeToString(raw.left(at));
        method = auth.section(':', 0, 0);
        password = auth.section(':', 1);
    } else {
        const QString decoded = b64decodeToString(raw);
        const int at = decoded.indexOf('@');
        const QString auth = decoded.left(at);
        method = auth.section(':', 0, 0);
        password = auth.section(':', 1);
    }

    QJsonObject server;
    server["address"] = meta.host;
    server["port"] = meta.port;
    server["method"] = method;
    server["password"] = password;

    QJsonObject settings;
    settings["servers"] = QJsonArray{server};

    QJsonObject ob;
    ob["tag"] = QStringLiteral("proxy");
    ob["protocol"] = QStringLiteral("shadowsocks");
    ob["settings"] = settings;
    return ob;
}

// ---------------------------------------------------------------------------
//  VpnManager
// ---------------------------------------------------------------------------

VpnManager &VpnManager::instance()
{
    static VpnManager m;
    return m;
}

VpnManager::VpnManager(QObject *parent)
    : QObject(parent)
{
    net_ = new QNetworkAccessManager(this);

    xray_ = new QProcess(this);
    xray_->setProgram(binDir() + QStringLiteral("/xray.exe"));
    xray_->setProcessChannelMode(QProcess::MergedChannels);
    connect(xray_, &QProcess::readyReadStandardOutput, this, [this] {
        const QString out = QString::fromLocal8Bit(xray_->readAllStandardOutput());
        for (const QString &line : out.split('\n', Qt::SkipEmptyParts)) {
            if (line.contains(QStringLiteral("[Warning]")) ||
                line.contains(QStringLiteral("[Error]")))
                log(line.trimmed());
        }
    });
    connect(xray_, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished), this,
            [this](int code, QProcess::ExitStatus st) {
                if (st == QProcess::CrashExit || code != 0) {
                    log(QStringLiteral("[-] xray завершился с кодом %1").arg(code));
                    mode_ = Mode::Off;
                    QNetworkProxy::setApplicationProxy(QNetworkProxy(QNetworkProxy::NoProxy));
                    emit stateChanged();
                }
            });

    // Каждые 2 с проверяем, жив ли zapret, и обновляем состояние.
    watch_ = new QTimer(this);
    watch_->setInterval(2000);
    connect(watch_, &QTimer::timeout, this, [this] {
        if (mode_ == Mode::Zapret && !zapretRunning()) {
            log(QStringLiteral("[-] winws2 завершился"));
            mode_ = Mode::Off;
            emit stateChanged();
        }
    });
    watch_->start();
}

VpnManager::~VpnManager()
{
    stopXray();
}

QString VpnManager::binDir() const
{
    // Ищем bin\ рядом с exe, затем выше по дереву (запуск из build\).
    const QString appDir = QCoreApplication::applicationDirPath();
    const QStringList candidates = {
        appDir + QStringLiteral("/bin"),
        appDir + QStringLiteral("/../bin"),
        appDir + QStringLiteral("/../../bin"),
        QDir::currentPath() + QStringLiteral("/bin"),
    };
    for (const QString &c : candidates) {
        if (QFile::exists(QFileInfo(c + QStringLiteral("/xray.exe")).absoluteFilePath()))
            return QFileInfo(c).absoluteFilePath();
    }
    return QFileInfo(appDir + QStringLiteral("/bin")).absoluteFilePath();
}

QString VpnManager::dataDir() const
{
    const QString d = QCoreApplication::applicationDirPath() + QStringLiteral("/axela_data");
    QDir().mkpath(d);
    return d;
}

void VpnManager::log(const QString &s)
{
    emit logLine(s);
}

int VpnManager::findFreePort(int start)
{
    for (int port = start; port < start + 200; ++port) {
        QTcpSocket s;
        s.connectToHost(QStringLiteral("127.0.0.1"), quint16(port));
        const bool busy = s.waitForConnected(60);
        s.abort();
        if (!busy)
            return port;
    }
    return start;
}

QString VpnManager::stableId(const QString &type, const QString &host, int port,
                             const QString &name)
{
    const QString key = QStringLiteral("%1:%2:%3:%4")
                            .arg(type.toLower(), host.toLower())
                            .arg(port)
                            .arg(name.trimmed());
    return QString::fromLatin1(
        QCryptographicHash::hash(key.toUtf8(), QCryptographicHash::Sha256).toHex().left(10));
}

bool VpnManager::parseServerUri(const QString &uriIn, ProxyServer *out, QJsonObject *outbound)
{
    const QString uri = uriIn.trimmed();
    if (uri.isEmpty() || !uri.contains(QStringLiteral("://")))
        return false;

    const QString scheme = uri.section(QStringLiteral("://"), 0, 0).toLower();
    const QUrl u(uri);

    ProxyServer meta;
    meta.rawUri = uri;
    meta.port = u.port();

    if (scheme == QLatin1String("vless")) {
        meta.type = QStringLiteral("VLESS");
        meta.host = u.host();
        meta.name = u.fragment(QUrl::FullyDecoded);
        if (meta.name.isEmpty()) meta.name = QStringLiteral("VLESS-%1").arg(meta.host);
        if (u.userName().isEmpty() || meta.host.isEmpty() || meta.port <= 0)
            return false;
        if (outbound) *outbound = vlessOutbound(u, meta);
    } else if (scheme == QLatin1String("trojan")) {
        meta.type = QStringLiteral("TROJAN");
        meta.host = u.host();
        meta.name = u.fragment(QUrl::FullyDecoded);
        if (meta.name.isEmpty()) meta.name = QStringLiteral("Trojan-%1").arg(meta.host);
        if (u.userName().isEmpty() || meta.host.isEmpty() || meta.port <= 0)
            return false;
        if (outbound) *outbound = trojanOutbound(u, meta);
    } else if (scheme == QLatin1String("vmess")) {
        meta.type = QStringLiteral("VMESS");
        const QString json = b64decodeToString(uri.mid(8));
        const QJsonObject d = QJsonDocument::fromJson(json.toUtf8()).object();
        meta.host = d.value("add").toString();
        meta.port = d.value("port").toInt(443);
        meta.name = d.value("ps").toString();
        if (meta.name.isEmpty()) meta.name = QStringLiteral("VMess-%1").arg(meta.host);
        if (meta.host.isEmpty() || meta.port <= 0 || d.value("id").toString().isEmpty())
            return false;
        if (outbound) *outbound = vmessOutbound(uri, meta);
    } else if (scheme == QLatin1String("ss")) {
        meta.type = QStringLiteral("SHADOWSOCKS");
        meta.host = u.host();
        meta.port = u.port();
        meta.name = u.fragment(QUrl::FullyDecoded);
        if (meta.name.isEmpty()) meta.name = QStringLiteral("SS-%1").arg(meta.host);
        if (meta.host.isEmpty() || meta.port <= 0) return false;
        if (outbound) *outbound = shadowsocksOutbound(uri, meta);
    } else {
        return false;
    }

    meta.id = stableId(meta.type, meta.host, meta.port, meta.name);
    if (out) *out = meta;
    return true;
}

// --- Xray ------------------------------------------------------------------

// Собирает полный конфиг: локальные SOCKS/HTTP инбаунды + outbound прокси.
static QJsonObject makeConfig(const QJsonObject &outbound, int socksPort, int httpPort)
{
    QJsonObject socks;
    socks["tag"] = QStringLiteral("socks-in");
    socks["port"] = socksPort;
    socks["listen"] = QStringLiteral("127.0.0.1");
    socks["protocol"] = QStringLiteral("socks");
    QJsonObject sset;
    sset["auth"] = QStringLiteral("noauth");
    sset["udp"] = true;
    socks["settings"] = sset;

    QJsonObject http;
    http["tag"] = QStringLiteral("http-in");
    http["port"] = httpPort;
    http["listen"] = QStringLiteral("127.0.0.1");
    http["protocol"] = QStringLiteral("http");
    http["settings"] = QJsonObject{};

    QJsonObject direct;
    direct["tag"] = QStringLiteral("direct");
    direct["protocol"] = QStringLiteral("freedom");

    QJsonObject logObj;
    logObj["loglevel"] = QStringLiteral("warning");

    QJsonObject cfg;
    cfg["log"] = logObj;
    cfg["inbounds"] = QJsonArray{socks, http};
    QJsonObject ob = outbound;
    cfg["outbounds"] = QJsonArray{ob, direct};
    return cfg;
}

bool VpnManager::buildConfigJson(const QString &uri, int socksPort, int httpPort,
                                 QByteArray *out, QString *err)
{
    ProxyServer meta;
    QJsonObject outbound;
    if (!parseServerUri(uri, &meta, &outbound)) {
        if (err) *err = QStringLiteral("Не удалось разобрать ссылку");
        return false;
    }
    if (out) *out = QJsonDocument(makeConfig(outbound, socksPort, httpPort))
                        .toJson(QJsonDocument::Indented);
    return true;
}

bool VpnManager::writeConfig(const QJsonObject &outbound, QString *path, QString *err)
{
    const QJsonObject cfg = makeConfig(outbound, socksPort_, httpPort_);

    const QString p = dataDir() + QStringLiteral("/xray_vless_config.json");
    QFile f(p);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        if (err) *err = QStringLiteral("Не удалось записать конфиг: %1").arg(p);
        return false;
    }
    f.write(QJsonDocument(cfg).toJson(QJsonDocument::Indented));
    f.close();
    if (path) *path = p;
    return true;
}

bool VpnManager::launchXray(const QString &cfgPath, QString *err)
{
    const QString exe = binDir() + QStringLiteral("/xray.exe");
    if (!QFile::exists(exe)) {
        if (err) *err = QStringLiteral("xray.exe не найден: %1").arg(exe);
        return false;
    }

    // Сначала валидация конфигурации — как "xray -test" в Python-версии.
    QProcess test;
    test.setProgram(exe);
    test.setArguments({QStringLiteral("-test"), QStringLiteral("-config"), cfgPath});
    test.setProcessChannelMode(QProcess::MergedChannels);
    test.start();
    if (!test.waitForStarted(5000)) {
        if (err) *err = QStringLiteral("Не удалось запустить xray для проверки конфига");
        return false;
    }
    test.waitForFinished(15000);
    if (test.exitCode() != 0) {
        const QString out = QString::fromLocal8Bit(test.readAllStandardOutput()).trimmed();
        if (err) *err = QStringLiteral("Xray отклонил конфигурацию: %1").arg(out);
        return false;
    }

    xray_->setArguments({QStringLiteral("run"), QStringLiteral("-config"), cfgPath});
    xray_->start();
    if (!xray_->waitForStarted(8000)) {
        if (err) *err = QStringLiteral("Не удалось запустить xray: %1").arg(xray_->errorString());
        return false;
    }
    if (!xray_->waitForFinished(600)) {
        return true;  // живой — то, что нужно
    }
    const QString out = QString::fromLocal8Bit(xray_->readAllStandardOutput()).trimmed();
    if (err) *err = QStringLiteral("Xray сразу завершился: %1").arg(out);
    return false;
}

bool VpnManager::startProxyFromUri(const QString &uri, QString *err)
{
    ProxyServer meta;
    QJsonObject outbound;
    if (!parseServerUri(uri, &meta, &outbound)) {
        if (err) *err = QStringLiteral("Неподдерживаемая или неверная ссылка");
        return false;
    }
    return startProxyFromServer(meta, err);
}

bool VpnManager::startProxyFromServer(const ProxyServer &srv, QString *err)
{
    stopXray();
    QJsonObject outbound;
    ProxyServer parsed;
    if (!parseServerUri(srv.rawUri, &parsed, &outbound)) {
        if (err) *err = QStringLiteral("Не удалось разобрать ссылку сервера");
        return false;
    }

    socksPort_ = findFreePort(10808);
    httpPort_ = findFreePort(socksPort_ + 1);

    QString cfg;
    if (!writeConfig(outbound, &cfg, err))
        return false;
    cfgPath_ = cfg;

    log(QStringLiteral("[*] Запуск Xray: %1:%2").arg(parsed.host).arg(parsed.port));
    if (!launchXray(cfg, err)) {
        stopXray();
        return false;
    }

    activeName_ = srv.name.isEmpty() ? parsed.name : srv.name;
    mode_ = Mode::Vless;
    QNetworkProxy::setApplicationProxy(
        QNetworkProxy(QNetworkProxy::Socks5Proxy, QStringLiteral("127.0.0.1"),
                      quint16(socksPort_)));
    log(QStringLiteral("[+] Подключено: %1 (SOCKS5 127.0.0.1:%2)")
            .arg(activeName_)
            .arg(socksPort_));
    emit stateChanged();
    return true;
}

bool VpnManager::startPlainProxy(const QString &type, const QString &host, int port,
                                 const QString &user, const QString &password, QString *err)
{
    if (host.trimmed().isEmpty() || port <= 0 || port > 65535) {
        if (err) *err = QStringLiteral("Неверный адрес или порт прокси");
        return false;
    }
    stopXray();

    const bool socks = type.compare(QStringLiteral("SOCKS5"), Qt::CaseInsensitive) == 0;
    QNetworkProxy p(socks ? QNetworkProxy::Socks5Proxy : QNetworkProxy::HttpProxy,
                    host.trimmed(), quint16(port));
    if (!user.isEmpty()) p.setUser(user);
    if (!password.isEmpty()) p.setPassword(password);

    QNetworkProxy::setApplicationProxy(p);
    mode_ = Mode::Proxy;
    activeName_ = QStringLiteral("%1 @ %2:%3").arg(socks ? "SOCKS5" : "HTTP").arg(host).arg(port);
    log(QStringLiteral("[+] Прокси включён: %1").arg(activeName_));
    emit stateChanged();
    return true;
}

void VpnManager::stopXray()
{
    if (xray_ && xray_->state() != QProcess::NotRunning) {
        xray_->kill();
        xray_->waitForFinished(3000);
    }
    if (mode_ == Mode::Vless || mode_ == Mode::Proxy) {
        mode_ = Mode::Off;
        activeName_.clear();
        QNetworkProxy::setApplicationProxy(QNetworkProxy(QNetworkProxy::NoProxy));
        emit stateChanged();
    }
}

bool VpnManager::xrayRunning() const
{
    return xray_ && xray_->state() != QProcess::NotRunning;
}

// --- Zapret ----------------------------------------------------------------

QString VpnManager::zapretDir() const
{
    return binDir() + QStringLiteral("/zapret2");
}

bool VpnManager::zapretAvailable() const
{
    return QFile::exists(zapretDir() + QStringLiteral("/winws2.exe"));
}

bool VpnManager::zapretRunning() const
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    bool found = false;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (!_wcsicmp(pe.szExeFile, L"winws2.exe")) { found = true; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

bool VpnManager::startZapret(QString *err)
{
    if (!zapretAvailable()) {
        if (err) *err = QStringLiteral("winws2.exe не найден в bin\\zapret2");
        return false;
    }
    if (zapretRunning()) {
        mode_ = Mode::Zapret;
        emit stateChanged();
        return true;
    }

    const QString d = zapretDir();
    const QString wf = d + QStringLiteral("/windivert.filter");
    const QString fake = d + QStringLiteral("/fake");
    const auto P = [&](const QString &n) { return wf + QStringLiteral("/windivert_part.") + n + QStringLiteral(".txt"); };
    const auto B = [&](const QString &n) { return fake + QStringLiteral("/") + n; };
    const QString exclude = d + QStringLiteral("/exclude.txt");

    // Аргументы 1:1 из zapret_winws.py.
    QStringList a;
    a << QStringLiteral("--wf-tcp-out=80,443 --wf-udp-out=443");
    a << QStringLiteral("--wf-raw-part=@\"%1\"").arg(P("discord_media"));
    a << QStringLiteral("--wf-raw-part=@\"%1\"").arg(P("stun"));
    a << QStringLiteral("--wf-raw-part=@\"%1\"").arg(P("wireguard"));
    a << QStringLiteral("--wf-raw-part=@\"%1\"").arg(P("quic_initial_ietf"));
    a << QStringLiteral("--filter-tcp=80 --filter-l7=http --out-range=-d10 "
                        "--payload=http_req "
                        "--lua-desync=fake:blob=fake_default_http:ip_autottl=-2,3-20:ip6_autottl=-2,3-20:tcp_md5 "
                        "--lua-desync=fakedsplit:ip_autottl=-2,3-20:ip6_autottl=-2,3-20:tcp_md5 "
                        "--hostlist-exclude=@\"%1\" --new").arg(exclude);
    a << QStringLiteral("--filter-tcp=443 --filter-l7=tls --out-range=-d10 "
                        "--payload=tls_client_hello "
                        "--lua-desync=fake:blob=fake_default_tls:tcp_md5:repeats=11:tls_mod=rnd,rndsni,dupsid "
                        "--lua-desync=multidisorder:pos=1,midsld "
                        "--hostlist-exclude=@\"%1\" --new").arg(exclude);
    a << QStringLiteral("--filter-tcp=443 --filter-l7=tls --out-range=-d10 "
                        "--payload=tls_client_hello "
                        "--lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000:repeats=6 "
                        "--lua-desync=multidisorder:pos=midsld --new");
    a << QStringLiteral("--filter-udp=443 --filter-l7=quic --out-range=-d10 "
                        "--payload=quic_initial "
                        "--lua-desync=fake:blob=fake_default_quic:repeats=11 --new");
    a << QStringLiteral("--filter-udp=443 --filter-l7=quic --out-range=-d10 "
                        "--payload=quic_initial "
                        "--lua-desync=fake:blob=@\"%1\":repeats=11 --new")
             .arg(B("quic_initial_www_google_com.bin"));
    a << QStringLiteral("--filter-l7=wireguard,stun,discord "
                        "--payload=wireguard_initiation,wireguard_cookie,stun,discord_ip_discovery "
                        "--lua-desync=fake:blob=0x00000000000000000000000000000000:repeats=2");

    const QString args = a.join(' ');

    const QString cbat = d + QStringLiteral("/_start_zapret.cmd");
    QFile f(cbat);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        if (err) *err = QStringLiteral("Не удалось создать launcher: %1").arg(cbat);
        return false;
    }
    f.write("@echo off\r\ncd /d \"%~dp0\"\r\nstart \"\" winws2.exe ");
    f.write(args.toLocal8Bit());
    f.write("\r\n");
    f.close();

    // Запуск с повышением прав: WinDivert ставит драйвер ядра.
    const std::wstring cmd = QStringLiteral("cmd.exe").toStdWString();
    const std::wstring params =
        QStringLiteral("/c \"%1\"").arg(QDir::toNativeSeparators(cbat)).toStdWString();
    const HINSTANCE r = ShellExecuteW(nullptr, L"runas", cmd.c_str(), params.c_str(),
                                      QDir::toNativeSeparators(d).toStdWString().c_str(), 0);
    const quintptr code = reinterpret_cast<quintptr>(r);
    if (code <= 32) {
        if (err) *err = QStringLiteral("Запуск от админа отклонён (код %1). Нажмите «Да» в UAC.")
                            .arg(code);
        return false;
    }

    for (int i = 0; i < 20; ++i) {
        QThread::msleep(250);
        if (zapretRunning()) {
            mode_ = Mode::Zapret;
            log(QStringLiteral("[+] Zapret (winws2) запущен"));
            emit stateChanged();
            return true;
        }
    }
    if (err) *err = QStringLiteral("winws2 стартовал и сразу завершился — проверьте права и стратегию");
    return false;
}

bool VpnManager::stopZapret(QString *err)
{
    if (!zapretRunning()) {
        if (mode_ == Mode::Zapret) {
            mode_ = Mode::Off;
            emit stateChanged();
        }
        return true;
    }
    const HINSTANCE r = ShellExecuteW(nullptr, L"runas", L"taskkill.exe",
                                      L"/F /IM winws2.exe /T", nullptr, 0);
    for (int i = 0; i < 20; ++i) {
        QThread::msleep(250);
        if (!zapretRunning()) {
            mode_ = Mode::Off;
            log(QStringLiteral("[+] Zapret остановлен"));
            emit stateChanged();
            return true;
        }
    }
    if (err) *err = QStringLiteral("Не удалось остановить winws2 (код %1)")
                        .arg(reinterpret_cast<quintptr>(r));
    return false;
}

void VpnManager::disconnectAll()
{
    stopXray();
    QString e;
    stopZapret(&e);
    mode_ = Mode::Off;
    activeName_.clear();
    QNetworkProxy::setApplicationProxy(QNetworkProxy(QNetworkProxy::NoProxy));
    emit stateChanged();
}

QString VpnManager::statusText() const
{
    switch (mode_) {
    case Mode::Zapret:
        return QStringLiteral("Zapret (DPI bypass) активен");
    case Mode::Vless:
        return QStringLiteral("Подключено: %1 · SOCKS5 127.0.0.1:%2")
            .arg(activeName_).arg(socksPort_);
    case Mode::Proxy:
        return QStringLiteral("Прокси активен: %1").arg(activeName_);
    case Mode::Subscription:
        return QStringLiteral("Подписка");
    case Mode::Off:
    default:
        return QStringLiteral("Отключено");
    }
}

// --- Подписки --------------------------------------------------------------

QList<ProxyServer> VpnManager::parseSubscriptionBody(const QString &bodyIn)
{
    QString body = bodyIn;

    // Подписки часто приходят в Base64 — но не всегда.
    const QString decoded = b64decodeToString(body);
    if (decoded.contains(QStringLiteral("://")))
        body = decoded;

    QList<ProxyServer> list;
    const QStringList lines = body.split(QRegularExpression(QStringLiteral("[\\r\\n]+")),
                                         Qt::SkipEmptyParts);
    for (const QString &line : lines) {
        ProxyServer srv;
        if (!parseServerUri(line.trimmed(), &srv, nullptr))
            continue;
        bool dup = false;
        for (const ProxyServer &e : list)
            if (e.id == srv.id) { dup = true; break; }
        if (!dup)
            list.append(srv);
    }
    return list;
}

void VpnManager::fetchSubscription(const QString &url)
{
    if (url.trimmed().isEmpty()) {
        emit subscriptionFailed(QStringLiteral("Пустой URL подписки"));
        return;
    }
    if (subReply_) {
        subReply_->abort();
        subReply_->deleteLater();
        subReply_ = nullptr;
    }

    QNetworkRequest req(QUrl(url.trimmed()));
    req.setHeader(QNetworkRequest::UserAgentHeader, QStringLiteral("AdminKit/1.0"));
    subReply_ = net_->get(req);
    log(QStringLiteral("[*] Загрузка подписки..."));

    connect(subReply_, &QNetworkReply::finished, this, [this] {
        QNetworkReply *r = subReply_;
        subReply_ = nullptr;
        if (!r) return;
        r->deleteLater();

        if (r->error() != QNetworkReply::NoError) {
            emit subscriptionFailed(r->errorString());
            return;
        }
        QString body = QString::fromUtf8(r->readAll());

        const QList<ProxyServer> list = parseSubscriptionBody(body);

        if (list.isEmpty()) {
            emit subscriptionFailed(QStringLiteral("В подписке не найдено поддерживаемых серверов"));
            return;
        }

        servers_ = list;
        log(QStringLiteral("[+] Подписка: %1 серверов").arg(list.size()));
        emit subscriptionReady(list.size());
    });
}

void VpnManager::setSubscriptionServers(const QList<ProxyServer> &list)
{
    servers_ = list;
    emit stateChanged();
}

bool VpnManager::toggleServer(const QString &id)
{
    if (disabled_.contains(id)) {
        disabled_.removeAll(id);
        return true;
    }
    disabled_.append(id);
    return false;
}

QList<ProxyServer> VpnManager::enabledServers() const
{
    QList<ProxyServer> out;
    for (const ProxyServer &s : servers_)
        if (!disabled_.contains(s.id)) out.append(s);
    return out;
}

QString vpnHumanSize(double gb)
{
    if (gb <= 0) return QStringLiteral("0");
    if (gb >= 1024) return QStringLiteral("%1 ТБ").arg(gb / 1024.0, 0, 'f', 2);
    return QStringLiteral("%1 ГБ").arg(gb, 0, 'f', 2);
}
