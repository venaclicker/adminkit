#pragma once

#include <QObject>
#include <QString>
#include <QStringList>
#include <QList>
#include <QJsonObject>
#include <QJsonArray>

class QProcess;
class QNetworkAccessManager;
class QNetworkReply;
class QTimer;

// Один сервер из подписки или из ссылки.
struct ProxyServer
{
    QString id;           // стабильный id (sha1 от типа/хоста/порта/имени)
    QString type;         // VLESS / TROJAN / VMESS / SHADOWSOCKS
    QString name;
    QString host;
    int port = 0;
    QString description;
    QString rawUri;
};

// VPN/DPI-подсистема AdminKit — порт vless_manager.py + zapret_winws.py
// + subscription_manager.py из stealth_browser.
//
// Два независимых механизма:
//   * Zapret (winws2.exe) — обход DPI на уровне системы, нужен UAC;
//   * Xray-core — локальный SOCKS5/HTTP-инбаунд для VLESS/Trojan/VMess/SS,
//     трафик приложения заворачивается через QNetworkProxy.
class VpnManager : public QObject
{
    Q_OBJECT
public:
    static VpnManager &instance();

    enum class Mode { Off, Zapret, Vless, Proxy, Subscription };

    // --- Zapret -----------------------------------------------------------
    bool zapretAvailable() const;
    bool zapretRunning() const;
    bool startZapret(QString *err);
    bool stopZapret(QString *err);
    QString zapretDir() const;

    // --- Xray -------------------------------------------------------------
    // Запуск по готовой ссылке (vless://, trojan://, vmess://, ss://).
    bool startProxyFromUri(const QString &uri, QString *err);
    // Запуск по выбранному серверу подписки.
    bool startProxyFromServer(const ProxyServer &srv, QString *err);
    // Прямой SOCKS5/HTTP прокси без Xray.
    bool startPlainProxy(const QString &type, const QString &host, int port,
                         const QString &user, const QString &password, QString *err);
    void stopXray();

    bool xrayRunning() const;
    Mode mode() const { return mode_; }
    int localSocksPort() const { return socksPort_; }
    int localHttpPort() const { return httpPort_; }
    QString activeName() const { return activeName_; }

    void disconnectAll();
    QString statusText() const;

    // --- Подписки ---------------------------------------------------------
    void fetchSubscription(const QString &url);
    QList<ProxyServer> subscriptionServers() const { return servers_; }
    void setSubscriptionServers(const QList<ProxyServer> &list);
    bool toggleServer(const QString &id);   // включает/выключает сервер в списке
    QList<ProxyServer> enabledServers() const;

    // --- Парсинг (public — нужен для тестов и списка) ----------------------
    static bool parseServerUri(const QString &uri, ProxyServer *out, QJsonObject *outbound);
    // Готовый JSON конфигурации Xray для ссылки (для тестов и отладки).
    static bool buildConfigJson(const QString &uri, int socksPort, int httpPort,
                                QByteArray *out, QString *err);
    static int findFreePort(int start);
    // Разбор тела подписки (Base64 или plain-список ссылок).
    static QList<ProxyServer> parseSubscriptionBody(const QString &body);
    static QString stableId(const QString &type, const QString &host, int port, const QString &name);

    QString dataDir() const;
    QString binDir() const;

signals:
    void logLine(const QString &line);
    void stateChanged();
    void subscriptionReady(int count);
    void subscriptionFailed(const QString &error);

private:
    explicit VpnManager(QObject *parent = nullptr);
    ~VpnManager() override;

    bool writeConfig(const QJsonObject &outbound, QString *path, QString *err);
    bool launchXray(const QString &cfgPath, QString *err);
    void applySystemProxy(bool on, int port);
    void log(const QString &s);

    QProcess *xray_ = nullptr;
    QNetworkAccessManager *net_ = nullptr;
    QNetworkReply *subReply_ = nullptr;
    QTimer *watch_ = nullptr;

    Mode mode_ = Mode::Off;
    int socksPort_ = 0;
    int httpPort_ = 0;
    QString activeName_;
    QString cfgPath_;

    QList<ProxyServer> servers_;
    QStringList disabled_;   // id выключенных серверов из подписки
};

QString vpnHumanSize(double gb);
