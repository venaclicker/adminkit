#pragma once

#include <QString>
#include <QStringList>
#include <QVector>

// Network fault diagnosis for the case where something installs a "virtual
// provider" adapter (name/description contains a site name) and cuts internet.
// Everything here is read-only unless explicitly noted; the only repair that
// works without administrator rights is the per-user proxy/PAC reset.
namespace NetDiag {

struct Adapter
{
    QString name;          // connection name
    QString description;   // DriverDesc / friendly name
    QString serviceName;   // NDIS service key (driver)
    QString driverPath;    // full .sys path when resolvable
    QString infPath;       // INF that installed it
    QString provider;      // publisher from the driver file
    QString version;       // driver version
    bool    virtualAdapter = false;
    bool    signedOk = false;
    bool    connected = false;
    QStringList boundFilters;   // NDIS lightweight filters bound here
};

struct Report
{
    QVector<Adapter> adapters;
    QStringList winsockProviders;
    QStringList ndisFilters;         // lightweight filters (tickable in adapter props)
    QStringList wfpSummary;          // coarse WFP provider/filter summary
    QString hostsText;
    QString proxyWininet;            // ProxyEnable / ProxyServer / AutoConfigURL
    QString proxyWinhttp;
    QStringList dnsServers;
    QStringList routes;
    QStringList suspicious;          // human-readable findings
    QString raw;                     // full text dump for the report view
    QStringList adminCommands;       // exact commands an admin must run to fix
};

// Collects the whole picture. Read-only, safe without admin.
Report scan();

// Returns true if any finding looks like a third-party blocker.
bool hasSuspicious(const Report &r);

// Per-user repair that does not need administrator rights:
// clears WinINET proxy settings and the PAC (AutoConfigURL), backing the old
// values up first. Returns a human-readable result line.
QString resetUserProxy();

// Path of the backup file written by resetUserProxy().
QString proxyBackupPath();

} // namespace NetDiag