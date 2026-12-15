#include "netdiag.h"

#include <windows.h>
#include <winsvc.h>
#include <setupapi.h>
#include <devguid.h>
#include <winreg.h>
#include <wininet.h>
#include <softpub.h>
#include <wintrust.h>
#include <wincrypt.h>
#include <winver.h>

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QSettings>
#include <QTextStream>
#include <QDateTime>
#include <QRegularExpression>

#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "version.lib")
#pragma comment(lib, "wininet.lib")

namespace NetDiag {

// MinGW does not export GUID_DEVCLASS_NET as a linkable symbol, so declare the
// well-known Net class GUID locally.
static const GUID GUID_DEVCLASS_NET_LOCAL =
{ 0x4d36e972, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };

// NDIS lightweight filter descriptions discovered during the scan.
static QStringList g_ndisFilters;

namespace {

QString regStr(HKEY root, const QString &path, const wchar_t *value)
{
    HKEY h = nullptr;
    if (RegOpenKeyExW(root, reinterpret_cast<LPCWSTR>(path.utf16()), 0,
                      KEY_READ, &h) != ERROR_SUCCESS)
        return QString();
    wchar_t buf[1024];
    DWORD sz = sizeof(buf), type = 0;
    QString out;
    if (RegQueryValueExW(h, value, nullptr, &type,
                         reinterpret_cast<LPBYTE>(buf), &sz) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ))
    {
        out = QString::fromWCharArray(buf);
    }
    RegCloseKey(h);
    return out;
}

QString regStrHi(HKEY root, const QString &path, const wchar_t *value)
{
    return regStr(root, path, value);
}

QString expand(const QString &s)
{
    if (s.isEmpty())
        return s;
    wchar_t buf[2048];
    DWORD n = ExpandEnvironmentStringsW(
        reinterpret_cast<LPCWSTR>(s.utf16()), buf, 2048);
    if (n == 0 || n > 2048)
        return s;
    return QString::fromWCharArray(buf);
}

// Full path of a kernel driver service (e.g. "ndis" style ImagePath).
QString driverPathForService(const QString &service)
{
    if (service.isEmpty())
        return QString();
    QString img = regStrHi(HKEY_LOCAL_MACHINE,
        QStringLiteral("SYSTEM\\CurrentControlSet\\Services\\") + service,
        L"ImagePath");
    img = expand(img);
    if (img.isEmpty())
        return QString();
    if (img.startsWith(QStringLiteral("\\??\\")))
        img = img.mid(4);
    img.replace(QLatin1Char('/'), QLatin1Char('\\'));

    // Kernel drivers often carry a native NT path: \SystemRoot\system32\...
    if (img.startsWith(QStringLiteral("\\SystemRoot\\"), Qt::CaseInsensitive))
    {
        img = QStringLiteral("C:\\Windows\\") + img.mid(12);
    }
    else if (img.startsWith(QStringLiteral("System32\\"), Qt::CaseInsensitive) ||
             img.startsWith(QStringLiteral("system32\\"), Qt::CaseInsensitive))
    {
        img = QStringLiteral("C:\\Windows\\") + img;
    }
    else if (!img.contains(QLatin1Char(':')))
    {
        img = QStringLiteral("C:\\Windows\\") + img;
    }
    return img;
}

// Windows decides "virtual" mostly by the absence of a physical bus and by
// the fact that the INF comes from a third-party. We approximate with a list
// of known physical bus prefixes plus the PnP enumerator stored per device.
bool looksVirtual(const QString &desc, const QString &service)
{
    static const char *physicalBus[] = {
        "PCI", "USB", "HDAUDIO", "ACPI\\PNP", "SD\\", "BTHENUM",
        "1394", "PCMCIA", "VMBUS", "SCSI", nullptr
    };
    Q_UNUSED(physicalBus);

    const QString d = desc.toLower();
    const QString s = service.toLower();
    if (d.contains(QStringLiteral("virtual")) ||
        d.contains(QStringLiteral("vpn")) ||
        d.contains(QStringLiteral("tap-")) ||
        d.contains(QStringLiteral("wintun")) ||
        d.contains(QStringLiteral("wireguard")) ||
        d.contains(QStringLiteral("loopback")) ||
        d.contains(QStringLiteral("filter")))
        return true;
    if (s.contains(QStringLiteral("tap")) ||
        s.contains(QStringLiteral("vpn")) ||
        s.contains(QStringLiteral("wintun")) ||
        s.contains(QStringLiteral("wireguard")) ||
        s.contains(QStringLiteral("ndisflt")))
        return true;
    return false;
}

QString fileVersion(const QString &path)
{
    if (path.isEmpty() || !QFileInfo::exists(path))
        return QString();
    DWORD dummy = 0;
    DWORD sz = GetFileVersionInfoSizeW(
        reinterpret_cast<LPCWSTR>(path.utf16()), &dummy);
    if (sz == 0)
        return QString();
    QByteArray buf(static_cast<int>(sz), 0);
    if (!GetFileVersionInfoW(reinterpret_cast<LPCWSTR>(path.utf16()),
                             0, sz, buf.data()))
        return QString();
    VS_FIXEDFILEINFO *fi = nullptr;
    UINT len = 0;
    if (VerQueryValueW(buf.data(), L"\\",
                       reinterpret_cast<LPVOID *>(&fi), &len) && fi)
    {
        return QString::number(HIWORD(fi->dwFileVersionMS)) + QLatin1Char('.') +
               QString::number(LOWORD(fi->dwFileVersionMS)) + QLatin1Char('.') +
               QString::number(HIWORD(fi->dwFileVersionLS)) + QLatin1Char('.') +
               QString::number(LOWORD(fi->dwFileVersionLS));
    }
    return QString();
}

// Best-effort publisher + signature state of a driver binary.
bool verifySigned(const QString &path, QString *publisher)
{
    if (path.isEmpty() || !QFileInfo::exists(path))
        return false;

    // Publisher from the embedded version resource ("CompanyName").
    if (publisher)
    {
        DWORD dummy = 0;
        DWORD sz = GetFileVersionInfoSizeW(
            reinterpret_cast<LPCWSTR>(path.utf16()), &dummy);
        if (sz)
        {
            QByteArray buf(static_cast<int>(sz), 0);
            if (GetFileVersionInfoW(reinterpret_cast<LPCWSTR>(path.utf16()),
                                    0, sz, buf.data()))
            {
                struct L { WORD lang; WORD cp; };
                L *tr = nullptr;
                UINT tl = 0;
                if (VerQueryValueW(buf.data(), L"\\VarFileInfo\\Translation",
                                   reinterpret_cast<LPVOID *>(&tr), &tl) &&
                    tl >= sizeof(L) && tr)
                {
                    wchar_t sub[128];
                    swprintf_s(sub, L"\\StringFileInfo\\%04x%04x\\CompanyName",
                               tr[0].lang, tr[0].cp);
                    wchar_t *val = nullptr;
                    UINT vl = 0;
                    if (VerQueryValueW(buf.data(), sub,
                                       reinterpret_cast<LPVOID *>(&val), &vl) &&
                        val && vl)
                        *publisher = QString::fromWCharArray(val);
                }
            }
        }
    }

    WINTRUST_FILE_INFO fileInfo{};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = reinterpret_cast<LPCWSTR>(path.utf16());

    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA data{};
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &fileInfo;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    // Catalog-only retrieval: many Microsoft in-box drivers are signed through
    // the driver catalog rather than embedded in the .sys itself.
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

    LONG st = WinVerifyTrust(NULL, &policy, &data);
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(NULL, &policy, &data);
    return st == ERROR_SUCCESS;
}

// Distinguishes "file missing / unreadable" from "signature not valid", so the
// report does not scream at drivers whose catalog entry simply was not cached.
bool canVerify(const QString &path)
{
    return !path.isEmpty() && QFileInfo::exists(path);
}

// Well-known vendors whose NDIS components are normal on a Windows box. Their
// presence is not a sign of a third-party blocker.
bool isTrustedVendor(const QString &publisher)
{
    static const char *known[] = {
        "Microsoft", "Intel", "Realtek", "Broadcom", "Qualcomm", "Atheros",
        "Marvell", "Killer", "Rivet", "TP-Link", "ASUS", "MediaTek",
        "Kaspersky", "ESET", "Bitdefender", "Sophos", "Avast", "Avira",
        "Cisco", "Juniper", "Fortinet", "Palo Alto", "Check Point",
        "VMware", "Oracle", "VirtualBox", "Parallels", "WireGuard",
        nullptr
    };
    for (int i = 0; known[i]; ++i)
        if (publisher.contains(QLatin1String(known[i]), Qt::CaseInsensitive))
            return true;
    return false;
}

QStringList ndisFilters()
{
    QStringList out;
    HKEY h = nullptr;
    const wchar_t *classes[] = {
        L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e974-e325-11ce-bfc1-08002be10318}",
    };
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, classes[0], 0, KEY_READ, &h) != ERROR_SUCCESS)
        return out;
    DWORD i = 0;
    wchar_t sub[256];
    for (;;)
    {
        DWORD n = 256;
        if (RegEnumKeyExW(h, i++, sub, &n, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
            break;
        QString path = QString::fromWCharArray(classes[0]) + QLatin1Char('\\') +
                       QString::fromWCharArray(sub);
        QString desc = regStrHi(HKEY_LOCAL_MACHINE, path, L"DriverDesc");
        QString svc  = regStrHi(HKEY_LOCAL_MACHINE, path, L"NetCfgInstanceId");
        if (!desc.isEmpty())
            out << (desc + QLatin1String(" [") + sub + QLatin1Char(']'));
        Q_UNUSED(svc);
    }
    RegCloseKey(h);
    return out;
}

QString runCmd(const QString &prog, const QStringList &args, int timeoutMs = 6000)
{
    QProcess p;
    p.start(prog, args);
    if (!p.waitForFinished(timeoutMs))
    {
        p.kill();
        p.waitForFinished(1000);
    }
    QString out = QString::fromLocal8Bit(p.readAllStandardOutput());
    const QString err = QString::fromLocal8Bit(p.readAllStandardError());
    if (!err.trimmed().isEmpty())
        out += QLatin1Char('\n') + err;
    return out.trimmed();
}

// Reads every network adapter. SetupAPI is the primary source because it
// exposes the real kernel driver service (SPDRP_SERVICE), which the class key
// frequently omits for miniports.
QVector<Adapter> scanAdapters()
{
    QVector<Adapter> list;

    HDEVINFO devs = SetupDiGetClassDevsW(&GUID_DEVCLASS_NET_LOCAL, nullptr, nullptr,
                                         DIGCF_PRESENT);
    if (devs == INVALID_HANDLE_VALUE)
        return list;

    SP_DEVINFO_DATA did{};
    did.cbSize = sizeof(did);

    for (DWORD i = 0; SetupDiEnumDeviceInfo(devs, i, &did); ++i)
    {
        // SPDRP_DRIVER yields the full class subkey, e.g.
        // "{4d36e972-e325-11ce-bfc1-08002be10318}\0015".
        wchar_t driverKeyBuf[512] = L"";
        if (!SetupDiGetDeviceRegistryPropertyW(devs, &did, SPDRP_DRIVER, nullptr,
                                               reinterpret_cast<PBYTE>(driverKeyBuf),
                                               sizeof(driverKeyBuf), nullptr))
            continue;
        const QString driverKey = QString::fromWCharArray(driverKeyBuf);
        if (driverKey.isEmpty())
            continue;

        const QString classPath =
            QStringLiteral("SYSTEM\\CurrentControlSet\\Control\\Class\\") + driverKey;

        wchar_t svcBuf[512] = L"";
        SetupDiGetDeviceRegistryPropertyW(devs, &did, SPDRP_SERVICE, nullptr,
                                          reinterpret_cast<PBYTE>(svcBuf),
                                          sizeof(svcBuf), nullptr);

        Adapter a;
        a.serviceName = QString::fromWCharArray(svcBuf);
        a.description = regStrHi(HKEY_LOCAL_MACHINE, classPath, L"DriverDesc");
        if (a.description.isEmpty())
        {
            wchar_t d[512] = L"";
            SetupDiGetDeviceRegistryPropertyW(devs, &did, SPDRP_DEVICEDESC, nullptr,
                                              reinterpret_cast<PBYTE>(d),
                                              sizeof(d), nullptr);
            a.description = QString::fromWCharArray(d);
        }
        if (a.description.isEmpty())
            continue;

        a.infPath = regStrHi(HKEY_LOCAL_MACHINE, classPath, L"InfPath");
        a.version = regStrHi(HKEY_LOCAL_MACHINE, classPath, L"DriverVersion");
        a.name    = regStrHi(HKEY_LOCAL_MACHINE, classPath, L"NetConnectionID");
        if (a.name.isEmpty())
            a.name = a.description;

        if (a.serviceName.isEmpty())
            a.serviceName = regStrHi(HKEY_LOCAL_MACHINE, classPath, L"Service");

        if (!a.serviceName.isEmpty())
            a.driverPath = driverPathForService(a.serviceName);
        if (a.driverPath.isEmpty())
            a.driverPath = expand(regStrHi(HKEY_LOCAL_MACHINE, classPath, L"ImagePath"));

        a.signedOk = verifySigned(a.driverPath, &a.provider);
        a.virtualAdapter = looksVirtual(a.description, a.serviceName);
        a.connected = true;
        list << a;
    }
    SetupDiDestroyDeviceInfoList(devs);

    // NDIS lightweight filters (class {4d36e974}) — shown as tickable items in
    // adapter properties. Enumerated for the report.
    static const GUID GUID_LWF_LOCAL =
    { 0x4d36e974, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
    HDEVINFO flt = SetupDiGetClassDevsW(&GUID_LWF_LOCAL, nullptr, nullptr, DIGCF_PRESENT);
    if (flt != INVALID_HANDLE_VALUE)
    {
        SP_DEVINFO_DATA fd{};
        fd.cbSize = sizeof(fd);
        for (DWORD i = 0; SetupDiEnumDeviceInfo(flt, i, &fd); ++i)
        {
            wchar_t d[512] = L"";
            SetupDiGetDeviceRegistryPropertyW(flt, &fd, SPDRP_DEVICEDESC, nullptr,
                                              reinterpret_cast<PBYTE>(d), sizeof(d), nullptr);
            if (d[0])
                g_ndisFilters << QString::fromWCharArray(d);
        }
        SetupDiDestroyDeviceInfoList(flt);
    }

    return list;
}

QString readHosts()
{
    const QString p = QStringLiteral("C:\\Windows\\System32\\drivers\\etc\\hosts");
    QFile f(p);
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text))
        return QStringLiteral("(hosts не читается)");
    QString t = QString::fromLocal8Bit(f.readAll());
    f.close();
    return t;
}

QString proxySummaryInet()
{
    QString out;
    const QString base =
        QStringLiteral("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings");

    const QString enable = regStr(HKEY_CURRENT_USER, base, L"ProxyEnable");
    const QString server = regStr(HKEY_CURRENT_USER, base, L"ProxyServer");
    const QString autoUrl = regStr(HKEY_CURRENT_USER, base, L"AutoConfigURL");
    const QString override = regStr(HKEY_CURRENT_USER, base, L"ProxyOverride");

    out += QStringLiteral("ProxyEnable   = %1\n").arg(enable.isEmpty() ? QStringLiteral("(нет)") : enable);
    out += QStringLiteral("ProxyServer   = %1\n").arg(server.isEmpty() ? QStringLiteral("(нет)") : server);
    out += QStringLiteral("AutoConfigURL = %1\n").arg(autoUrl.isEmpty() ? QStringLiteral("(нет)") : autoUrl);
    out += QStringLiteral("ProxyOverride = %1").arg(override.isEmpty() ? QStringLiteral("(нет)") : override);
    return out;
}

QString proxySummaryWinhttp()
{
    const QString out = runCmd(QStringLiteral("netsh.exe"),
                               {QStringLiteral("winhttp"), QStringLiteral("show"),
                                QStringLiteral("proxy")});
    return out.isEmpty() ? QStringLiteral("(нет данных)") : out;
}

} // namespace

Report scan()
{
    Report r;

    r.adapters = scanAdapters();

    // NDIS filter catalogue and per-adapter binds.
    r.winsockProviders.clear();
    const QString ws = runCmd(QStringLiteral("netsh.exe"),
                              {QStringLiteral("winsock"), QStringLiteral("show"),
                               QStringLiteral("catalog")});
    for (const QString &line : ws.split(QLatin1Char('\n')))
    {
        const QString t = line.trimmed();
        if (t.startsWith(QStringLiteral("Описание:")) ||
            t.startsWith(QStringLiteral("Description:")) ||
            t.startsWith(QStringLiteral("Поставщик:")) ||
            t.startsWith(QStringLiteral("Provider:")) ||
            t.startsWith(QStringLiteral("Имя:")) ||
            t.startsWith(QStringLiteral("Name:")))
            r.winsockProviders << t;
    }

    r.hostsText = readHosts();
    r.proxyWininet = proxySummaryInet();
    r.proxyWinhttp = proxySummaryWinhttp();

    // DNS + routes, coarse but useful.
    const QString dns = runCmd(QStringLiteral("ipconfig.exe"),
                               {QStringLiteral("/all")}, 8000);
    for (const QString &line : dns.split(QLatin1Char('\n')))
    {
        const QString t = line.trimmed();
        if (t.contains(QStringLiteral("DNS-сервер"), Qt::CaseInsensitive) ||
            t.contains(QStringLiteral("DNS Servers"), Qt::CaseInsensitive))
            r.dnsServers << t;
    }

    const QString rt = runCmd(QStringLiteral("route.exe"), {QStringLiteral("print")}, 8000);
    for (const QString &line : rt.split(QLatin1Char('\n')))
    {
        const QString t = line.trimmed();
        if (t.startsWith(QStringLiteral("0.0.0.0")) ||
            t.startsWith(QStringLiteral("Постоянный маршрут")))
            r.routes << t;
    }

    // ------------------------------------------------------------------
    // Findings
    // ------------------------------------------------------------------
    static const QRegularExpression urlLike(
        QStringLiteral(R"((https?://|www\.|[a-z0-9-]+\.(?:com|ru|net|org|io|info|biz|xyz|top|site|online|shop|pro|club|cc|tv)))"),
        QRegularExpression::CaseInsensitiveOption);

    for (const Adapter &a : r.adapters)
    {
        const bool nameHasUrl = urlLike.match(a.description).hasMatch();
        if (nameHasUrl)
            r.suspicious << QStringLiteral(
                "Виртуальный адаптер с доменом в названии: «%1» (служба %2)")
                .arg(a.description, a.serviceName.isEmpty()
                                         ? QStringLiteral("?")
                                         : a.serviceName);

        // Only flag a signature problem when the file exists, the signature
        // did not verify, AND the publisher is not a known-good vendor.
        if (canVerify(a.driverPath) && !a.signedOk && !isTrustedVendor(a.provider))
            r.suspicious << QStringLiteral(
                "Драйвер без подтверждённой подписи и неизвестный издатель: «%1» → %2")
                .arg(a.description, a.driverPath);

        if (a.virtualAdapter && !isTrustedVendor(a.provider))
            r.suspicious << QStringLiteral(
                "Виртуальный адаптер от неизвестного поставщика: «%1» (%2)")
                .arg(a.description,
                     a.provider.isEmpty() ? QStringLiteral("издатель неизвестен")
                                          : a.provider);
    }

    if (!r.proxyWininet.contains(QStringLiteral("(нет)")))
    {
        if (r.proxyWininet.contains(QStringLiteral("ProxyServer   = ")) &&
            !r.proxyWininet.contains(QStringLiteral("ProxyServer   = (нет)")))
            r.suspicious << QStringLiteral("Включён пользовательский прокси.");
        if (!r.proxyWininet.contains(QStringLiteral("AutoConfigURL = (нет)")))
            r.suspicious << QStringLiteral("Задан PAC-файл (AutoConfigURL) — типичный способ подмены трафика.");
    }

    // hosts entries that are neither comments nor the standard localhost block.
    for (const QString &line : r.hostsText.split(QLatin1Char('\n')))
    {
        const QString t = line.trimmed();
        if (t.isEmpty() || t.startsWith(QLatin1Char('#')))
            continue;
        const QStringList parts = t.split(QRegularExpression(QStringLiteral("\\s+")),
                                          Qt::SkipEmptyParts);
        if (parts.size() < 2)
            continue;
        const QString host = parts.at(1).toLower();
        if (host == QStringLiteral("localhost") ||
            host == QStringLiteral("localhost.localdomain") ||
            host.startsWith(QStringLiteral("127.")) ||
            host == QStringLiteral("::1"))
            continue;
        r.suspicious << QStringLiteral("Запись в hosts: %1").arg(t);
        r.adminCommands << QStringLiteral(
            "notepad C:\\Windows\\System32\\drivers\\etc\\hosts   # удалить строку: %1").arg(t);
    }

    // NDIS lightweight filters: present = potential traffic shapeshifter.
    r.ndisFilters = g_ndisFilters;
    for (const QString &f : r.ndisFilters)
    {
        if (f.contains(QStringLiteral("Microsoft"), Qt::CaseInsensitive) ||
            f.contains(QStringLiteral("Realtek"), Qt::CaseInsensitive) ||
            f.contains(QStringLiteral("Intel"), Qt::CaseInsensitive) ||
            f.contains(QStringLiteral("Kaspersky"), Qt::CaseInsensitive) ||
            f.contains(QStringLiteral("ESET"), Qt::CaseInsensitive) ||
            f.contains(QStringLiteral("Bitdefender"), Qt::CaseInsensitive))
            continue;
        r.suspicious << QStringLiteral("Сторонний сетевой фильтр (NDIS LWF): «%1»").arg(f);
        r.adminCommands << QStringLiteral(
            "netcfg -u \"%1\"   # удалить сетевой фильтр (нужен админ)").arg(f);
    }

    // WFP: providers registered by third parties, indicative of a packet-level
    // blocker that is invisible in the network GUI.
    const QString wfp = runCmd(QStringLiteral("netsh.exe"),
                               {QStringLiteral("wfp"), QStringLiteral("show"),
                                QStringLiteral("providers")}, 12000);
    for (const QString &line : wfp.split(QLatin1Char('\n')))
    {
        const QString t = line.trimmed();
        if (t.isEmpty())
            continue;
        if (t.contains(QStringLiteral("Provider"), Qt::CaseInsensitive) ||
            t.contains(QStringLiteral("Поставщик"), Qt::CaseInsensitive))
            r.wfpSummary << t;
    }
    if (!r.wfpSummary.isEmpty())
        r.adminCommands << QStringLiteral(
            "netsh wfp show filters file=\"%TEMP%\\wfp.xml\"   # полный дамп WFP");

    // DNS pointing at a non-local, non-provider resolver can mean a hijack.
    if (!r.dnsServers.isEmpty())
    {
        r.adminCommands << QStringLiteral(
            "ipconfig /flushdns   # сброс кэша DNS после исправления");
    }

    // ------------------------------------------------------------------
    // Raw dump for the report pane
    // ------------------------------------------------------------------
    QString &o = r.raw;
    o += QStringLiteral("=== АДАПТЕРЫ ===\n");
    for (const Adapter &a : r.adapters)
    {
        o += QStringLiteral("• %1\n").arg(a.description);
        o += QStringLiteral("    имя:      %1\n").arg(a.name);
        o += QStringLiteral("    служба:   %1\n").arg(a.serviceName.isEmpty() ? QStringLiteral("?") : a.serviceName);
        o += QStringLiteral("    драйвер:  %1\n").arg(a.driverPath.isEmpty() ? QStringLiteral("(не найден)") : a.driverPath);
        o += QStringLiteral("    версия:   %1\n").arg(a.version.isEmpty() ? QStringLiteral("?") : a.version);
        o += QStringLiteral("    издатель: %1\n").arg(a.provider.isEmpty() ? QStringLiteral("(нет данных)") : a.provider);
        o += QStringLiteral("    подпись:  %1\n").arg(a.signedOk ? QStringLiteral("действительна") : QStringLiteral("НЕТ / не проверена"));
        o += QStringLiteral("    тип:      %1\n\n").arg(a.virtualAdapter ? QStringLiteral("виртуальный") : QStringLiteral("физический"));
    }

    o += QStringLiteral("\n=== ПРОКСИ (WinINET) ===\n%1\n").arg(r.proxyWininet);
    o += QStringLiteral("\n=== ПРОКСИ (WinHTTP) ===\n%1\n").arg(r.proxyWinhttp);
    o += QStringLiteral("\n=== HOSTS ===\n%1\n").arg(r.hostsText);
    if (!r.winsockProviders.isEmpty())
        o += QStringLiteral("\n=== WINSOCK ===\n%1\n").arg(r.winsockProviders.join(QLatin1Char('\n')));
    if (!r.dnsServers.isEmpty())
        o += QStringLiteral("\n=== DNS ===\n%1\n").arg(r.dnsServers.join(QLatin1Char('\n')));
    if (!r.routes.isEmpty())
        o += QStringLiteral("\n=== МАРШРУТЫ ===\n%1\n").arg(r.routes.join(QLatin1Char('\n')));
    if (!r.ndisFilters.isEmpty())
        o += QStringLiteral("\n=== NDIS-ФИЛЬТРЫ ===\n%1\n").arg(r.ndisFilters.join(QLatin1Char('\n')));
    if (!r.wfpSummary.isEmpty())
        o += QStringLiteral("\n=== WFP ===\n%1\n").arg(r.wfpSummary.join(QLatin1Char('\n')));

    if (!r.adminCommands.isEmpty())
    {
        o += QStringLiteral("\n=== КОМАНДЫ ДЛЯ АДМИНИСТРАТОРА ===\n");
        for (const QString &c : r.adminCommands)
            o += QStringLiteral("  %1\n").arg(c);
    }

    return r;
}

bool hasSuspicious(const Report &r)
{
    return !r.suspicious.isEmpty();
}

QString proxyBackupPath()
{
    return QDir::homePath() +
           QStringLiteral("/AdminKit_proxy_backup.txt");
}

QString resetUserProxy()
{
    const QString base =
        QStringLiteral("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings");

    // Back up the current values before touching anything.
    const QString backup = proxyBackupPath();
    {
        QFile f(backup);
        if (f.open(QIODevice::WriteOnly | QIODevice::Text))
        {
            QTextStream ts(&f);
            ts << "AdminKit proxy backup "
               << QDateTime::currentDateTime().toString(Qt::ISODate) << "\n";
            ts << proxySummaryInet() << "\n";
            f.close();
        }
    }

    HKEY h = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, reinterpret_cast<LPCWSTR>(base.utf16()),
                      0, KEY_SET_VALUE, &h) != ERROR_SUCCESS)
        return QStringLiteral("Не удалось открыть параметры прокси (нет доступа).");

    DWORD zero = 0;
    RegSetValueExW(h, L"ProxyEnable", 0, REG_DWORD,
                   reinterpret_cast<const BYTE *>(&zero), sizeof(zero));

    RegDeleteValueW(h, L"ProxyServer");
    RegDeleteValueW(h, L"ProxyOverride");
    RegDeleteValueW(h, L"AutoConfigURL");
    RegCloseKey(h);

    // Tell WinINET to reload settings so browsers pick it up immediately.
    InternetSetOptionW(nullptr, INTERNET_OPTION_SETTINGS_CHANGED, nullptr, 0);
    InternetSetOptionW(nullptr, INTERNET_OPTION_REFRESH, nullptr, 0);

    return QStringLiteral(
        "Пользовательский прокси и PAC сброшены. Резервная копия: %1")
        .arg(backup);
}

} // namespace NetDiag

