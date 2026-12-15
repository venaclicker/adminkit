#include "credscan.h"

#include <windows.h>
#include <lm.h>
#include <wincred.h>
#include <winver.h>
#include <wintrust.h>
#include <softpub.h>

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QStringList>
#include <QStandardPaths>
#include <QTextStream>

#include <cmath>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "netapi32.lib")
#pragma comment(lib, "credui.lib")
#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "version.lib")

namespace {

QString regString(HKEY root, const wchar_t *sub, const wchar_t *name)
{
    HKEY hk = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ, &hk) != ERROR_SUCCESS)
        return QString();

    wchar_t buf[512] = { 0 };
    DWORD sz = sizeof(buf), type = 0;
    QString out;
    if (RegQueryValueExW(hk, name, nullptr, &type,
                         reinterpret_cast<LPBYTE>(buf), &sz) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ))
    {
        out = QString::fromWCharArray(buf);
    }
    RegCloseKey(hk);
    return out;
}

DWORD regDword(HKEY root, const wchar_t *sub, const wchar_t *name, DWORD def = 0)
{
    HKEY hk = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ, &hk) != ERROR_SUCCESS)
        return def;
    DWORD v = def, sz = sizeof(v), type = 0;
    if (RegQueryValueExW(hk, name, nullptr, &type,
                         reinterpret_cast<LPBYTE>(&v), &sz) != ERROR_SUCCESS)
        v = def;
    RegCloseKey(hk);
    return v;
}

// Имена сохранённых учёток. CredEnumerateW отдаёт цель и логин, но не пароль.
int countSavedCredentials(QStringList &targets)
{
    DWORD count = 0;
    PCREDENTIALW *creds = nullptr;
    if (!CredEnumerateW(nullptr, 0, &count, &creds))
        return 0;

    for (DWORD i = 0; i < count; ++i)
    {
        if (!creds[i]) continue;
        QString t = QString::fromWCharArray(creds[i]->TargetName ? creds[i]->TargetName : L"");
        QString u = QString::fromWCharArray(creds[i]->UserName ? creds[i]->UserName : L"");
        targets << (u.isEmpty() ? t : (t + QStringLiteral("  ->  ") + u));
    }
    // Освобождается весь массив целиком; освобождать элементы по одному нельзя.
    CredFree(creds);
    return static_cast<int>(count);
}

struct UserRow
{
    QString name;
    bool disabled = false;
    bool noPassword = false;
    bool admin = false;
};

void collectUsers(QList<UserRow> &out)
{
    LPUSER_INFO_1 buf = nullptr;
    DWORD read = 0, total = 0, resume = 0;

    do
    {
        if (NetUserEnum(nullptr, 1, FILTER_NORMAL_ACCOUNT,
                        reinterpret_cast<LPBYTE *>(&buf), MAX_PREFERRED_LENGTH,
                        &read, &total, &resume) != NERR_Success)
            break;

        for (DWORD i = 0; i < read; ++i)
        {
            UserRow r;
            r.name = QString::fromWCharArray(buf[i].usri1_name);
            r.disabled = (buf[i].usri1_flags & UF_ACCOUNTDISABLE) != 0;
            r.noPassword = (buf[i].usri1_flags & UF_PASSWD_NOTREQD) != 0;
            out.append(r);
        }
        if (buf) { NetApiBufferFree(buf); buf = nullptr; }
    } while (resume != 0);

    // Членство в локальной группе администраторов.
    LPBYTE gbuf = nullptr;
    DWORD gread = 0, gtotal = 0;
    ULONG_PTR gresume = 0;
    QStringList admins;
    do
    {
        if (NetLocalGroupGetMembers(nullptr, L"Administrators", 2, &gbuf, MAX_PREFERRED_LENGTH,
                                    &gread, &gtotal, &gresume) != NERR_Success)
            break;
        LOCALGROUP_MEMBERS_INFO_2 *m = reinterpret_cast<LOCALGROUP_MEMBERS_INFO_2 *>(gbuf);
        for (DWORD i = 0; i < gread; ++i)
            admins << QString::fromWCharArray(m[i].lgrmi2_domainandname);
        if (gbuf) { NetApiBufferFree(gbuf); gbuf = nullptr; }
    } while (gresume != 0);

    for (UserRow &u : out)
        for (const QString &a : admins)
            if (a.endsWith(QLatin1Char('\\') + u.name, Qt::CaseInsensitive))
                u.admin = true;
}

// .rdp с сохранённым паролем: внутри строка "password 51:b:<hex>".
QStringList findRdpWithPassword()
{
    QStringList hits;
    const QStringList roots = {
        QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation),
        QStandardPaths::writableLocation(QStandardPaths::DesktopLocation),
        QStandardPaths::writableLocation(QStandardPaths::DownloadLocation),
    };
    for (const QString &r : roots)
    {
        if (r.isEmpty()) continue;
        QDir d(r);
        for (const QFileInfo &fi : d.entryInfoList({ QStringLiteral("*.rdp") }, QDir::Files))
        {
            QFile f(fi.absoluteFilePath());
            if (!f.open(QIODevice::ReadOnly)) continue;
            const QByteArray body = f.readAll();
            f.close();
            if (body.contains("password 51:b:"))
                hits << fi.absoluteFilePath();
        }
    }
    return hits;
}

QStringList browserStores()
{
    QStringList out;
    const QString appdata = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    Q_UNUSED(appdata);

    const QString local = qEnvironmentVariable("LOCALAPPDATA");
    const QString roaming = qEnvironmentVariable("APPDATA");
    const QStringList known = {
        local + QStringLiteral("/Google/Chrome/User Data"),
        local + QStringLiteral("/Microsoft/Edge/User Data"),
        local + QStringLiteral("/BraveSoftware/Brave-Browser/User Data"),
        local + QStringLiteral("/Yandex/YandexBrowser/User Data"),
        roaming + QStringLiteral("/Mozilla/Firefox/Profiles"),
    };
    for (const QString &k : known)
    {
        QDir d(k);
        if (!d.exists()) continue;
        // ищем файл хранилища паролей
        const QStringList found = d.entryList({ QStringLiteral("Login Data"),
                                                QStringLiteral("logins.json") },
                                              QDir::Files, QDir::Name);
        if (!found.isEmpty())
            out << k;
        else
        {
            // профили внутри User Data
            for (const QFileInfo &fi : d.entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot))
            {
                QDir sub(fi.absoluteFilePath());
                if (!sub.entryList({ QStringLiteral("Login Data"), QStringLiteral("logins.json") },
                                   QDir::Files).isEmpty())
                    out << fi.absoluteFilePath();
            }
        }
    }
    return out;
}

} // namespace

QStringList g_credFindings;

QString buildCredReport()
{
    QString s;
    QTextStream out(&s);

    out << "=== Гигиена учётных данных ===\n\n";
    out << "Модуль только читает метаданные. Пароли не расшифровываются.\n\n";

    // 1. Автологин
    out << "--- Автологин ---\n";
    const wchar_t *wl = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
    const DWORD autoLogon = regDword(HKEY_LOCAL_MACHINE, wl, L"AutoAdminLogon");
    const QString defUser = regString(HKEY_LOCAL_MACHINE, wl, L"DefaultUserName");
    const QString defPass = regString(HKEY_LOCAL_MACHINE, wl, L"DefaultPassword");
    if (autoLogon == 1)
    {
        out << "  [!] AutoAdminLogon = 1, пользователь: " << (defUser.isEmpty() ? "(нет)" : defUser) << "\n";
        if (!defPass.isEmpty())
            out << "  [!!] В реестре лежит пароль ОТКРЫТЫМ ТЕКСТОМ (DefaultPassword)\n";
        else
            out << "  [ ] пароль в реестре не найден\n";
    }
    else
        out << "  [ok] выключен\n";
    out << "\n";

    // 2. Credential Manager
    out << "--- Сохранённые учётки (Credential Manager) ---\n";
    QStringList targets;
    const int nCreds = countSavedCredentials(targets);
    if (nCreds == 0)
        out << "  [ok] ничего не сохранено\n";
    else
    {
        out << "  [ ] сохранено записей: " << nCreds << "\n";
        for (const QString &t : targets)
            out << "      " << t << "\n";
    }
    out << "\n";

    // 3. Учётные записи
    out << "--- Локальные учётные записи ---\n";
    QList<UserRow> users;
    collectUsers(users);
    if (users.isEmpty())
        out << "  (не удалось прочитать список)\n";
    for (const UserRow &u : users)
    {
        out << "  " << (u.disabled ? "[выкл] " : "[вкл ] ") << u.name;
        if (u.admin) out << "  — АДМИНИСТРАТОР";
        if (u.noPassword) out << "  — пароль не требуется";
        out << "\n";
    }
    out << "\n";

    // 4. RDP с сохранёнными кредами
    out << "--- RDP-файлы с сохранённым паролем ---\n";
    const QStringList rdps = findRdpWithPassword();
    if (rdps.isEmpty())
        out << "  [ok] не найдено\n";
    else
        for (const QString &r : rdps)
            out << "  [!] " << r << "\n";
    out << "\n";

    // 5. Браузерные хранилища
    out << "--- Пароли в браузерах ---\n";
    const QStringList stores = browserStores();
    if (stores.isEmpty())
        out << "  [ok] хранилищ не найдено\n";
    else
    {
        for (const QString &b : stores)
            out << "  [ ] есть хранилище: " << b << "\n";
        out << "      Рекомендация: удалить сохранённые пароли, если на машине был чужой.\n";
    }
    out << "\n";

    // 6. Методы входа и порядок восстановления
    out << "\n" << buildLoginMethods() << "\n";
    out << buildRecoveryPlan() << "\n";

    // 7. Итог
    int findings = 0;
    if (nCreds > 0) ++findings;
    if (!defPass.isEmpty()) ++findings;
    if (!rdps.isEmpty()) ++findings;
    if (!stores.isEmpty()) ++findings;
    for (const UserRow &u : users)
        if (u.noPassword && !u.disabled) ++findings;

    out << "=== Итог ===\n";
    if (findings == 0)
        out << "  Чисто: открытых хранилищ и слабых мест не найдено.\n";
    else
        out << "  Найдено потенциальных утечек: " << findings
            << ". Смотри строки с [!] и [ ] выше.\n";

    return s;
}

QString credSummary()
{
    QStringList targets;
    const int n = countSavedCredentials(targets);
    if (n == 0)
        return QStringLiteral("сохранённых учёток нет");
    return QStringLiteral("сохранённых учёток: %1").arg(n);
}

// =========================================================================
//  Аудит методов входа
// =========================================================================

namespace {

QString expandEnv(const QString &s)
{
    if (s.isEmpty())
        return s;
    wchar_t buf[2048];
    const DWORD n = ExpandEnvironmentStringsW(
        reinterpret_cast<LPCWSTR>(s.utf16()), buf, 2048);
    if (n == 0 || n > 2048)
        return s;
    return QString::fromWCharArray(buf);
}

QString companyOf(const QString &path)
{
    if (path.isEmpty() || !QFileInfo::exists(path))
        return QString();
    DWORD dummy = 0;
    const DWORD sz = GetFileVersionInfoSizeW(
        reinterpret_cast<LPCWSTR>(path.utf16()), &dummy);
    if (!sz)
        return QString();
    QByteArray buf(static_cast<int>(sz), 0);
    if (!GetFileVersionInfoW(reinterpret_cast<LPCWSTR>(path.utf16()), 0, sz, buf.data()))
        return QString();

    struct Lang { WORD id; WORD cp; };
    Lang *tr = nullptr;
    UINT tl = 0;
    if (!VerQueryValueW(buf.data(), L"\\VarFileInfo\\Translation",
                        reinterpret_cast<LPVOID *>(&tr), &tl) ||
        tl < sizeof(Lang) || !tr)
        return QString();

    wchar_t sub[160];
    swprintf_s(sub, L"\\StringFileInfo\\%04x%04x\\CompanyName", tr[0].id, tr[0].cp);
    wchar_t *val = nullptr;
    UINT vl = 0;
    if (VerQueryValueW(buf.data(), sub, reinterpret_cast<LPVOID *>(&val), &vl) && val && vl)
        return QString::fromWCharArray(val);
    return QString();
}

bool signatureOk(const QString &path)
{
    if (path.isEmpty() || !QFileInfo::exists(path))
        return false;

    WINTRUST_FILE_INFO fi{};
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = reinterpret_cast<LPCWSTR>(path.utf16());

    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA data{};
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &fi;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

    const LONG st = WinVerifyTrust(nullptr, &policy, &data);
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy, &data);
    return st == ERROR_SUCCESS;
}

struct Provider
{
    QString clsid;
    QString name;
    QString dll;
    QString company;
    bool signedOk = false;
    bool microsoft = false;
    bool checked = false;      // удалось ли вообще проверить подпись
};

QList<Provider> credentialProviders()
{
    QList<Provider> out;
    const wchar_t *base =
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers";

    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, base, 0, KEY_READ, &hk) != ERROR_SUCCESS)
        return out;

    DWORD i = 0;
    wchar_t sub[128];
    for (;;)
    {
        DWORD n = 128;
        if (RegEnumKeyExW(hk, i++, sub, &n, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
            break;

        Provider p;
        p.clsid = QString::fromWCharArray(sub);

        wchar_t path[600];
        swprintf_s(path, L"%s\\%s", base, sub);
        p.name = regString(HKEY_LOCAL_MACHINE, path, L"");

        // Путь почти всегда с %SystemRoot% — раскрываем, иначе подпись не проверить.
        // Сам DLL зарегистрирован под Classes\CLSID\{guid}\InprocServer32;
        // в ключе провайдера его обычно нет.
        wchar_t clsidKey[700];
        swprintf_s(clsidKey, L"SOFTWARE\\Classes\\CLSID\\%s\\InprocServer32", sub);
        QString dll = expandEnv(regString(HKEY_LOCAL_MACHINE, clsidKey, L""));

        if (dll.isEmpty())
        {
            swprintf_s(clsidKey,
                       L"SOFTWARE\\Classes\\WOW6432Node\\CLSID\\%s\\InprocServer32", sub);
            dll = expandEnv(regString(HKEY_LOCAL_MACHINE, clsidKey, L""));
        }
        if (dll.isEmpty())
        {
            wchar_t ips[700];
            swprintf_s(ips, L"%s\\%s\\InprocServer32", base, sub);
            dll = expandEnv(regString(HKEY_LOCAL_MACHINE, ips, L""));
        }
        p.dll = dll;

        p.checked = !p.dll.isEmpty() && QFileInfo::exists(p.dll);
        if (p.checked)
        {
            p.company = companyOf(p.dll);
            p.signedOk = signatureOk(p.dll);
        }
        p.microsoft = p.company.contains(QStringLiteral("Microsoft"), Qt::CaseInsensitive);
        out << p;
    }
    RegCloseKey(hk);
    return out;
}

// Тип учётной записи: домен / Microsoft-аккаунт / локальная.
QString accountType(QString *detail = nullptr)
{
    LPWSTR joinName = nullptr;
    NETSETUP_JOIN_STATUS status{};
    if (NetGetJoinInformation(nullptr, &joinName, &status) == NERR_Success)
    {
        QString n;
        if (joinName)
        {
            n = QString::fromWCharArray(joinName);
            NetApiBufferFree(joinName);
        }
        if (status == NetSetupDomainName)
        {
            if (detail) *detail = n;
            return QStringLiteral("домен");
        }
    }

    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER,
                      L"Software\\Microsoft\\IdentityCRL\\StoredIdentities",
                      0, KEY_READ, &hk) == ERROR_SUCCESS)
    {
        RegCloseKey(hk);
        return QStringLiteral("Microsoft");
    }

    return QStringLiteral("локальная");
}

DWORD serviceStart(const wchar_t *svc)
{
    wchar_t path[300];
    swprintf_s(path, L"SYSTEM\\CurrentControlSet\\Services\\%s", svc);
    return regDword(HKEY_LOCAL_MACHINE, path, L"Start", 4);
}

} // namespace

QString buildLoginMethods()
{
    QString s;
    QTextStream out(&s);

    QString joinDetail;
    const QString type = accountType(&joinDetail);

    out << "=== Методы входа ===\n\n";
    out << "Тип учётной записи: " << type;
    if (!joinDetail.isEmpty())
        out << " (" << joinDetail << ")";
    out << "\n\n";

    // --- credential providers -------------------------------------------
    out << "--- Провайдеры входа (Credential Providers) ---\n";
    const QList<Provider> provs = credentialProviders();
    if (provs.isEmpty())
        out << "  (список недоступен)\n";
    for (const Provider &p : provs)
    {
        const bool trusted = p.microsoft || p.signedOk;
        const char *mark = trusted ? "[ok] " : (p.checked ? "[!] " : "[ ] ");

        out << "  " << mark << p.clsid << "\n";
        if (!p.name.isEmpty())
            out << "       имя:      " << p.name << "\n";

        QString state;
        if (!p.checked)
            state = QStringLiteral("не удалось проверить (dll не найден)");
        else if (p.signedOk)
            state = QStringLiteral("подпись ok");
        else if (p.microsoft)
            state = QStringLiteral("издатель Microsoft, файл системный");
        else
            state = QStringLiteral("подпись НЕ прошла проверку");

        out << "       издатель: " << (p.company.isEmpty() ? QStringLiteral("неизвестен") : p.company)
            << "  (" << state << ")\n";
        if (!p.dll.isEmpty())
            out << "       dll:      " << p.dll << "\n";

        if (p.checked && !trusted)
            out << "       [!] сторонний провайдер без доверенной подписи — возможен перехват ввода\n";
    }
    out << "  Провайдер без подписи Microsoft — потенциальный перехват ввода.\n\n";

    // --- Windows Hello / PIN --------------------------------------------
    out << "--- Windows Hello / PIN ---\n";
    const QString ngc = QStringLiteral("C:/Windows/ServiceProfiles/LocalService/AppData/Local/Microsoft/Ngc");
    const bool ngcPresent = QFileInfo::exists(ngc);
    out << "  NGC-контейнер (хранилище PIN): "
        << (ngcPresent ? "есть" : "не удалось проверить — папка защищена системой") << "\n";
    out << "  Точный статус PIN: «Параметры → Учётные записи → Варианты входа».\n";
    out << "  PIN не восстанавливается: он привязан к TPM и профилю. Только сброс.\n";

    // --- биометрия и смарт-карты ----------------------------------------
    out << "\n--- Прочие методы ---\n";
    const DWORD bio = serviceStart(L"WbioSrvc");
    out << "  Биометрия (WbioSrvc): " << (bio == 4 ? "выключена" : "включена") << "\n";
    const DWORD sc = serviceStart(L"SCardSvr");
    out << "  Смарт-карты (SCardSvr): " << (sc == 4 ? "выключены" : "включены") << "\n";

    return s;
}

QString buildRecoveryPlan()
{
    QString s;
    QTextStream out(&s);

    QString joinDetail;
    const QString type = accountType(&joinDetail);

    out << "=== Как восстановить доступ (без раскрытия пароля) ===\n\n";

    if (type == QLatin1String("Microsoft"))
    {
        out << "Учётка привязана к Microsoft.\n\n";
        out << "  1. С телефона или другого устройства: account.live.com/password/reset\n";
        out << "  2. Сбросить пароль по почте/телефону из профиля.\n";
        out << "  3. Войти на этом компьютере новым паролем.\n";
        out << "  4. PIN после сброса задать заново в «Параметры → Учётные записи → Варианты входа».\n\n";
        out << "  Важно: сброс пароля Microsoft не удаляет файлы профиля.\n";
    }
    else if (type == QLatin1String("домен"))
    {
        out << "Машина в домене" << (joinDetail.isEmpty() ? QString() : QStringLiteral(" ") + joinDetail) << ".\n\n";
        out << "  1. Обратиться в IT-отдел: сброс пароля выполняется в Active Directory.\n";
        out << "  2. Администратор домена сбрасывает пароль — старый не узнаётся.\n";
        out << "  3. После сброса войти и сменить пароль при первом входе.\n\n";
        out << "  Самостоятельный сброс локально не поможет: учётка хранится на контроллере домена.\n";
    }
    else
    {
        out << "Локальная учётная запись Windows.\n\n";
        out << "  Вариант А — есть другой администратор на машине:\n";
        out << "    1. Войти под ним.\n";
        out << "    2. Win+R → lusrmgr.msc → «Пользователи» → нужный профиль → «Задать пароль».\n";
        out << "    3. Старый пароль не узнаётся, данные профиля сохраняются.\n\n";
        out << "  Вариант Б — другого администратора нет:\n";
        out << "    1. Загрузиться со среды восстановления Windows (установочный носитель).\n";
        out << "    2. Сбросить пароль штатными средствами восстановления.\n";
        out << "    3. Файлы профиля при этом не затрагиваются.\n";
        out << "    Это официальная процедура восстановления; нужен физический доступ к машине.\n\n";
        out << "  Вариант В — нужны только данные, не вход:\n";
        out << "    Загрузиться с LiveUSB и скопировать файлы профиля.\n";
    }

    out << "\n  Чего сделать нельзя: извлечь текущий пароль или PIN. Windows хранит\n";
    out << "  односторонний хеш и TPM-секрет — обратного преобразования не существует.\n";

    return s;
}

QString evaluatePassword(const QString &pw)
{
    if (pw.isEmpty())
        return QStringLiteral("Пароль пуст.");

    bool lower = false, upper = false, digit = false, sym = false, other = false;
    for (const QChar c : pw)
    {
        const ushort u = c.unicode();
        if (u < 0x20 || u > 0x7E)
        {
            other = true;
            continue;
        }
        if (u >= 'a' && u <= 'z')      lower = true;
        else if (u >= 'A' && u <= 'Z') upper = true;
        else if (u >= '0' && u <= '9') digit = true;
        else                           sym = true;
    }

    int charset = 0;
    if (lower) charset += 26;
    if (upper) charset += 26;
    if (digit) charset += 10;
    if (sym)   charset += 33;
    if (other) charset += 64;

    const int len = pw.size();
    const double bits = charset > 0 ? len * std::log2(static_cast<double>(charset)) : 0.0;

    static const char *common[] = {
        "password", "passw0rd", "123456", "12345678", "qwerty", "qwerty123",
        "111111", "abc123", "letmein", "welcome", "admin", "root", "toor",
        "iloveyou", "monkey", "dragon", "master", "sunshine", "princess",
        "football", "charlie", "aa123456", "donald", "qazwsx", "1q2w3e4r",
        nullptr
    };
    bool isCommon = false;
    const QString lw = pw.toLower();
    for (int i = 0; common[i]; ++i)
    {
        if (lw.contains(QLatin1String(common[i])))
        {
            isCommon = true;
            break;
        }
    }

    bool sequential = false;
    for (int i = 0; i + 2 < len; ++i)
    {
        const ushort a = pw.at(i).unicode();
        const ushort b = pw.at(i + 1).unicode();
        const ushort c = pw.at(i + 2).unicode();
        if ((b == a + 1 && c == b + 1) || (b == a - 1 && c == b - 1))
        {
            sequential = true;
            break;
        }
    }

    QString verdict;
    if (isCommon || len < 8)
        verdict = QStringLiteral("ОПАСНО — подбирается за минуты");
    else if (bits < 40)
        verdict = QStringLiteral("слабый");
    else if (bits < 60)
        verdict = QStringLiteral("средний");
    else if (bits < 80)
        verdict = QStringLiteral("хороший");
    else
        verdict = QStringLiteral("надёжный");

    QString s;
    QTextStream out(&s);
    out << "Длина: " << len << "\n";
    out << "Набор: ";
    QStringList sets;
    if (lower) sets << QStringLiteral("строчные");
    if (upper) sets << QStringLiteral("заглавные");
    if (digit) sets << QStringLiteral("цифры");
    if (sym)   sets << QStringLiteral("символы");
    if (other) sets << QStringLiteral("не-ASCII");
    out << (sets.isEmpty() ? QStringLiteral("нет") : sets.join(QStringLiteral(", "))) << "\n";
    out << QStringLiteral("Энтропия: %1 бит\n").arg(bits, 0, 'f', 1);
    out << "Вердикт: " << verdict << "\n";

    if (isCommon)
        out << "Причина: содержит распространённый пароль из словаря.\n";
    if (sequential)
        out << "Причина: есть последовательность подряд (123, abc).\n";
    if (len < 8)
        out << "Причина: короче 8 символов.\n";

    return s;
}
