// elevator.cpp - one silent elevation per session, then a resident helper.
//
// Why it is built this way (measured on 22631, split-token admin):
//   * the CMSTPLUA elevation moniker elevates silently the first time;
//   * every further activation in the same logon session starts costing seconds
//     and eventually returns 0x800704C7 (ERROR_CANCELLED) from CoGetObject, and
//     nothing short of a logoff/reboot brings it back;
//   * ShellExec against an already elevated surrogate keeps working, so the
//     answer is to elevate once and keep a process alive instead of re-entering
//     AppInfo on every click.
#include "elevator.h"

#include <windows.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <objbase.h>

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QThread>

#include <atomic>
#include <thread>
#include <vector>

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "user32.lib")

static const UacMethodInfo kMethods[] = {
    { UacMethod::ICMLuaUtil, "icmluaf", "ICMLuaUtil (CMSTPLUA)", "Тихое повышение через cmstplua.dll, затем постоянный повышенный помощник." },
    { UacMethod::LinkedToken, "linkedtoken", "Linked-токен", "Дублирование полного токена split-сессии, без записи в реестр." },
};

const UacMethodInfo *uacMethods() { return kMethods; }
int uacMethodCount() { return static_cast<int>(sizeof(kMethods) / sizeof(kMethods[0])); }

UacMethod uacMethodFromKey(const QString &key)
{
    const QString k = key.toLower().trimmed();
    if (k.isEmpty() || k == QLatin1String("auto"))
        return UacMethod::Auto;
    for (int i = 0; i < uacMethodCount(); ++i)
        if (k == QLatin1String(kMethods[i].key))
            return kMethods[i].id;
    return UacMethod::Auto;
}

QString helperSpoolDir()
{
    QString base = qEnvironmentVariable("LOCALAPPDATA");
    if (base.isEmpty())
        base = QStringLiteral("C:/ProgramData");
    return base + QStringLiteral("/AdminKit/spool");
}

QString helperExePath()
{
    return QCoreApplication::applicationDirPath() + QStringLiteral("/AdminKitHelper.exe");
}

// ---------------------------------------------------------------------------
// COM plumbing
// ---------------------------------------------------------------------------
struct ICMLuaUtilVtbl
{
    HRESULT(STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG(STDMETHODCALLTYPE *AddRef)(void *);
    ULONG(STDMETHODCALLTYPE *Release)(void *);
    HRESULT(STDMETHODCALLTYPE *SetRasCredentials)(void *);
    HRESULT(STDMETHODCALLTYPE *SetRasEntryProperties)(void *);
    HRESULT(STDMETHODCALLTYPE *DeleteRasEntry)(void *);
    HRESULT(STDMETHODCALLTYPE *LaunchInfSection)(void *);
    HRESULT(STDMETHODCALLTYPE *LaunchInfSectionEx)(void *);
    HRESULT(STDMETHODCALLTYPE *CreateLayerDirectory)(void *);
    HRESULT(STDMETHODCALLTYPE *ShellExec)(void *, LPCWSTR, LPCWSTR, LPCWSTR, ULONG, ULONG);
    HRESULT(STDMETHODCALLTYPE *SetRegistryStringValue)(void *, HKEY, LPCWSTR, LPCWSTR, LPCWSTR);
    HRESULT(STDMETHODCALLTYPE *DeleteRegistryStringValue)(void *, HKEY, LPCWSTR, LPCWSTR);
    HRESULT(STDMETHODCALLTYPE *DeleteRegKeysWithoutSubKeys)(void *);
    HRESULT(STDMETHODCALLTYPE *DeleteRegTree)(void *);
};

struct ICMLuaUtil { const ICMLuaUtilVtbl *lpVtbl; };

static const GUID IID_ICMLuaUtil =
{ 0x6EDD6D74, 0xC007, 0x4E75, { 0xB7, 0x6A, 0xE5, 0x74, 0x09, 0x95, 0xE2, 0x4C } };

static const GUID CLSID_CMSTPLUA_FALLBACK =
{ 0x3E5FC7F9, 0x9A51, 0x4367, { 0x90, 0x63, 0xA1, 0x20, 0x24, 0x4F, 0xBE, 0xC7 } };

static bool findCmstpluaClsid(GUID &out)
{
    const wchar_t *roots[] = {
        L"Software\\Classes\\CLSID",
        L"Software\\Classes\\WOW6432Node\\CLSID",
    };
    for (int ri = 0; ri < 2; ++ri)
    {
        HKEY hk = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, roots[ri], 0, KEY_READ, &hk) != ERROR_SUCCESS)
            continue;
        DWORD idx = 0;
        wchar_t name[128];
        for (;;)
        {
            DWORD nlen = 128;
            if (RegEnumKeyExW(hk, idx++, name, &nlen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
                break;
            wchar_t sub[320], ips[512];
            swprintf_s(sub, L"%s\\%s\\InProcServer32", roots[ri], name);
            HKEY hIps = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ, &hIps) != ERROR_SUCCESS)
                continue;
            DWORD sz = sizeof(ips), typ = 0;
            bool isCmstplua = RegQueryValueExW(hIps, L"", nullptr, &typ,
                                               (LPBYTE)ips, &sz) == ERROR_SUCCESS &&
                              typ == REG_EXPAND_SZ &&
                              _wcsicmp(ips, L"%SystemRoot%\\System32\\cmstplua.dll") == 0;
            bool elev = false;
            if (isCmstplua)
            {
                wchar_t ev[384];
                swprintf_s(ev, L"%s\\%s\\Elevation", roots[ri], name);
                HKEY hEv = nullptr;
                DWORD enabled = 0, esz = sizeof(enabled);
                elev = RegOpenKeyExW(HKEY_LOCAL_MACHINE, ev, 0, KEY_READ, &hEv) == ERROR_SUCCESS &&
                       RegQueryValueExW(hEv, L"Enabled", nullptr, nullptr,
                                        (LPBYTE)&enabled, &esz) == ERROR_SUCCESS &&
                       enabled == 1;
                if (hEv) RegCloseKey(hEv);
            }
            if (hIps) RegCloseKey(hIps);
            if (elev)
            {
                std::wstring g = name;
                if (g.size() >= 38 && g[0] == L'{' && g[37] == L'}')
                {
                    if (CLSIDFromString(g.c_str(), &out) == S_OK)
                    {
                        RegCloseKey(hk);
                        return true;
                    }
                }
            }
        }
        RegCloseKey(hk);
    }
    return false;
}

typedef struct _MY_US { USHORT Length; USHORT MaximumLength; PWSTR Buffer; } MY_US;
typedef struct _MY_PP
{
    BYTE r1[16];
    PVOID r2[10];
    MY_US ImagePathName;
    MY_US CommandLine;
} MY_PP;
typedef struct _MY_PEB
{
    BYTE r1[2];
    BYTE BeingDebugged;
    BYTE r2[1];
    PVOID r3[2];
    PVOID Ldr;
    MY_PP *ProcessParameters;
} MY_PEB;

// AppInfo reads the client image path out of the PEB when it decides whether the
// activation is auto-elevatable; without this the moniker falls back to a
// consent prompt.
static void masquerade(const std::wstring &fake)
{
#ifdef _WIN64
    MY_PEB *peb = reinterpret_cast<MY_PEB *>(__readgsqword(0x60));
#else
    MY_PEB *peb = reinterpret_cast<MY_PEB *>(__readfsdword(0x30));
#endif
    if (!peb || !peb->ProcessParameters) return;
    MY_PP *pp = peb->ProcessParameters;
    size_t n = fake.size();
    size_t bytes = (n + 1) * sizeof(wchar_t);
    auto set = [&](MY_US &us)
    {
        if (!us.Buffer || us.MaximumLength < bytes) return;
        wmemcpy(us.Buffer, fake.c_str(), n);
        us.Buffer[n] = 0;
        us.Length = static_cast<USHORT>(n * sizeof(wchar_t));
    };
    set(pp->ImagePathName);
    set(pp->CommandLine);
}

static DWORD elevationType()
{
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return 0;
    DWORD t = 0, sz = sizeof(t);
    GetTokenInformation(tok, TokenElevationType, &t, sz, &sz);
    CloseHandle(tok);
    return t;
}

static bool isElevated()
{
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    TOKEN_ELEVATION e{}; DWORD sz = sizeof(e);
    bool r = GetTokenInformation(tok, TokenElevation, &e, sz, &sz) && e.TokenIsElevated;
    CloseHandle(tok);
    return r;
}

static bool inAdminGroup()
{
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    DWORD len = 0;
    GetTokenInformation(tok, TokenGroups, nullptr, 0, &len);
    if (!len) { CloseHandle(tok); return false; }
    std::vector<BYTE> b(len);
    bool found = false;
    if (GetTokenInformation(tok, TokenGroups, b.data(), len, &len))
    {
        auto *g = reinterpret_cast<TOKEN_GROUPS *>(b.data());
        SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
        PSID sid = nullptr;
        if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                     DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &sid))
        {
            for (DWORD i = 0; i < g->GroupCount; ++i)
                if (EqualSid(g->Groups[i].Sid, sid)) { found = true; break; }
            FreeSid(sid);
        }
    }
    CloseHandle(tok);
    return found;
}

// One activation: hand the helper path to the elevated surrogate. The helper
// outlives the surrogate, so this runs at most once per session.
static HRESULT activateHelper(const QString &exePath, const QString &dir)
{
    GUID clsid{};
    if (!findCmstpluaClsid(clsid))
        clsid = CLSID_CMSTPLUA_FALLBACK;

    wchar_t mon[192];
    swprintf_s(mon, L"Elevation:Administrator!new:{%08lX-%04hX-%04hX-%02X%02X-%02X%02X%02X%02X%02X%02X}",
               clsid.Data1, clsid.Data2, clsid.Data3,
               clsid.Data4[0], clsid.Data4[1], clsid.Data4[2], clsid.Data4[3],
               clsid.Data4[4], clsid.Data4[5], clsid.Data4[6], clsid.Data4[7]);

    BIND_OPTS3 bo{};
    bo.cbStruct = sizeof(bo);
    bo.dwClassContext = CLSCTX_LOCAL_SERVER;

    ICMLuaUtil *p = nullptr;
    HRESULT hr = CoGetObject(mon, &bo, IID_ICMLuaUtil, reinterpret_cast<void **>(&p));
    if (FAILED(hr) || !p) return hr;

    const std::wstring params = std::wstring(L"--serve --dir \"") + dir.toStdWString() + L"\"";
    hr = p->lpVtbl->ShellExec(p, reinterpret_cast<LPCWSTR>(exePath.utf16()),
                              params.c_str(), L"C:\\Windows\\System32",
                              SEE_MASK_DEFAULT, SW_HIDE);
    p->lpVtbl->Release(p);
    return hr;
}

// ---------------------------------------------------------------------------
Elevator::Elevator(QObject *parent)
    : QObject(parent)
{
}

static QString helperErrorText(HRESULT hr)
{
    switch (static_cast<unsigned long>(hr))
    {
    case 0x800704C7UL:
        return QStringLiteral("AppInfo отказал в тихом повышении (0x800704C7). "
                              "Это состояние сессии входа: пока она «сожжена», тихого "
                              "повышения не будет — нужен выход и вход в систему "
                              "(или перезагрузка).");
    case 0x80070005UL:
        return QStringLiteral("Доступ запрещён (0x80070005). Повышение недоступно "
                              "для текущего токена.");
    case 0x8001010EUL:
    case 0x80010108UL:
        return QStringLiteral("COM-сервер не отвечает. Попробуй ещё раз.");
    default:
        return QStringLiteral("Тихое повышение не удалось, код 0x%1.")
            .arg(static_cast<unsigned long>(hr), 8, 16, QLatin1Char('0'));
    }
}

bool Elevator::helperAlive() const
{
    const QString pidPath = helperSpoolDir() + QStringLiteral("/helper.pid");
    const QFileInfo pidFile(pidPath);
    if (!pidFile.exists()) return false;
    const qint64 age = pidFile.lastModified().msecsTo(QDateTime::currentDateTime());
    if (!(age >= -2000 && age < 6000)) return false;

    // Помощник сам пишет свой integrity level. Без HIGH он бесполезен:
    // команды из него выходят такими же непривилегированными.
    QFile f(pidPath);
    if (!f.open(QIODevice::ReadOnly)) return false;
    const QByteArray raw = f.readAll();
    f.close();

    const int at = raw.indexOf("il=0x");
    if (at < 0) return false;

    int end = at + 5;
    while (end < raw.size() && raw.at(end) != '\r' && raw.at(end) != '\n')
        ++end;
    const QByteArray hex = raw.mid(at + 5, end - (at + 5)).trimmed();

    bool ok = false;
    const uint il = hex.toUInt(&ok, 16);
    return ok && il >= 0x4000;
}

bool Elevator::ensureHelper(QString &detail)
{
    if (helperAlive())
        return true;

    // Живой, но не-HIGH помощник только мешает: он держит spool и отвечает
    // на запросы непривилегированно. Гасим его перед новой попыткой.
    {
        QFile f(helperSpoolDir() + QStringLiteral("/helper.pid"));
        if (f.open(QIODevice::ReadOnly))
        {
            const QByteArray raw = f.readAll();
            f.close();
            const int at = raw.indexOf("pid=");
            if (at >= 0)
            {
                bool ok = false;
                const ulong pid = raw.mid(at + 4, 12).trimmed().toULong(&ok);
                if (ok && pid)
                {
                    HANDLE hp = OpenProcess(PROCESS_TERMINATE, FALSE,
                                            static_cast<DWORD>(pid));
                    if (hp)
                    {
                        TerminateProcess(hp, 1);
                        CloseHandle(hp);
                    }
                }
            }
        }
        QFile::remove(helperSpoolDir() + QStringLiteral("/helper.pid"));
    }

    if (!QFileInfo::exists(helperExePath()))
    {
        detail = QStringLiteral("Рядом с AdminKit.exe нет AdminKitHelper.exe — помощник не "
                                "запустится. Пересобери проект целиком.");
        return false;
    }
    if (!inAdminGroup())
    {
        detail = QStringLiteral("Учётка не входит в «Администраторы» — тихого повышения "
                                "не существует, поднимать нечего.");
        return false;
    }
    if (elevationType() != 3 && !isElevated())
    {
        detail = QStringLiteral("Нет split-токена: процесс уже повышен или учётка не "
                                "администратор.");
        return false;
    }

    QDir().mkpath(helperSpoolDir());
    detail = QStringLiteral("Поднимаю повышенного помощника...");

    const HRESULT hrInit = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    masquerade(L"C:\\Windows\\System32\\mshta.exe");
    const HRESULT hr = activateHelper(helperExePath(), helperSpoolDir());
    if (SUCCEEDED(hrInit)) CoUninitialize();

    if (FAILED(hr))
    {
        detail = helperErrorText(hr);
        return false;
    }

    QElapsedTimer timer;
    timer.start();
    while (timer.elapsed() < 10000)
    {
        if (helperAlive())
        {
            detail = QStringLiteral("Помощник поднят и держит HIGH-токен.");
            return true;
        }
        QThread::msleep(100);
    }
    detail = QStringLiteral("Активация прошла, но помощник не отозвался (нет heartbeat в %1).")
                 .arg(QDir::toNativeSeparators(helperSpoolDir()));
    return false;
}

void Elevator::stopHelper()
{
    QDir().mkpath(helperSpoolDir());
    QFile flag(helperSpoolDir() + QStringLiteral("/quit.flag"));
    if (flag.open(QIODevice::WriteOnly | QIODevice::Truncate))
        flag.close();
}

// ---------------------------------------------------------------------------
static std::atomic<unsigned> g_requestSeq{ 0 };

static bool submitToHelper(const QString &commandLine, bool interactive,
                           RunResult &res, QString &detail)
{
    QDir dir(helperSpoolDir());
    if (!dir.exists() && !QDir().mkpath(helperSpoolDir()))
    {
        detail = QStringLiteral("Не могу создать каталог обмена %1.")
                     .arg(QDir::toNativeSeparators(helperSpoolDir()));
        return false;
    }

    const QString id = QStringLiteral("q%1_%2_%3")
                           .arg(QCoreApplication::applicationPid())
                           .arg(QDateTime::currentMSecsSinceEpoch())
                           .arg(++g_requestSeq);
    const QString reqPath = helperSpoolDir() + QLatin1Char('/') + id + QStringLiteral(".req");
    const QString resPath = helperSpoolDir() + QLatin1Char('/') + id + QStringLiteral(".res");

    QFile req(reqPath);
    if (!req.open(QIODevice::WriteOnly | QIODevice::Truncate))
    {
        detail = QStringLiteral("Не могу записать запрос помощнику (%1).")
                     .arg(req.errorString());
        return false;
    }
    QByteArray payload = interactive ? QByteArrayLiteral("spawn ") : QByteArrayLiteral("capture ");
    payload += commandLine.toUtf8();
    req.write(payload);
    req.close();

    // capture waits for the command itself; spawn only for the acknowledgement
    const int budgetMs = interactive ? 20000 : 30 * 60 * 1000;
    QElapsedTimer timer;
    timer.start();
    while (timer.elapsed() < budgetMs)
    {
        if (QFileInfo::exists(resPath)) break;
        if (!QFileInfo::exists(reqPath) && !QFileInfo::exists(helperSpoolDir() + QLatin1Char('/') + id + QStringLiteral(".run")) &&
            !QFileInfo::exists(resPath))
        {
            // Still fine: helper may have claimed the file between our checks.
        }
        QThread::msleep(40);
    }

    if (!QFileInfo::exists(resPath))
    {
        QFile::remove(reqPath);
        detail = QStringLiteral("Помощник не ответил за %1 с. Проверь, что он жив "
                                "(индикатор «Помощник» на вкладке запуска).")
                     .arg(budgetMs / 1000);
        return false;
    }

    QFile out(resPath);
    if (!out.open(QIODevice::ReadOnly))
    {
        detail = QStringLiteral("Не могу прочитать ответ помощника: %1").arg(out.errorString());
        return false;
    }
    const QByteArray raw = out.readAll();
    out.close();
    QFile::remove(resPath);

    const int sep = raw.indexOf("---");
    const QByteArray head = sep >= 0 ? raw.left(sep) : raw;
    const QByteArray body = sep >= 0 ? raw.mid(sep + 3) : QByteArray();

    for (const QByteArray &line : head.split('\n'))
    {
        const QByteArray t = line.trimmed();
        if (t.startsWith("exit="))
            res.exitCode = t.mid(5).toInt();
        else if (t.startsWith("pid="))
            res.pid = t.mid(4).toULong();
    }
    res.output = QString::fromUtf8(body);
    while (res.output.startsWith(QLatin1Char('\n')) || res.output.startsWith(QLatin1Char('\r')))
        res.output.remove(0, 1);
    res.ok = true;
    res.elevated = true;
    return true;
}

// Linked-token path: no COM, no AppInfo. Fails on builds where the filtered
// token holds neither SeImpersonate nor SeAssignPrimaryToken, but costs nothing
// to try as a last resort.
static bool runWithLinkedToken(const QString &commandLine, RunResult &res, QString &detail)
{
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &tok))
    {
        detail = QStringLiteral("OpenProcessToken: %1").arg(GetLastError());
        return false;
    }
    TOKEN_LINKED_TOKEN lt{};
    DWORD rl = 0;
    if (!GetTokenInformation(tok, TokenLinkedToken, &lt, sizeof(lt), &rl))
    {
        CloseHandle(tok);
        detail = QStringLiteral("Нет связанного полного токена (%1).").arg(GetLastError());
        return false;
    }
    CloseHandle(tok);

    HANDLE linked = lt.LinkedToken;
    if (!linked)
    {
        detail = QStringLiteral("Связанный токен пуст.");
        return false;
    }
    TOKEN_ELEVATION e{};
    DWORD sz = sizeof(e);
    GetTokenInformation(linked, TokenElevation, &e, sz, &sz);
    if (!e.TokenIsElevated)
    {
        CloseHandle(linked);
        detail = QStringLiteral("Связанный токен не повышен.");
        return false;
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_SHOWNORMAL;
    si.lpDesktop = const_cast<LPWSTR>(L"WinSta0\\Default");
    PROCESS_INFORMATION pi{};

    std::wstring cl = commandLine.toStdWString();
    std::vector<wchar_t> buf(cl.begin(), cl.end());
    buf.push_back(0);

    BOOL ok = CreateProcessWithTokenW(linked, LOGON_WITH_PROFILE, nullptr, buf.data(),
                                      CREATE_UNICODE_ENVIRONMENT | CREATE_NEW_CONSOLE,
                                      nullptr, L"C:\\Windows\\System32", &si, &pi);
    if (!ok)
        ok = CreateProcessAsUserW(linked, nullptr, buf.data(), nullptr, nullptr, FALSE,
                                  CREATE_UNICODE_ENVIRONMENT | CREATE_NEW_CONSOLE,
                                  nullptr, L"C:\\Windows\\System32", &si, &pi);
    const DWORD err = ok ? 0 : GetLastError();
    CloseHandle(linked);
    if (pi.hThread) CloseHandle(pi.hThread);
    if (pi.hProcess) CloseHandle(pi.hProcess);

    if (!ok)
    {
        detail = QStringLiteral("Связанный токен не удалось применить (%1).").arg(err);
        return false;
    }
    res.ok = true;
    res.elevated = true;
    res.exitCode = 0;
    res.pid = pi.dwProcessId;
    return true;
}

bool Elevator::run(UacMethod method, const QString &commandLine, bool interactive, RunResult &res)
{
    QString detail;
    bool started = false;

    switch (method)
    {
    case UacMethod::LinkedToken:
        started = runWithLinkedToken(commandLine, res, detail);
        break;
    case UacMethod::ICMLuaUtil:
    case UacMethod::Auto:
    default:
        started = ensureHelper(detail);
        if (started)
            started = submitToHelper(commandLine, interactive, res, detail);
        if (!started && (method == UacMethod::Auto))
        {
            QString second;
            if (runWithLinkedToken(commandLine, res, second))
            {
                started = true;
            }
            else
            {
                detail += QLatin1Char('\n') + second;
            }
        }
        break;
    }

    res.note = detail;
    return started;
}

void Elevator::runAsync(UacMethod method, const QString &commandLine, bool interactive)
{
    Elevator *self = this;
    std::thread([self, method, commandLine, interactive]() {
        RunResult res;
        self->run(method, commandLine, interactive, res);

        QString text;
        if (!res.ok)
        {
            text = res.note.isEmpty() ? QStringLiteral("не удалось") : res.note;
        }
        else if (interactive)
        {
            text = QStringLiteral("запущен pid=%1 (HIGH). %2").arg(res.pid).arg(res.note);
        }
        else
        {
            text = QStringLiteral("HIGH, код выхода %1").arg(res.exitCode);
            if (!res.note.isEmpty())
                text += QStringLiteral(" — ") + res.note;
            if (!res.output.trimmed().isEmpty())
                text += QLatin1Char('\n') + res.output.trimmed();
        }
        QMetaObject::invokeMethod(self, "finished", Qt::QueuedConnection,
                                  Q_ARG(bool, res.ok), Q_ARG(QString, text));
    }).detach();
}
