#include "sysinfo.h"

#include <windows.h>
#include <sddl.h>
#include <winnt.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <cstdio>
#include <vector>

#pragma comment(lib, "advapi32.lib")

namespace {

struct GroupRow
{
    QString name;
    QString sid;
    QString type;
    QString attr;
};

QString sidsToString(DWORD n)
{
    switch (n)
    {
    case 0x00000007: return QStringLiteral("Наследуется (allowed)");
    case 0x00000001: return QStringLiteral("По умолчанию (enabled)");
    case 0x00000004: return QStringLiteral("Используется только для запрета (deny only)");
    case 0x00000002: return QStringLiteral("Принудительно (mandatory)");
    case 0x00000008: return QStringLiteral("Пользователь может лишиться (owner)");
    default: return QString::number(n, 16);
    }
}

QString sidFromPSID(PSID sid)
{
    LPWSTR str = nullptr;
    if (ConvertSidToStringSidW(sid, &str) && str)
    {
        QString s = QString::fromWCharArray(str);
        LocalFree(str);
        return s;
    }
    return QStringLiteral("?");
}

QString userAndDomain()
{
    wchar_t user[64] = L"";
    DWORD u = 64;
    if (GetUserNameW(user, &u))
        return QString::fromWCharArray(user);
    return QStringLiteral("?");
}

QString osName()
{
    typedef LONG(WINAPI * RtlGetVersion)(PRTL_OSVERSIONINFOW);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    RTL_OSVERSIONINFOW vi{};
    vi.dwOSVersionInfoSize = sizeof(vi);
    if (nt)
    {
        RtlGetVersion fn = (RtlGetVersion)GetProcAddress(nt, "RtlGetVersion");
        if (fn && fn(&vi) == 0)
            return QString("Windows %1.%2.%3").arg(vi.dwMajorVersion).arg(vi.dwMinorVersion).arg(vi.dwBuildNumber);
    }
    return QStringLiteral("?");
}

bool adminToken()
{
    HANDLE h = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &h)) return false;
    DWORD size = 0;
    GetTokenInformation(h, TokenGroups, nullptr, 0, &size);
    std::vector<BYTE> buf(size);
    TOKEN_GROUPS *tg = (TOKEN_GROUPS *)buf.data();
    if (!GetTokenInformation(h, TokenGroups, tg, size, &size)) { CloseHandle(h); return false; }
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID admins = nullptr;
    bool enabled = false;
    if (AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0,0,0,0,0,0, &admins))
    {
        for (DWORD i = 0; i < tg->GroupCount; ++i)
        {
            if (EqualSid(tg->Groups[i].Sid, admins))
            {
                enabled = (tg->Groups[i].Attributes & SE_GROUP_ENABLED) != 0;
                break;
            }
        }
        FreeSid(admins);
    }
    CloseHandle(h);
    return enabled;
}

QString integrity()
{
    HANDLE h = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &h)) return QStringLiteral("?");
    DWORD size = 0;
    GetTokenInformation(h, TokenIntegrityLevel, nullptr, 0, &size);
    std::vector<BYTE> buf(size);
    TOKEN_MANDATORY_LABEL *ml = (TOKEN_MANDATORY_LABEL *)buf.data();
    if (!GetTokenInformation(h, TokenIntegrityLevel, ml, size, &size)) { CloseHandle(h); return QStringLiteral("?"); }
    DWORD ils = *GetSidSubAuthority(ml->Label.Sid, 0);
    CloseHandle(h);
    switch (ils)
    {
    case 0x1000: return QStringLiteral("Untrusted");
    case 0x2000: return QStringLiteral("Low");
    case 0x3000: return QStringLiteral("Medium");
    case 0x4000: return QStringLiteral("High");
    case 0x5000: return QStringLiteral("System");
    default: return QString("Level %1").arg(ils, 0, 16);
    }
}

QString uacSettings()
{
    DWORD enabled = 0, sz = sizeof(enabled);
    QString out;
    HKEY k;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
                      0, KEY_READ, &k) == ERROR_SUCCESS)
    {
        if (RegQueryValueExW(k, L"EnableLUA", nullptr, nullptr, (LPBYTE)&enabled, &sz) == ERROR_SUCCESS)
            out += QString("EnableLUA=%1\n").arg(enabled);
        RegCloseKey(k);
    }
    return out.trimmed();
}

} // namespace

namespace SysInfo {

QString buildReport()
{
    QString r;
    r += "=== Токен / Пользователь ===\n";
    r += "Пользователь: " + userAndDomain() + "\n";
    r += "Админ-группа (enabled): " + QString(adminToken() ? QStringLiteral("ДА") : QStringLiteral("НЕТ")) + "\n";
    r += "Integrity: " + integrity() + "\n";
    r += "OS: " + osName() + "\n";
    r += "UAC: " + uacSettings() + "\n";

    r += "\n=== Группы токена ===\n";
    HANDLE h = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &h))
    {
        DWORD size = 0;
        GetTokenInformation(h, TokenGroups, nullptr, 0, &size);
        std::vector<BYTE> buf(size);
        TOKEN_GROUPS *tg = (TOKEN_GROUPS *)buf.data();
        if (GetTokenInformation(h, TokenGroups, tg, size, &size))
        {
            for (DWORD i = 0; i < tg->GroupCount; ++i)
            {
                QString sid = sidFromPSID(tg->Groups[i].Sid);
                QString name;
                wchar_t nm[256] = L"", dm[256] = L"";
                DWORD nn = 256, dn = 256;
                SID_NAME_USE use;
                if (LookupAccountSidW(nullptr, tg->Groups[i].Sid, nm, &nn, dm, &dn, &use))
                {
                    if (dm[0]) name = QString("%1\\%2").arg(QString::fromWCharArray(dm)).arg(QString::fromWCharArray(nm));
                    else name = QString::fromWCharArray(nm);
                }
                else name = sid;
                r += QString("  %1  [%2]  %3\n")
                         .arg(name, -45)
                         .arg(sidsToString(tg->Groups[i].Attributes), -18)
                         .arg(sid);
            }
        }
        CloseHandle(h);
    }

    r += "\n=== Привилегии ===\n";
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &h))
    {
        DWORD size = 0;
        GetTokenInformation(h, TokenPrivileges, nullptr, 0, &size);
        std::vector<BYTE> buf(size);
        TOKEN_PRIVILEGES *tp = (TOKEN_PRIVILEGES *)buf.data();
        if (GetTokenInformation(h, TokenPrivileges, tp, size, &size))
        {
            for (DWORD i = 0; i < tp->PrivilegeCount; ++i)
            {
                wchar_t nm[128] = L"";
                DWORD nn = 128;
                if (LookupPrivilegeNameW(nullptr, &tp->Privileges[i].Luid, nm, &nn))
                {
                    bool en = (tp->Privileges[i].Attributes & SE_PRIVILEGE_ENABLED) != 0;
                    r += QString("  %1  [%2]\n").arg(nm, -40).arg(en ? QStringLiteral("enabled") : QStringLiteral("disabled"));
                }
            }
        }
        CloseHandle(h);
    }
    return r;
}

bool isElevated() { return adminToken(); }

QString integrityLevel() { return integrity(); }

} // namespace SysInfo