// uacme_probe.cpp
// Probes, on THIS machine, which known UAC-bypass primitives are actually usable.
// Does NOT perform elevation. Reports facts only.
//
// Build: cl /nologo /std:c++20 /EHsc /O2 /MT /DUNICODE /D_UNICODE uacme_probe.cpp /Fe:uacme_probe.exe /link /SUBSYSTEM:CONSOLE ole32.lib shell32.lib advapi32.lib
//
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <objbase.h>
#include <string>
#include <cstdio>
#include <vector>

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "advapi32.lib")

static void W(const wchar_t* f, ...) { va_list a; va_start(a, f); vwprintf(f, a); va_end(a); }

static bool FileExists(const wchar_t* p)
{
    DWORD a = GetFileAttributesW(p);
    return a != INVALID_FILE_ATTRIBUTES;
}

// can a non-elevated medium process write into this directory?
static bool DirWritable(const wchar_t* p)
{
    wchar_t t[MAX_PATH];
    swprintf_s(t, L"%s\\~wt%08X.tmp", p, GetCurrentProcessId());
    HANDLE h = CreateFileW(t, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    CloseHandle(h);
    return true;
}

// does a binary's embedded manifest carry autoElevate=true?
static bool HasAutoElevate(const wchar_t* path, std::wstring* level = nullptr)
{
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    DWORD sz = GetFileSize(f, nullptr);
    if (sz == INVALID_FILE_SIZE || sz > 8u * 1024 * 1024) { CloseHandle(f); return false; }
    std::vector<char> buf(sz);
    DWORD got = 0;
    ReadFile(f, buf.data(), sz, &got, nullptr);
    CloseHandle(f);
    std::string s(buf.data(), got);
    if (level)
    {
        size_t i = s.find("level=\"");
        if (i != std::string::npos)
        {
            i += 7;
            size_t e = s.find('"', i);
            if (e != std::string::npos)
                *level = std::wstring(s.begin() + i, s.begin() + e);
        }
    }
    // autoElevate appears as <autoElevate>true</autoElevate>
    size_t a = s.find("<autoElevate>");
    if (a == std::string::npos) return false;
    a += 13;
    return s.compare(a, 4, "true") == 0;
}

// can we resolve a COM object via the elevation moniker?
static bool ComElevatable(const wchar_t* clsid)
{
    wchar_t mon[256];
    swprintf_s(mon, L"Elevation:Administrator!new:%s", clsid);
    BIND_OPTS3 bo{};
    bo.cbStruct = sizeof(bo);
    bo.dwClassContext = CLSCTX_LOCAL_SERVER;
    IUnknown* p = nullptr;
    HRESULT hr = CoGetObject(mon, &bo, __uuidof(IUnknown), reinterpret_cast<void**>(&p));
    if (p) p->Release();
    return SUCCEEDED(hr);
}

struct ComTarget { const wchar_t* name; const wchar_t* clsid; const wchar_t* note; };

int wmain()
{
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    W(L"=======================================================================\n");
    W(L" UAC bypass primitive probe - Windows 11 23H2 build 22631\n");
    W(L"=======================================================================\n\n");

    HANDLE tok = nullptr;
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok);
    TOKEN_ELEVATION el{};
    DWORD s = sizeof(el);
    GetTokenInformation(tok, TokenElevation, &el, s, &s);
    DWORD et = 0; s = sizeof(et);
    GetTokenInformation(tok, TokenElevationType, &et, s, &s);
    CloseHandle(tok);
    W(L"[env] elevated=%d  elevationType=%lu (3 = split/filtered admin)\n\n",
      el.TokenIsElevated, et);

    // ---------------------------------------------------------------------
    W(L"--- [1] elevated COM objects (ICMLuaUtil family) ---\n");
    ComTarget coms[] = {
        { L"CMSTPLUA (ICMLuaUtil, m41)", L"{3E5FC7F9-9A51-4513-AE6B-7B0FB700BC0A}", L"RAS VPN client" },
        { L"FwCplLua (m42/66)",          L"{752438CB-E941-433F-BCB4-8B05244611EC}", L"Firewall CPL" },
        { L"IColorDataProxy (m43)",      L"{D3A795AD-1B1A-4C5A-8E31-3A2D5C9E3D48}", L"ColorUI" },
        { L"IARPUninstallStringLauncher",L"{FCC74B77-EC3E-4DD8-A80B-008A702075A9}", L"ARP" },
        { L"IFwCplLua IID {F7898AF5}",   L"{F7898AF5-CAC4-4631-A2DA-E06D977524E7}", L"Firewall" },
    };
    for (auto& c : coms)
    {
        HKEY hk = nullptr;
        wchar_t sub[128];
        swprintf_s(sub, L"Software\\Classes\\CLSID\\%s", c.clsid);
        bool reg = RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ, &hk) == ERROR_SUCCESS;
        if (reg) RegCloseKey(hk);
        W(L"  %-32ls %-8ls registered=%-3ls", c.name, c.clsid, reg ? L"yes" : L"NO");
        if (reg) W(L" elevatable=%ls", ComElevatable(c.clsid) ? L"YES" : L"no");
        else     W(L" (needs %ls component)", c.note);
        W(L"\n");
    }

    // ---------------------------------------------------------------------
    W(L"\n--- [2] shell-API auto-elevate launchers (registry hijack targets) ---\n");
    struct T { const wchar_t* path; const wchar_t* method; } targets[] = {
        { L"C:\\Windows\\System32\\fodhelper.exe",          L"m33/m67 ms-settings" },
        { L"C:\\Windows\\System32\\computerdefaults.exe",   L"m62 ms-settings" },
        { L"C:\\Windows\\System32\\WSReset.exe",            L"m68 ms-store" },
        { L"C:\\Windows\\System32\\sdclt.exe",              L"m53 Folder\\shell" },
        { L"C:\\Windows\\System32\\slui.exe",               L"m45/m61" },
        { L"C:\\Windows\\System32\\changepk.exe",           L"m61" },
        { L"C:\\Windows\\System32\\mmc.exe",                L"m38/m39/m77" },
        { L"C:\\Windows\\System32\\pkgmgr.exe",             L"m23 DismCore" },
        { L"C:\\Windows\\System32\\dccw.exe",               L"m37/m43" },
        { L"C:\\Windows\\System32\\iscsicpl.exe",           L"m76 iscsiexe" },
        { L"C:\\Windows\\System32\\SystemSettingsAdminFlows.exe", L"m82 UICleanmgr" },
        { L"C:\\Program Files\\Common Files\\microsoft shared\\ink\\TabTip.exe", L"m84" },
        { L"C:\\Windows\\System32\\Narrator.exe",           L"m85" },
        { L"C:\\Windows\\System32\\osk.exe",                L"m85" },
    };
    for (auto& t : targets)
    {
        if (!FileExists(t.path)) { W(L"  %-52ls MISSING (%ls)\n", t.path, t.method); continue; }
        std::wstring lvl;
        bool ae = HasAutoElevate(t.path, &lvl);
        W(L"  %-52ls level=%-20ls autoElevate=%ls\n",
          t.path + 19, lvl.c_str(), ae ? L"TRUE" : L"no");
    }

    // ---------------------------------------------------------------------
    W(L"\n--- [3] writable drop locations required by DLL-hijack methods ---\n");
    struct D { const wchar_t* dir; const wchar_t* method; } dirs[] = {
        { L"C:\\Windows\\System32",                              L"m23/m76 need System32 write" },
        { L"C:\\Windows\\System32\\Dism",                        L"m23 DismCore.dll" },
        { L"C:\\Windows\\System32\\Dism\\en-US",                 L"m23 MUI" },
        { L"C:\\Program Files\\Common Files\\microsoft shared\\ink", L"m84 TabTip" },
        { L"C:\\Windows\\System32\\spool\\drivers\\color",       L"color profile hijack" },
        { L"C:\\ProgramData",                                    L"generic stage" },
        { L"C:\\Users\\Public",                                  L"generic stage" },
    };
    for (auto& d : dirs)
        W(L"  %-62ls writable=%-3ls  (%ls)\n", d.dir,
          DirWritable(d.dir) ? L"YES" : L"no", d.method);

    // ---------------------------------------------------------------------
    W(L"\n--- [4] token privileges (determines token-duplication viability) ---\n");
    struct P { const wchar_t* n; const wchar_t* why; } privs[] = {
        { L"SeImpersonatePrivilege",     L"CreateProcessWithTokenW / m35" },
        { L"SeAssignPrimaryTokenPrivilege", L"CreateProcessAsUser / m35" },
        { L"SeDebugPrivilege",           L"m59 DebugObject" },
        { L"SeTakeOwnershipPrivilege",   L"file ownership" },
        { L"SeRestorePrivilege",         L"arbitrary write" },
    };
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok);
    DWORD len = 0;
    GetTokenInformation(tok, TokenPrivileges, nullptr, 0, &len);
    std::vector<BYTE> pb(len);
    GetTokenInformation(tok, TokenPrivileges, pb.data(), len, &len);
    auto* tp = reinterpret_cast<TOKEN_PRIVILEGES*>(pb.data());
    for (auto& p : privs)
    {
        LUID luid{};
        bool held = false;
        if (LookupPrivilegeValueW(nullptr, p.n, &luid))
            for (DWORD i = 0; i < tp->PrivilegeCount; ++i)
                if (tp->Privileges[i].Luid.LowPart == luid.LowPart &&
                    tp->Privileges[i].Luid.HighPart == luid.HighPart) { held = true; break; }
        W(L"  %-34ls %-8ls %ls\n", p.n, held ? L"HELD" : L"absent", p.why);
    }
    CloseHandle(tok);

    // ---------------------------------------------------------------------
    W(L"\n--- [5] linked-token availability (the 'no prompt' shortcut) ---\n");
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok);
    TOKEN_LINKED_TOKEN ltk{};
    DWORD rl = 0;
    BOOL haveLinked = GetTokenInformation(tok, TokenLinkedToken, &ltk, sizeof(ltk), &rl);
    W(L"  TokenLinkedToken query: %ls\n", haveLinked ? L"OK - full token accessible" : L"FAILED");
    if (haveLinked)
    {
        TOKEN_ELEVATION le{};
        DWORD ls = sizeof(le);
        GetTokenInformation(ltk.LinkedToken, TokenElevation, &le, ls, &ls);
        W(L"  linked token is elevated: %d\n", le.TokenIsElevated);
        CloseHandle(ltk.LinkedToken);
    }
    CloseHandle(tok);

    // ---------------------------------------------------------------------
    W(L"\n--- [6] UAC configuration ---\n");
    HKEY pk = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
        0, KEY_READ, &pk) == ERROR_SUCCESS)
    {
        auto rd = [&](const wchar_t* n) -> DWORD {
            DWORD v = 0, sz2 = sizeof(v);
            if (RegQueryValueExW(pk, n, nullptr, nullptr,
                reinterpret_cast<LPBYTE>(&v), &sz2) != ERROR_SUCCESS) return 0xFFFFFFFF;
            return v;
        };
        W(L"  EnableLUA                  = %lu\n", rd(L"EnableLUA"));
        W(L"  ConsentPromptBehaviorAdmin = %lu  (0=elevate w/o prompt 5=default)\n", rd(L"ConsentPromptBehaviorAdmin"));
        W(L"  PromptOnSecureDesktop      = %lu\n", rd(L"PromptOnSecureDesktop"));
        W(L"  FilterAdministratorToken   = %lu  (1 = builtin admin filtered)\n", rd(L"FilterAdministratorToken"));
        W(L"  EnableInstallerDetection   = %lu\n", rd(L"EnableInstallerDetection"));
        RegCloseKey(pk);
    }

    W(L"\n--- [7] Administrator Protection (25H2 feature) ---\n");
    pk = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
        0, KEY_READ, &pk) == ERROR_SUCCESS)
    {
        DWORD v = 0, sz3 = sizeof(v);
        bool has = RegQueryValueExW(pk, L"EnableAdminProtection", nullptr, nullptr,
                    reinterpret_cast<LPBYTE>(&v), &sz3) == ERROR_SUCCESS;
        W(L"  EnableAdminProtection = %ls\n", has ? (v ? L"1 (ENABLED)" : L"0 (disabled)") : L"not present (UAC mode)");
        RegCloseKey(pk);
    }

    CoUninitialize();
    W(L"\n=======================================================================\n");
    return 0;
}
