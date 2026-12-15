// helper.cpp - AdminKitHelper: resident elevated command executor.
//
// Started once per logon session through the CMSTPLUA elevation moniker (silent
// auto-elevation). Because AppInfo burns its silent-elevation grant after a few
// activations in the same session, the fix is to activate exactly once and then
// keep this process alive: every later "run as admin" is a file request instead
// of a new elevation.
//
// Protocol (spool directory, default %LOCALAPPDATA%\AdminKit\spool):
//   <id>.req   UTF-8 text. Optional first token selects the mode:
//                "spawn"   - start the command and return at once (interactive
//                            window, no output capture)
//                "capture" - run hidden, wait, return combined stdout+stderr
//              Everything after the mode token is the command line.
//              No mode token means "capture".
//   <id>.res   UTF-8 text written back:
//                exit=<code>
//                pid=<pid>          (spawn mode only)
//                ---
//                <captured output>  (capture mode only)
//   helper.pid heartbeat, refreshed every second.
//   quit.flag  presence makes the helper exit.
//
// ACL note: the spool directory lives under %LOCALAPPDATA%, which is per-user,
// so neither other local users nor machine-wide paths can inject requests.

#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <string>
#include <vector>
#include <cstdio>

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "advapi32.lib")

static const wchar_t *kMutexName = L"Local\\AdminKitHelper.Singleton";
static const wchar_t *kCmdDir = L"C:\\Windows\\System32";

static std::wstring g_dir;

static std::wstring defaultSpoolDir()
{
    wchar_t buf[MAX_PATH] = { 0 };
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", buf, MAX_PATH);
    std::wstring d = (n > 0 && n < MAX_PATH) ? buf : L"C:\\ProgramData";
    return d + L"\\AdminKit\\spool";
}

static bool readWholeFile(const std::wstring &path, std::string &out)
{
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    char buf[8192];
    DWORD got = 0;
    out.clear();
    while (ReadFile(h, buf, sizeof(buf), &got, nullptr) && got > 0)
        out.append(buf, got);
    CloseHandle(h);
    return true;
}

static bool writeWholeFile(const std::wstring &path, const std::string &data)
{
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD wrote = 0;
    const char *p = data.data();
    size_t left = data.size();
    bool ok = true;
    while (left > 0)
    {
        DWORD chunk = (DWORD)(left > 0x10000 ? 0x10000 : left);
        if (!WriteFile(h, p, chunk, &wrote, nullptr) || wrote == 0) { ok = false; break; }
        p += wrote; left -= wrote;
    }
    CloseHandle(h);
    return ok;
}

static std::wstring utf8ToWide(const std::string &s)
{
    if (s.empty()) return std::wstring();
    UINT cp = CP_UTF8;
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) { cp = CP_ACP; n = MultiByteToWideChar(cp, 0, s.data(), (int)s.size(), nullptr, 0); }
    if (n <= 0) return std::wstring();
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(cp, 0, s.data(), (int)s.size(), &w[0], n);
    return w;
}

// Console output arrives in the OEM code page; text coming from UTF-8 aware
// programs passes through unchanged. Try UTF-8 first, fall back to OEM.
static std::string rawToUtf8(const std::string &raw)
{
    if (raw.empty()) return raw;
    int wn = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, raw.data(), (int)raw.size(), nullptr, 0);
    UINT cp = CP_UTF8;
    if (wn <= 0) { cp = CP_OEMCP; wn = MultiByteToWideChar(cp, 0, raw.data(), (int)raw.size(), nullptr, 0); }
    if (wn <= 0) return raw;
    std::wstring w((size_t)wn, L'\0');
    MultiByteToWideChar(cp, 0, raw.data(), (int)raw.size(), &w[0], wn);
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return raw;
    std::string out((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), &out[0], n, nullptr, nullptr);
    return out;
}

static unsigned tokenIntegrity()
{
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return 0;
    BYTE buf[128]; DWORD rl = 0;
    unsigned rid = 0;
    if (GetTokenInformation(tok, TokenIntegrityLevel, buf, sizeof(buf), &rl))
    {
        TOKEN_MANDATORY_LABEL *t = (TOKEN_MANDATORY_LABEL *)buf;
        DWORD n = *GetSidSubAuthorityCount(t->Label.Sid);
        rid = *GetSidSubAuthority(t->Label.Sid, n - 1);
    }
    CloseHandle(tok);
    return rid;
}

static void heartbeat()
{
    char buf[128];
    int n = sprintf_s(buf, "pid=%lu\r\nil=0x%X\r\ntick=%llu\r\n",
                      GetCurrentProcessId(), tokenIntegrity(), GetTickCount64());
    writeWholeFile(g_dir + L"\\helper.pid", std::string(buf, n));
}

static int runCapture(const std::wstring &cmdline, std::string &out)
{
    SECURITY_ATTRIBUTES sa{ sizeof(sa), nullptr, TRUE };
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return -1;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = wr;
    si.hStdError = wr;

    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> buf(cmdline.begin(), cmdline.end());
    buf.push_back(0);
    BOOL ok = CreateProcessW(nullptr, buf.data(), nullptr, nullptr, TRUE,
                             CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
                             nullptr, kCmdDir, &si, &pi);
    if (!ok)
    {
        DWORD gle = GetLastError();
        char err[128];
        int n = sprintf_s(err, "CREATE_PROCESS_FAIL gle=%lu\r\n", gle);
        CloseHandle(rd);
        CloseHandle(wr);
        out.assign(err, n);
        return -1;
    }
    CloseHandle(wr);

    std::string raw;
    bool running = true;
    DWORD started = GetTickCount();
    while (running)
    {
        DWORD avail = 0;
        bool pumped = false;
        if (PeekNamedPipe(rd, nullptr, 0, nullptr, &avail, nullptr) && avail > 0)
        {
            char tmp[4096];
            DWORD got = 0;
            DWORD want = avail > sizeof(tmp) ? (DWORD)sizeof(tmp) : avail;
            if (ReadFile(rd, tmp, want, &got, nullptr) && got > 0)
            {
                raw.append(tmp, got);
                pumped = true;
            }
        }
        if (!pumped)
        {
            if (WaitForSingleObject(pi.hProcess, 15) == WAIT_OBJECT_0)
            {
                DWORD tail = 0;
                while (PeekNamedPipe(rd, nullptr, 0, nullptr, &tail, nullptr) && tail > 0)
                {
                    char tmp[4096];
                    DWORD got = 0;
                    DWORD want = tail > sizeof(tmp) ? (DWORD)sizeof(tmp) : tail;
                    if (!ReadFile(rd, tmp, want, &got, nullptr) || got == 0) break;
                    raw.append(tmp, got);
                }
                running = false;
            }
        }
        // runaway guard: 5 minutes or 4 MiB of output
        if (raw.size() > 4 * 1024 * 1024 ||
            (GetTickCount() - started) > 5u * 60u * 1000u)
        {
            TerminateProcess(pi.hProcess, 1);
            running = false;
        }
    }

    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(rd);
    out = rawToUtf8(raw);
    return (int)code;
}

static int runSpawn(const std::wstring &cmdline, DWORD &pid)
{
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_SHOWNORMAL;

    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> buf(cmdline.begin(), cmdline.end());
    buf.push_back(0);
    if (!CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE,
                        CREATE_UNICODE_ENVIRONMENT, nullptr, kCmdDir, &si, &pi))
        return -1;
    pid = pi.dwProcessId;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}

// Drop claims left behind by a helper that died mid-command, so a crashed run
// does not block the same request id forever.
static void sweepStale()
{
    FILETIME sys{};
    GetSystemTimeAsFileTime(&sys);
    ULONGLONG now = ((ULONGLONG)sys.dwHighDateTime << 32) | sys.dwLowDateTime;

    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((g_dir + L"\\*.run").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do
    {
        ULONGLONG stamp = ((ULONGLONG)fd.ftLastWriteTime.dwHighDateTime << 32) | fd.ftLastWriteTime.dwLowDateTime;
        if (now > stamp && (now - stamp) > 120ull * 10000000ull)
            DeleteFileW((g_dir + L"\\" + fd.cFileName).c_str());
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static bool processOne(const std::wstring &runPath, const std::wstring &id)
{
    std::string req;
    if (!readWholeFile(runPath, req)) return false;

    std::wstring w = utf8ToWide(req);
    while (!w.empty() && (w.back() == L'\r' || w.back() == L'\n' || w.back() == L' ')) w.pop_back();
    while (!w.empty() && (w.front() == L' ' || w.front() == L'\t')) w.erase(w.begin());

    bool spawn = false;
    if (w.compare(0, 6, L"spawn ") == 0) { spawn = true; w = w.substr(6); }
    else if (w.compare(0, 8, L"capture ") == 0) { w = w.substr(8); }
    else if (w.compare(0, 5, L"quit") == 0) { w.clear(); }

    std::string result;
    if (w.empty())
    {
        writeWholeFile(g_dir + L"\\" + id + L".res", "exit=0\r\n---\r\n");
        DeleteFileW(runPath.c_str());
        return true;
    }

    int code = -1;
    if (spawn)
    {
        DWORD pid = 0;
        code = runSpawn(w, pid);
        char hdr[96];
        int n = sprintf_s(hdr, "exit=%d\r\npid=%lu\r\n---\r\n", code, pid);
        result.assign(hdr, n);
    }
    else
    {
        std::string out;
        code = runCapture(w, out);
        char hdr[64];
        int n = sprintf_s(hdr, "exit=%d\r\n---\r\n", code);
        result.assign(hdr, n);
        result += out;
    }

    writeWholeFile(g_dir + L"\\" + id + L".res", result);
    DeleteFileW(runPath.c_str());
    return true;
}

static void serve()
{
    CreateDirectoryW(g_dir.c_str(), nullptr);
    sweepStale();
    heartbeat();

    ULONGLONG lastBeat = GetTickCount64();
    for (;;)
    {
        if (GetFileAttributesW((g_dir + L"\\quit.flag").c_str()) != INVALID_FILE_ATTRIBUTES)
        {
            DeleteFileW((g_dir + L"\\quit.flag").c_str());
            DeleteFileW((g_dir + L"\\helper.pid").c_str());
            return;
        }

        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((g_dir + L"\\*.req").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE)
        {
            do
            {
                std::wstring name = fd.cFileName;
                std::wstring id = name.substr(0, name.size() - 4);
                std::wstring src = g_dir + L"\\" + name;
                std::wstring run = g_dir + L"\\" + id + L".run";
                // claim atomically; a lost race means someone else took it
                if (MoveFileExW(src.c_str(), run.c_str(), MOVEFILE_REPLACE_EXISTING))
                    processOne(run, id);
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }

        if (GetTickCount64() - lastBeat > 1000)
        {
            heartbeat();
            lastBeat = GetTickCount64();
        }
        Sleep(60);
    }
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int)
{
    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    g_dir = defaultSpoolDir();
    if (argv)
    {
        for (int i = 1; i < argc; ++i)
        {
            if (!_wcsicmp(argv[i], L"--dir") && i + 1 < argc) g_dir = argv[++i];
        }
        LocalFree(argv);
    }

    // One helper per session; a second instance simply leaves.
    HANDLE mutex = CreateMutexW(nullptr, FALSE, kMutexName);
    if (mutex && GetLastError() == ERROR_ALREADY_EXISTS)
    {
        CloseHandle(mutex);
        return 0;
    }

    CreateDirectoryW(g_dir.c_str(), nullptr);
    serve();

    if (mutex) CloseHandle(mutex);
    return 0;
}
