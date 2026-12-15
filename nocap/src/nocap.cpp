// nocap.exe - hide any Windows program from screen capture with one flag.
//
//   nocap -- <command line>     launch a program already hidden from capture
//   nocap hide <pid|name>       hide an already running program
//   nocap show <pid|name>       make it capturable again
//   nocap status <pid|name>     report capture affinity of its windows
//   nocap list                  list processes that own visible windows
//
// Windows forbids one process from changing another process's capture
// exclusion (SetWindowDisplayAffinity -> ERROR_ACCESS_DENIED), so the flag is
// applied by a small DLL injected into the target, where it also re-applies
// itself to windows the program creates later.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <string>
#include <vector>
#include <cstdio>

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "shell32.lib")

#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x00000011
#endif

static const wchar_t* kDllX64 = L"nocap_payload_x64.dll";
static const wchar_t* kDllX86 = L"nocap_payload_x86.dll";

// ---------------------------------------------------------------- utilities

static std::wstring ExeDir() {
    wchar_t buf[MAX_PATH * 2];
    DWORD n = GetModuleFileNameW(nullptr, buf, ARRAYSIZE(buf));
    std::wstring p(buf, n);
    size_t s = p.find_last_of(L"\\/");
    return s == std::wstring::npos ? L"." : p.substr(0, s);
}

static std::wstring BaseName(const std::wstring& path) {
    size_t s = path.find_last_of(L"\\/");
    return s == std::wstring::npos ? path : path.substr(s + 1);
}

static const wchar_t* AffinityName(DWORD a) {
    switch (a) {
        case 0x00: return L"WDA_NONE (capturable)";
        case 0x01: return L"WDA_MONITOR (blacked out)";
        case 0x11: return L"WDA_EXCLUDEFROMCAPTURE (hidden)";
        default:   return L"unknown";
    }
}

static bool IsNumeric(const std::wstring& s) {
    if (s.empty()) return false;
    for (wchar_t c : s) if (c < L'0' || c > L'9') return false;
    return true;
}

// Raw text after the first "--" token, preserving the child's own quoting.
static std::wstring RawTailAfterDashDash() {
    std::wstring raw = GetCommandLineW();
    size_t i = 0;
    if (i < raw.size() && raw[i] == L'"') {
        i = raw.find(L'"', i + 1);
        i = (i == std::wstring::npos) ? raw.size() : i + 1;
    } else {
        i = raw.find(L' ');
        i = (i == std::wstring::npos) ? raw.size() : i;
    }
    size_t dash = raw.find(L"--", i);
    if (dash == std::wstring::npos) return L"";
    return raw.substr(dash + 2);
}

// ------------------------------------------------------- process enumeration

struct ProcInfo {
    DWORD pid;
    std::wstring name;
};

static BOOL CALLBACK CollectWindowPids(HWND hwnd, LPARAM lp) {
    auto* out = reinterpret_cast<std::vector<DWORD>*>(lp);
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (!pid || !IsWindowVisible(hwnd)) return TRUE;
    if (GetAncestor(hwnd, GA_ROOT) != hwnd) return TRUE;

    wchar_t cls[64]{};
    GetClassNameW(hwnd, cls, ARRAYSIZE(cls));
    if (!wcscmp(cls, L"Progman") || !wcscmp(cls, L"WorkerW") ||
        !wcscmp(cls, L"Shell_TrayWnd"))
        return TRUE;

    for (DWORD p : *out) if (p == pid) return TRUE;
    out->push_back(pid);
    return TRUE;
}

static std::vector<ProcInfo> ListCandidateProcesses() {
    std::vector<DWORD> windowPids;
    EnumWindows(CollectWindowPids, reinterpret_cast<LPARAM>(&windowPids));

    std::vector<ProcInfo> procs;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return procs;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            for (DWORD p : windowPids) {
                if (p == pe.th32ProcessID) {
                    procs.push_back({pe.th32ProcessID, pe.szExeFile});
                    break;
                }
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return procs;
}

struct Target { DWORD pid; std::wstring name; };

static std::vector<Target> ResolveTargets(const std::wstring& spec) {
    std::vector<Target> out;
    const DWORD self = GetCurrentProcessId();

    if (IsNumeric(spec)) {
        DWORD pid = (DWORD)_wtoi(spec.c_str());
        if (pid && pid != self) out.push_back({pid, L""});
        return out;
    }

    for (const auto& p : ListCandidateProcesses()) {
        if (p.pid == self) continue;
        if (_wcsicmp(p.name.c_str(), spec.c_str()) == 0)
            out.push_back({p.pid, p.name});
    }
    return out;
}

static std::wstring NameOf(DWORD pid) {
    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!proc) return L"?";
    wchar_t path[MAX_PATH * 2]{};
    DWORD n = ARRAYSIZE(path);
    std::wstring name = L"?";
    if (QueryFullProcessImageNameW(proc, 0, path, &n)) name = BaseName(path);
    CloseHandle(proc);
    return name;
}

// --------------------------------------------------------------- injection

static bool IsTarget32Bit(HANDLE proc, bool* is32) {
    using PFN = BOOL(WINAPI*)(HANDLE, USHORT*, USHORT*);
    static PFN p2 = reinterpret_cast<PFN>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsWow64Process2"));
    if (p2) {
        USHORT procMachine = 0, nativeMachine = 0;
        if (p2(proc, &procMachine, &nativeMachine)) {
            *is32 = (procMachine == 0x014c);  // IMAGE_FILE_MACHINE_I386
            return true;
        }
    }
    BOOL wow = FALSE;
    if (!IsWow64Process(proc, &wow)) return false;
    *is32 = wow != FALSE;
    return true;
}

static HMODULE FindRemoteModule(HANDLE proc, const wchar_t* dllName) {
    HMODULE mods[1024];
    DWORD needed = 0;
    if (!EnumProcessModulesEx(proc, mods, sizeof(mods), &needed, LIST_MODULES_ALL))
        return nullptr;

    const DWORD count = needed / sizeof(HMODULE);
    for (DWORD i = 0; i < count; ++i) {
        wchar_t path[MAX_PATH * 2]{};
        if (!GetModuleFileNameExW(proc, mods[i], path, ARRAYSIZE(path))) continue;
        if (_wcsicmp(BaseName(path).c_str(), dllName) == 0) return mods[i];
    }
    return nullptr;
}

// Resolve an export address inside the target, without a local loader.
static FARPROC RemoteExport(HANDLE proc, HMODULE remoteBase, const char* name) {
    BYTE local[4096];
    SIZE_T read = 0;
    if (!ReadProcessMemory(proc, remoteBase, local, sizeof(local), &read) || read < 0x100)
        return nullptr;

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(local);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;

    const DWORD peOff = dos->e_lfanew;
    if (peOff + sizeof(IMAGE_NT_HEADERS64) > read) return nullptr;

    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(local + peOff);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;

    const DWORD expRva =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    const DWORD expSize =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    if (!expRva) return nullptr;

    IMAGE_EXPORT_DIRECTORY exp{};
    if (!ReadProcessMemory(proc, reinterpret_cast<BYTE*>(remoteBase) + expRva,
                           &exp, sizeof(exp), &read))
        return nullptr;

    std::vector<DWORD> names(exp.NumberOfNames), funcs(exp.NumberOfFunctions);
    std::vector<WORD> ords(exp.NumberOfNames);
    if (!names.empty() && !ReadProcessMemory(proc,
            reinterpret_cast<BYTE*>(remoteBase) + exp.AddressOfNames,
            names.data(), names.size() * sizeof(DWORD), &read))
        return nullptr;
    if (!ords.empty() && !ReadProcessMemory(proc,
            reinterpret_cast<BYTE*>(remoteBase) + exp.AddressOfNameOrdinals,
            ords.data(), ords.size() * sizeof(WORD), &read))
        return nullptr;
    if (!funcs.empty() && !ReadProcessMemory(proc,
            reinterpret_cast<BYTE*>(remoteBase) + exp.AddressOfFunctions,
            funcs.data(), funcs.size() * sizeof(DWORD), &read))
        return nullptr;

    for (size_t i = 0; i < names.size(); ++i) {
        char buf[128]{};
        if (!ReadProcessMemory(proc, reinterpret_cast<BYTE*>(remoteBase) + names[i],
                               buf, sizeof(buf) - 1, &read))
            continue;
        if (_stricmp(buf, name) != 0) continue;

        const WORD ord = ords[i];
        if (ord >= funcs.size()) return nullptr;

        const DWORD fnRva = funcs[ord];
        // Forwarder, not real code.
        if (fnRva >= expRva && fnRva < expRva + expSize) return nullptr;

        return reinterpret_cast<FARPROC>(reinterpret_cast<BYTE*>(remoteBase) + fnRva);
    }
    return nullptr;
}

// Load the payload into the target and return its base address there.
static bool InjectPayload(DWORD pid, const std::wstring& dllPath,
                          HMODULE* remoteBase, std::wstring* err) {
    HANDLE proc = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
                              PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION,
                              FALSE, pid);
    if (!proc) {
        const DWORD e = GetLastError();
        *err = (e == ERROR_ACCESS_DENIED)
            ? L"access denied - run nocap elevated to touch this process"
            : L"OpenProcess failed (" + std::to_wstring(e) + L")";
        return false;
    }

    const std::wstring dllName = BaseName(dllPath);
    HMODULE base = FindRemoteModule(proc, dllName.c_str());

    if (!base) {
        const SIZE_T bytes = (dllPath.size() + 1) * sizeof(wchar_t);
        void* mem = VirtualAllocEx(proc, nullptr, bytes, MEM_COMMIT | MEM_RESERVE,
                                   PAGE_READWRITE);
        if (!mem) {
            *err = L"VirtualAllocEx failed (" + std::to_wstring(GetLastError()) + L")";
            CloseHandle(proc);
            return false;
        }

        SIZE_T written = 0;
        if (!WriteProcessMemory(proc, mem, dllPath.c_str(), bytes, &written)) {
            *err = L"WriteProcessMemory failed (" + std::to_wstring(GetLastError()) + L")";
            VirtualFreeEx(proc, mem, 0, MEM_RELEASE);
            CloseHandle(proc);
            return false;
        }

        auto loadLib = reinterpret_cast<LPTHREAD_START_ROUTINE>(
            GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW"));

        HANDLE th = CreateRemoteThread(proc, nullptr, 0, loadLib, mem, 0, nullptr);
        if (!th) {
            *err = L"CreateRemoteThread failed (" + std::to_wstring(GetLastError()) + L")";
            VirtualFreeEx(proc, mem, 0, MEM_RELEASE);
            CloseHandle(proc);
            return false;
        }

        WaitForSingleObject(th, 15000);
        DWORD ret = 0;
        GetExitCodeThread(th, &ret);
        CloseHandle(th);
        VirtualFreeEx(proc, mem, 0, MEM_RELEASE);

        if (!ret) {
            *err = L"LoadLibrary failed inside target (wrong DLL bitness? "
                   L"payload missing next to nocap.exe?)";
            CloseHandle(proc);
            return false;
        }

        base = FindRemoteModule(proc, dllName.c_str());
        if (!base) base = reinterpret_cast<HMODULE>((uintptr_t)ret);
    }

    *remoteBase = base;
    CloseHandle(proc);
    return true;
}

static bool CallRemoteExport(DWORD pid, HMODULE base, const char* exportName,
                             LPVOID arg, std::wstring* err, DWORD* threadRet = nullptr) {
    HANDLE proc = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
                              PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION,
                              FALSE, pid);
    if (!proc) {
        *err = L"OpenProcess failed (" + std::to_wstring(GetLastError()) + L")";
        return false;
    }

    FARPROC fn = RemoteExport(proc, base, exportName);
    if (!fn) {
        *err = L"payload export missing: ";
        *err += std::wstring(exportName, exportName + strlen(exportName));
        CloseHandle(proc);
        return false;
    }

    HANDLE th = CreateRemoteThread(proc, nullptr, 0,
                                   reinterpret_cast<LPTHREAD_START_ROUTINE>(fn),
                                   arg, 0, nullptr);
    if (!th) {
        *err = L"CreateRemoteThread failed (" + std::to_wstring(GetLastError()) + L")";
        CloseHandle(proc);
        return false;
    }

    WaitForSingleObject(th, 8000);
    DWORD code = 0;
    GetExitCodeThread(th, &code);
    if (threadRet) *threadRet = code;
    CloseHandle(th);
    CloseHandle(proc);
    return true;
}

// ------------------------------------------------------------------ actions

static std::wstring PayloadPathFor(DWORD pid) {
    bool is32 = false;
    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (proc) {
        IsTarget32Bit(proc, &is32);
        CloseHandle(proc);
    }
    // On 32-bit Windows only the x86 payload can ever load.
    bool selfIs32 = sizeof(void*) == 4;
    const wchar_t* dll = (selfIs32 || is32) ? kDllX86 : kDllX64;
    return ExeDir() + L"\\" + dll;
}

static int ApplyMode(DWORD pid, bool hide) {
    const std::wstring dll = PayloadPathFor(pid);
    if (GetFileAttributesW(dll.c_str()) == INVALID_FILE_ATTRIBUTES) {
        wprintf(L"  [!] payload not found: %s\n", dll.c_str());
        return 1;
    }

    std::wstring err;
    HMODULE base = nullptr;
    if (!InjectPayload(pid, dll, &base, &err)) {
        wprintf(L"  [!] pid %lu (%s): %s\n", pid, NameOf(pid).c_str(), err.c_str());
        return 1;
    }

    // NocapStart also installs the watcher thread; NocapSetMode only flips
    // the flag, but the payload is already loaded by the time we get here.
    const char* fn = hide ? "NocapStart" : "NocapSetMode";
    if (!CallRemoteExport(pid, base, fn, hide ? (LPVOID)1 : (LPVOID)0, &err)) {
        wprintf(L"  [!] pid %lu (%s): %s\n", pid, NameOf(pid).c_str(), err.c_str());
        return 1;
    }

    wprintf(L"  [+] pid %lu (%s): %s\n", pid, NameOf(pid).c_str(),
            hide ? L"hidden from screen capture" : L"capturable again");
    return 0;
}

static int DiagMode(DWORD pid) {
    const std::wstring dll = PayloadPathFor(pid);
    wprintf(L"  payload path : %s\n", dll.c_str());
    wprintf(L"  exists       : %s\n",
            GetFileAttributesW(dll.c_str()) == INVALID_FILE_ATTRIBUTES ? L"NO" : L"yes");

    std::wstring err;
    HMODULE base = nullptr;
    if (!InjectPayload(pid, dll, &base, &err)) {
        wprintf(L"  inject       : FAILED - %s\n", err.c_str());
        return 1;
    }
    wprintf(L"  inject       : ok, remote base = %p\n", (void*)base);

    DWORD ret = 0;
    if (!CallRemoteExport(pid, base, "NocapPing", (LPVOID)0, &err, &ret)) {
        wprintf(L"  ping         : FAILED - %s\n", err.c_str());
        return 1;
    }
    wprintf(L"  ping         : thread returned 0x%08lX (expect 0x4E4F4341)\n", ret);

    ret = 0;
    if (!CallRemoteExport(pid, base, "NocapStart", (LPVOID)1, &err, &ret)) {
        wprintf(L"  NocapStart   : FAILED - %s\n", err.c_str());
        return 1;
    }
    wprintf(L"  NocapStart   : thread returned %lu\n", ret);

    ret = 0;
    if (!CallRemoteExport(pid, base, "NocapApplyNow", (LPVOID)1, &err, &ret)) {
        wprintf(L"  NocapApplyNow: FAILED - %s\n", err.c_str());
        return 1;
    }
    const DWORD seen = ret & 0xFFFF;
    const DWORD set = (ret >> 16) & 0xFFFF;
    wprintf(L"  NocapApplyNow: windows seen=%lu set=%lu\n", seen, set);

    DWORD after = 0;
    EnumWindows(
        [](HWND h, LPARAM lp) -> BOOL {
            DWORD p = 0;
            GetWindowThreadProcessId(h, &p);
            if (p != *(DWORD*)lp) return TRUE;
            if (GetAncestor(h, GA_ROOT) != h) return TRUE;
            wchar_t cls[128]{};
            GetClassNameW(h, cls, 128);
            DWORD a = 0;
            GetWindowDisplayAffinity(h, &a);
            wprintf(L"    window class=%s affinity=0x%02lX\n", cls, a);
            return TRUE;
        },
        (LPARAM)&pid);
    (void)after;

    return 0;
}

struct AffinityReport { int excluded, monitor, none, failed; };

static BOOL CALLBACK ReportProc(HWND hwnd, LPARAM lp) {
    auto* r = reinterpret_cast<AffinityReport*>(lp);
    auto* target = reinterpret_cast<DWORD*>(
        reinterpret_cast<BYTE*>(lp) + sizeof(AffinityReport));
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != *target) return TRUE;
    if (GetAncestor(hwnd, GA_ROOT) != hwnd) return TRUE;

    // Skip tool/IME/console helper windows: they are not the app's face.
    wchar_t cls[128]{};
    GetClassNameW(hwnd, cls, ARRAYSIZE(cls));
    if (!wcscmp(cls, L"IME") || !wcscmp(cls, L"MSCTFIME UI") ||
        !wcscmp(cls, L"ConsoleWindowClass"))
        return TRUE;

    DWORD a = 0;
    if (!GetWindowDisplayAffinity(hwnd, &a)) { r->failed++; return TRUE; }
    if (a == WDA_EXCLUDEFROMCAPTURE) r->excluded++;
    else if (a == WDA_MONITOR) r->monitor++;
    else r->none++;
    return TRUE;
}

static int ReportStatus(DWORD pid) {
    // Layout: [AffinityReport][DWORD target pid]
    BYTE buf[sizeof(AffinityReport) + sizeof(DWORD)]{};
    auto* rep = reinterpret_cast<AffinityReport*>(buf);
    *reinterpret_cast<DWORD*>(buf + sizeof(AffinityReport)) = pid;

    EnumWindows(ReportProc, reinterpret_cast<LPARAM>(buf));

    const wchar_t* verdict =
        rep->excluded ? L"hidden from capture (WDA_EXCLUDEFROMCAPTURE)"
        : rep->monitor ? L"capture blackout in effect (WDA_MONITOR)"
        : L"CAPTURABLE - no protection";

    wprintf(L"  pid %lu (%s): %s  [hidden=%d monitor=%d none=%d]\n",
            pid, NameOf(pid).c_str(), verdict,
            rep->excluded, rep->monitor, rep->none);
    return (rep->excluded || rep->monitor) ? 0 : 1;
}

static int LaunchHidden(const std::wstring& cmdline) {
    std::wstring cmd = cmdline;
    // Trim leading whitespace left over from "--   prog.exe".
    const size_t first = cmd.find_first_not_of(L" \t");
    if (first == std::wstring::npos) {
        wprintf(L"[!] nothing to run. Usage: nocap -- <program> [args]\n");
        return 2;
    }
    cmd.erase(0, first);

    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};

    if (!CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE,
                        CREATE_SUSPENDED, nullptr, nullptr, &si, &pi)) {
        wprintf(L"[!] CreateProcess failed (%lu)\n", GetLastError());
        return 1;
    }

    // Hide before the program ever paints a frame, so nothing leaks.
    const std::wstring dll = PayloadPathFor(pi.dwProcessId);
    std::wstring err;
    HMODULE base = nullptr;
    bool ok = InjectPayload(pi.dwProcessId, dll, &base, &err);
    if (ok) ok = CallRemoteExport(pi.dwProcessId, base, "NocapStart", (LPVOID)1, &err);
    if (!ok) {
        wprintf(L"[!] could not arm payload: %s\n", err.c_str());
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 1;
    }

    ResumeThread(pi.hThread);
    wprintf(L"[+] launched pid %lu, hidden from screen capture\n", pi.dwProcessId);

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}

// --------------------------------------------------------------------- main

static void Usage() {
    wprintf(LR"(
nocap - hide a program from OBS / Discord / Teams / any screen capture
        with a single flag, on Windows 10 2004+ and Windows 11.

Usage:
  nocap -- <program> [args]   launch a program already hidden
  nocap hide   <pid|name>     hide a running program
  nocap show   <pid|name>     make it capturable again
  nocap status <pid|name>     check whether it is currently hidden
  nocap list                  list processes that own visible windows

Examples:
  nocap -- notepad.exe
  nocap -- "C:\Program Files\Telegram Desktop\Telegram.exe"
  nocap hide telegram
  nocap status telegram
  nocap show telegram

Notes:
  * "name" is the image name, e.g. telegram, chrome, Discord.
  * Same-name processes are all matched; use a pid to be exact.
  * Hiding a process you do not own needs an elevated prompt.
  * On builds without WDA_EXCLUDEFROMCAPTURE the window is blacked out
    (WDA_MONITOR) instead of disappearing.
)");
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) { Usage(); return 2; }

    const std::wstring cmd = argv[1];

    if (cmd == L"--" || cmd == L"-") {
        return LaunchHidden(RawTailAfterDashDash());
    }

    if (cmd == L"list" || cmd == L"ls") {
        const auto procs = ListCandidateProcesses();
        wprintf(L"  %-8s %s\n", L"PID", L"NAME");
        for (const auto& p : procs) {
            wprintf(L"  %-8lu %s\n", p.pid, p.name.c_str());
        }
        return 0;
    }

    if (cmd == L"hide" || cmd == L"show" || cmd == L"status") {
        if (argc < 3) {
            wprintf(L"[!] %s needs a pid or process name\n", cmd.c_str());
            return 2;
        }

        const std::wstring spec = argv[2];
        auto targets = ResolveTargets(spec);
        if (targets.empty()) {
            wprintf(L"[!] no running process matches '%s'\n", spec.c_str());
            return 1;
        }

        int rc = 0;
        if (cmd == L"status") {
            for (const auto& t : targets) if (ReportStatus(t.pid)) rc = 1;
            return rc;
        }

        const bool hide = (cmd == L"hide");
        for (const auto& t : targets) if (ApplyMode(t.pid, hide)) rc = 1;

        if (!rc) {
            // Give the watcher a moment, then confirm from the outside.
            Sleep(350);
            for (const auto& t : targets) ReportStatus(t.pid);
        }
        return rc;
    }

    if (cmd == L"diag" && argc >= 3) {
        const std::wstring spec = argv[2];
        auto targets = ResolveTargets(spec);
        if (targets.empty()) { wprintf(L"[!] no process matches '%s'\n", spec.c_str()); return 1; }
        for (const auto& t : targets) DiagMode(t.pid);
        return 0;
    }

    if (cmd == L"help" || cmd == L"-h" || cmd == L"/?") {
        Usage();
        return 0;
    }

    wprintf(L"[!] unknown command '%s'\n", cmd.c_str());
    Usage();
    return 2;
}
