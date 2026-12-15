// nocap payload DLL.
//
// Loaded *inside* the target process, because Windows only allows a process to
// change display affinity of its own windows (SetWindowDisplayAffinity fails
// with ERROR_ACCESS_DENIED across processes).
//
// Exports are designed to be used directly as CreateRemoteThread start
// routines: WINAPI, single LPVOID argument, return DWORD.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#ifndef WDA_NONE
#define WDA_NONE 0x00000000
#endif
#ifndef WDA_MONITOR
#define WDA_MONITOR 0x00000001
#endif
#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x00000011
#endif

// 1 = hidden from capture, 0 = normal.
static volatile LONG g_mode = 1;
static volatile LONG g_started = 0;
// Affinity value actually in use; WDA_MONITOR on builds that lack
// WDA_EXCLUDEFROMCAPTURE (pre Windows 10 2004).
static volatile LONG g_affinity = (LONG)WDA_EXCLUDEFROMCAPTURE;
static volatile LONG g_fallback_done = 0;
static DWORD g_pid = 0;
static volatile LONG g_seen = 0;
static volatile LONG g_set = 0;
static volatile LONG g_lastError = 0;

static BOOL CALLBACK ApplyProc(HWND hwnd, LPARAM) {
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != g_pid) return TRUE;

    // Display affinity is a top-level-window property.
    if (GetAncestor(hwnd, GA_ROOT) != hwnd) return TRUE;

    InterlockedIncrement(&g_seen);

    const LONG mode = InterlockedCompareExchange(&g_mode, 0, 0);
    DWORD want = mode ? (DWORD)InterlockedCompareExchange(&g_affinity, 0, 0) : WDA_NONE;

    DWORD current = 0;
    if (!GetWindowDisplayAffinity(hwnd, &current) || current != want) {
        SetLastError(0);
        if (SetWindowDisplayAffinity(hwnd, want)) {
            InterlockedIncrement(&g_set);
        } else {
            const DWORD err = GetLastError();
            InterlockedExchange(&g_lastError, (LONG)err);
            // WDA_EXCLUDEFROMCAPTURE unsupported on this build -> use WDA_MONITOR
            // (window turns black instead of disappearing) and remember it.
            if (mode && err == ERROR_INVALID_PARAMETER &&
                InterlockedExchange(&g_fallback_done, 1) == 0) {
                InterlockedExchange(&g_affinity, (LONG)WDA_MONITOR);
                if (SetWindowDisplayAffinity(hwnd, WDA_MONITOR)) InterlockedIncrement(&g_set);
            }
        }
    }
    return TRUE;
}

static DWORD WINAPI Worker(LPVOID) {
    g_pid = GetCurrentProcessId();
    for (;;) {
        // Always enumerate: clearing the flag on "show" needs the same pass
        // that setting it needs on "hide". ApplyProc handles both directions.
        EnumWindows(ApplyProc, 0);
        // 80 ms: new windows are hidden before a viewer can pick them up,
        // while the enumeration cost stays negligible.
        Sleep(80);
    }
    return 0;
}

static void EnsureWorker() {
    if (InterlockedExchange(&g_started, 1) == 0) {
        HANDLE t = CreateThread(nullptr, 0, Worker, nullptr, 0, nullptr);
        if (t) CloseHandle(t);
    }
}

extern "C" __declspec(dllexport) DWORD WINAPI NocapStart(LPVOID param) {
    InterlockedExchange(&g_mode, param ? 1 : 0);
    EnsureWorker();
    return 0;
}

// Synchronous one-shot apply. Returns: (windows set << 16) | (windows seen)
// in the low bits when it succeeds; 0xFFFFFFFF on failure with g_lastError.
extern "C" __declspec(dllexport) DWORD WINAPI NocapApplyNow(LPVOID param) {
    InterlockedExchange(&g_mode, param ? 1 : 0);
    g_pid = GetCurrentProcessId();
    g_seen = 0;
    g_set = 0;
    g_lastError = 0;
    EnumWindows(ApplyProc, 0);
    return (g_set << 16) | (g_seen & 0xFFFF);
}

// Diagnostic snapshot: seen/set counts and last error from the last apply.
extern "C" __declspec(dllexport) DWORD WINAPI NocapStats(LPVOID param) {
    if (param) {
        DWORD* out = reinterpret_cast<DWORD*>(param);
        out[0] = g_seen;
        out[1] = g_set;
        out[2] = g_lastError;
        out[3] = g_pid;
    }
    return (g_set << 16) | (g_seen & 0xFFFF);
}

extern "C" __declspec(dllexport) DWORD WINAPI NocapSetMode(LPVOID param) {
    InterlockedExchange(&g_mode, param ? 1 : 0);
    return 0;
}

extern "C" __declspec(dllexport) DWORD WINAPI NocapPing(LPVOID) { return 0x4E4F4341; }

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID) {
    // Deliberately trivial: no loader-lock-hostile work here.
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(GetModuleHandleW(L"nocap_payload.dll"));
    return TRUE;
}
