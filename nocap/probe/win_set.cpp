// Test helper: attempts to set capture exclusion on a foreign window.
#include <windows.h>
#include <cstdio>
#include <cstdlib>

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) { std::printf("usage: win_set <hwnd>\n"); return 2; }
    HWND h = (HWND)(uintptr_t)_wcstoui64(argv[1], nullptr, 10);

    DWORD owner = 0;
    GetWindowThreadProcessId(h, &owner);
    std::printf("target_pid %lu  self_pid %lu  same_process %s\n",
                owner, GetCurrentProcessId(),
                owner == GetCurrentProcessId() ? "yes" : "no");

    SetLastError(0);
    BOOL ok = SetWindowDisplayAffinity(h, WDA_EXCLUDEFROMCAPTURE);
    DWORD err = GetLastError();
    std::printf("SetWindowDisplayAffinity(exclude) ok=%d err=%lu\n", ok, err);

    DWORD affinity = 0;
    BOOL g = GetWindowDisplayAffinity(h, &affinity);
    std::printf("GetWindowDisplayAffinity ok=%d value=%lu\n", g, affinity);
    return ok ? 0 : 1;
}
