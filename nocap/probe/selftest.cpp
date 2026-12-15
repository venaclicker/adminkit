// Self-test: can THIS process mark its own window as capture-excluded?
// Also reports DWM composition state, which gates display affinity.
#include <windows.h>
#include <dwmapi.h>
#include <cstdio>

#pragma comment(lib, "dwmapi.lib")

static LRESULT CALLBACK WndProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_DESTROY) { PostQuitMessage(0); return 0; }
    return DefWindowProcW(h, m, w, l);
}

int wmain() {
    BOOL dwm = FALSE;
    HRESULT hr = DwmIsCompositionEnabled(&dwm);
    std::printf("DwmIsCompositionEnabled hr=0x%08lX enabled=%d\n", (unsigned long)hr, dwm);

    WNDCLASSW wc{};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"SELFTEST_CLASS";
    RegisterClassW(&wc);

    HWND h = CreateWindowExW(0, wc.lpszClassName, L"SELFTEST",
                             WS_OVERLAPPEDWINDOW, 100, 100, 400, 300,
                             nullptr, nullptr, wc.hInstance, nullptr);
    if (!h) { std::printf("CreateWindow FAILED %lu\n", GetLastError()); return 1; }
    ShowWindow(h, SW_SHOW);
    UpdateWindow(h);
    std::printf("hwnd=%llu pid=%lu\n", (unsigned long long)(uintptr_t)h, GetCurrentProcessId());

    const DWORD values[] = {WDA_NONE, WDA_MONITOR, 0x11};
    for (DWORD v : values) {
        SetLastError(0);
        BOOL ok = SetWindowDisplayAffinity(h, v);
        std::printf("  set 0x%02lX -> ok=%d err=%lu", v, ok, GetLastError());
        DWORD got = 0xDEAD;
        BOOL g = GetWindowDisplayAffinity(h, &got);
        std::printf("   readback ok=%d value=0x%02lX\n", g, got);
    }

    // Reset, then verify the flag survives across message pumping.
    SetWindowDisplayAffinity(h, 0x11);
    Sleep(300);
    DWORD got = 0;
    GetWindowDisplayAffinity(h, &got);
    std::printf("after 300ms sleep: affinity=0x%02lX\n", got);
    return 0;
}
