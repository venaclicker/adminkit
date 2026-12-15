// Test host: a window that visibly paints magenta, so a screenshot can prove
// whether capture protection is really in effect.
#include <windows.h>
#include <cstdio>

static const int kId = 0x1234;

static LRESULT CALLBACK WndProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
        case WM_TIMER: {
            HDC dc = GetDC(h);
            RECT rc{};
            GetClientRect(h, &rc);
            HBRUSH b = CreateSolidBrush(RGB(255, 0, 255));
            FillRect(dc, &rc, b);
            DeleteObject(b);
            ReleaseDC(h, dc);
            return 0;
        }
        case WM_ERASEBKGND: {
            HDC dc = reinterpret_cast<HDC>(w);
            RECT rc{};
            GetClientRect(h, &rc);
            HBRUSH b = CreateSolidBrush(RGB(255, 0, 255));
            FillRect(dc, &rc, b);
            DeleteObject(b);
            return 1;
        }
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

int wmain() {
    WNDCLASSW wc{};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"NOCAP_PROBE_HOST";
    wc.hbrBackground = nullptr;
    RegisterClassW(&wc);

    HWND h = CreateWindowExW(0, wc.lpszClassName, L"NOCAP_PROBE_WINDOW",
                             WS_OVERLAPPEDWINDOW, 200, 200, 420, 320,
                             nullptr, nullptr, wc.hInstance, nullptr);
    if (!h) { std::printf("CREATE_FAILED %lu\n", GetLastError()); return 1; }

    ShowWindow(h, SW_SHOW);
    UpdateWindow(h);
    SetTimer(h, kId, 100, nullptr);  // repaint continuously
    std::printf("HWND %llu PID %lu\n",
                (unsigned long long)(uintptr_t)h, GetCurrentProcessId());
    std::fflush(stdout);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}
