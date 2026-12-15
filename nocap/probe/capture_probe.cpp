// Capture harness: takes a real GDI screenshot over a target window's screen
// rectangle and reports what the capture actually contains.
//
// WDA_EXCLUDEFROMCAPTURE -> window is absent from the capture (desktop shows).
// WDA_MONITOR            -> window renders as solid black.
// Unprotected            -> the window's live magenta content is captured.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstdlib>

static HWND g_found = nullptr;

static BOOL CALLBACK FindHostWindow(HWND h, LPARAM lp) {
    const DWORD target = (DWORD)lp;
    DWORD pid = 0;
    GetWindowThreadProcessId(h, &pid);
    if (pid != target) return TRUE;
    wchar_t cls[128]{};
    GetClassNameW(h, cls, 128);
    if (wcscmp(cls, L"NOCAP_PROBE_HOST") != 0) return TRUE;
    g_found = h;
    return FALSE;
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 3) {
        std::printf("usage: capture_probe <pid> <label>\n");
        return 2;
    }
    const DWORD pid = (DWORD)_wtoi(argv[1]);
    const wchar_t* label = argv[2];

    g_found = nullptr;
    EnumWindows(FindHostWindow, (LPARAM)pid);
    if (!g_found) { std::printf("%ls: host window not found\n", label); return 1; }

    RECT rc{};
    GetWindowRect(g_found, &rc);
    const int cx = (rc.left + rc.right) / 2;
    const int cy = (rc.top + rc.bottom) / 2 + 10;
    const int R = 12;

    HDC screen = GetDC(nullptr);
    HDC mem = CreateCompatibleDC(screen);
    HBITMAP bmp = CreateCompatibleBitmap(screen, R * 2, R * 2);
    HBITMAP old = static_cast<HBITMAP>(SelectObject(mem, bmp));
    BitBlt(mem, 0, 0, R * 2, R * 2, screen, cx - R, cy - R, SRCCOPY);

    unsigned long long sum = 0;
    int n = 0, magenta = 0, black = 0;
    for (int y = 0; y < R * 2; ++y) {
        for (int x = 0; x < R * 2; ++x) {
            const COLORREF c = GetPixel(mem, x, y);
            if (c == CLR_INVALID) continue;
            const int r = GetRValue(c), g = GetGValue(c), b = GetBValue(c);
            sum += (r + g + b) / 3;
            ++n;
            if (r > 200 && g < 60 && b > 200) ++magenta;
            if (r < 40 && g < 40 && b < 40) ++black;
        }
    }

    const double avg = n ? (double)sum / n : -1.0;
    std::printf("%ls: avg=%6.1f  magenta=%4d/%-4d black=%4d/%-4d -> ", label, avg,
                magenta, n, black, n);
    if (magenta * 2 > n) std::printf("VISIBLE (live content captured)\n");
    else if (black * 2 > n) std::printf("BLACKED OUT (WDA_MONITOR)\n");
    else std::printf("HIDDEN (desktop shows through)\n");

    SelectObject(mem, old);
    DeleteObject(bmp);
    DeleteDC(mem);
    ReleaseDC(nullptr, screen);
    return 0;
}
