// verify_window: checks whether a process's window is really invisible to
// screen capture. Reports the display-affinity flag, the ex-style, and what a
// real GDI capture actually contains over the window's rectangle.
//
// usage: verify_window <pid> <label>
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstdlib>

static DWORD g_pid = 0;
static HWND g_best = nullptr;
static long long g_bestArea = 0;

static BOOL CALLBACK FindBest(HWND h, LPARAM) {
    DWORD pid = 0;
    GetWindowThreadProcessId(h, &pid);
    if (pid != g_pid) return TRUE;
    if (!IsWindowVisible(h)) return TRUE;
    if (GetAncestor(h, GA_ROOT) != h) return TRUE;

    wchar_t cls[128]{};
    GetClassNameW(h, cls, 128);
    if (!wcscmp(cls, L"IME") || !wcscmp(cls, L"MSCTFIME UI") ||
        !wcscmp(cls, L"ConsoleWindowClass"))
        return TRUE;

    RECT rc{};
    if (!GetWindowRect(h, &rc)) return TRUE;
    const long long area = (long long)(rc.right - rc.left) * (rc.bottom - rc.top);
    if (area > g_bestArea) { g_bestArea = area; g_best = h; }
    return TRUE;
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 3) { std::printf("usage: verify_window <pid> <label>\n"); return 2; }
    g_pid = (DWORD)_wtoi(argv[1]);
    const wchar_t* label = argv[2];

    EnumWindows(FindBest, 0);
    if (!g_best) { std::printf("%ls: no visible top-level window\n", label); return 1; }

    wchar_t cls[128]{};
    GetClassNameW(g_best, cls, 128);

    DWORD affinity = 0xDEAD;
    const BOOL okAff = GetWindowDisplayAffinity(g_best, &affinity);
    const LONG_PTR ex = GetWindowLongPtrW(g_best, GWL_EXSTYLE);

    const wchar_t* affName =
        !okAff ? L"query-failed" :
        affinity == 0x11 ? L"EXCLUDEFROMCAPTURE" :
        affinity == 0x01 ? L"MONITOR" : L"NONE";

    RECT rc{};
    GetWindowRect(g_best, &rc);
    const int cx = (rc.left + rc.right) / 2;
    const int cy = (rc.top + rc.bottom) / 2;
    const int R = 10;

    HDC screen = GetDC(nullptr);
    HDC mem = CreateCompatibleDC(screen);
    HBITMAP bmp = CreateCompatibleBitmap(screen, R * 2, R * 2);
    HBITMAP old = (HBITMAP)SelectObject(mem, bmp);
    BitBlt(mem, 0, 0, R * 2, R * 2, screen, cx - R, cy - R, SRCCOPY);

    unsigned long long sum = 0;
    int n = 0, black = 0;
    for (int y = 0; y < R * 2; ++y)
        for (int x = 0; x < R * 2; ++x) {
            COLORREF c = GetPixel(mem, x, y);
            if (c == CLR_INVALID) continue;
            sum += (GetRValue(c) + GetGValue(c) + GetBValue(c)) / 3;
            ++n;
            if (GetRValue(c) < 30 && GetGValue(c) < 30 && GetBValue(c) < 30) ++black;
        }

    const double avg = n ? (double)sum / n : -1;
    std::printf("%ls: class=%ls affinity=%ls(0x%02lX) toolwindow=%d avg=%.1f black=%d/%d\n",
                label, cls, affName, okAff ? affinity : 0,
                (ex & 0x80) ? 1 : 0, avg, black, n);

    SelectObject(mem, old);
    DeleteObject(bmp);
    DeleteDC(mem);
    ReleaseDC(nullptr, screen);
    return 0;
}
