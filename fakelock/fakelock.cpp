// fakelock.cpp — поддельный экран блокировки Windows 11 (Win32 + GDI+)
//
// Отдельная программа, не часть AdminKit. Показывает полноэкранный локскрин:
// обои, большие часы, дата, подсказка «нажмите любую клавишу». По нажатию —
// экран входа: размытые обои, аватар, имя пользователя, поле PIN точками.
//
// Это НЕ блокировка системы: Win+L, Ctrl+Alt+Del и завершение сеанса работают
// как обычно. Выход из программы — Esc (специально оставлен, чтобы не запереть
// себя). Alt+F4 и крестик игнорируются, как на настоящем экране.
//
// Флаги:
//   fakelock.exe                          бесконечный локскрин, выход по Esc
//   fakelock.exe --pin 1234               правильный PIN завершает программу
//   fakelock.exe --log C:\path\pin.txt    писать введённые символы в файл
//   fakelock.exe --seconds 15             авто-выход через N секунд (для тестов)
//   fakelock.exe --blur 24                сила размытия (по умолчанию 18)
//
// Сборка: build.bat (MSVC x64), зависимостей кроме gdiplus нет.

#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <objidl.h>      // IStream нужен заголовкам GDI+
#include <shellapi.h>    // CommandLineToArgvW
#include <gdiplus.h>
#include <cmath>
#include <cstdio>
#include <string>
#include <vector>

#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "advapi32.lib")   // GetUserNameW
#pragma comment(lib, "shell32.lib")    // CommandLineToArgvW

using namespace Gdiplus;

// ---------------------------------------------------------------------------
// состояние
// ---------------------------------------------------------------------------
static HINSTANCE  g_inst = nullptr;
static HWND       g_hwnd = nullptr;
static ULONG_PTR  g_gdiToken = 0;

static Bitmap    *g_bgSharp = nullptr;   // обои как есть
static Bitmap    *g_bgBlur = nullptr;    // обои для экрана входа

static int        g_w = 0, g_h = 0;      // размер виртуального экрана
static int        g_offX = 0, g_offY = 0;

enum Screen { SCR_LOCK, SCR_PIN, SCR_FADE };
static Screen     g_screen = SCR_LOCK;

static std::wstring g_typed;             // что ввели
static std::wstring g_expected;          // --pin
static std::wstring g_user;              // имя пользователя
static std::wstring g_logPath;           // --log
static int        g_blurRadius = 18;

static bool       g_error = false;       // неверный PIN
static int        g_shake = 0;           // кадры тряски
static int        g_fadeAlpha = 0;       // 0..255 при выходе
static DWORD      g_startTick = 0;
static bool       g_selfTest = false;    // --selftest: сам «печатает» PIN
static int        g_autoSeconds = 0;

static const int  kMaxPin = 24;

// ---------------------------------------------------------------------------
// утилиты
// ---------------------------------------------------------------------------
static void appendLog(const std::wstring &s)
{
    if (g_logPath.empty() || s.empty())
        return;
    FILE *f = nullptr;
    if (_wfopen_s(&f, g_logPath.c_str(), L"ab") == 0 && f)
    {
        const int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(),
                                          nullptr, 0, nullptr, nullptr);
        if (n > 0)
        {
            std::string u((size_t)n, '\0');
            WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(),
                                u.data(), n, nullptr, nullptr);
            fwrite(u.data(), 1, u.size(), f);
        }
        fclose(f);
    }
}

static std::wstring userName()
{
    wchar_t buf[256] = L"";
    DWORD n = 256;
    if (GetUserNameW(buf, &n) && n > 1)
        return buf;
    return L"Пользователь";
}

static std::wstring findBackdrop()
{
    // порядок: картинка экрана блокировки -> обои рабочего стола
    static const wchar_t *cands[] = {
        L"C:\\Windows\\Web\\Screen\\img100.jpg",
        L"C:\\Windows\\Web\\Screen\\img101.jpg",
        L"C:\\Windows\\Web\\Screen\\img102.jpg",
        L"C:\\Windows\\Web\\Wallpaper\\Windows\\img0.jpg",
        L"C:\\Windows\\Web\\Wallpaper\\Windows\\img19.jpg",
    };
    for (const wchar_t *p : cands)
        if (GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES)
            return p;
    return std::wstring();
}

// «cover»: заполнить экран без искажений, лишнее обрезать
static Bitmap *scaleCover(Image *src, int w, int h)
{
    if (!src || w <= 0 || h <= 0)
        return nullptr;

    const int sw = (int)src->GetWidth(), sh = (int)src->GetHeight();
    if (sw <= 0 || sh <= 0)
        return nullptr;

    const double k = (double)w / sw > (double)h / sh ? (double)w / sw : (double)h / sh;
    const int dw = (int)std::ceil(sw * k), dh = (int)std::ceil(sh * k);

    Bitmap *dst = new Bitmap(w, h, PixelFormat32bppPARGB);
    Graphics g(dst);
    g.SetInterpolationMode(InterpolationModeHighQualityBicubic);
    g.SetPixelOffsetMode(PixelOffsetModeHighQuality);
    g.DrawImage(src, Rect((w - dw) / 2, (h - dh) / 2, dw, dh));
    return dst;
}

// грубое, но быстрое размытие: уменьшить -> растянуть
static Bitmap *makeBlur(Bitmap *src, int radius)
{
    if (!src)
        return nullptr;
    const int sw = (int)src->GetWidth(), sh = (int)src->GetHeight();
    const int f = radius > 1 ? radius : 2;
    const int w2 = sw / f > 8 ? sw / f : 8;
    const int h2 = sh / f > 8 ? sh / f : 8;

    Bitmap tmpSmall(w2, h2, PixelFormat32bppPARGB);
    {
        Graphics g(&tmpSmall);
        g.SetInterpolationMode(InterpolationModeHighQualityBicubic);
        g.DrawImage(src, Rect(0, 0, w2, h2));
    }

    Bitmap *dst = new Bitmap(sw, sh, PixelFormat32bppPARGB);
    Graphics g(dst);
    g.SetInterpolationMode(InterpolationModeHighQualityBicubic);
    g.SetCompositingMode(CompositingModeSourceCopy);
    g.DrawImage(&tmpSmall, Rect(0, 0, sw, sh));
    g.SetCompositingMode(CompositingModeSourceOver);

    // лёгкое затемнение, как на экране входа Windows
    SolidBrush dim(Color(70, 0, 0, 0));
    g.FillRectangle(&dim, 0, 0, sw, sh);
    return dst;
}

static void buildBackdrops()
{
    delete g_bgSharp;  g_bgSharp = nullptr;
    delete g_bgBlur;   g_bgBlur = nullptr;

    const std::wstring path = findBackdrop();
    Bitmap *src = nullptr;
    if (!path.empty())
    {
        Image *img = Image::FromFile(path.c_str());
        if (img && img->GetLastStatus() == Ok)
            src = scaleCover(img, g_w, g_h);
        delete img;
    }

    if (!src)
    {
        // градиент на случай, если картинок нет
        src = new Bitmap(g_w, g_h, PixelFormat32bppPARGB);
        Graphics g(src);
        LinearGradientBrush br(Point(0, 0), Point(0, g_h),
                               Color(255, 14, 38, 66), Color(255, 6, 12, 24));
        g.FillRectangle(&br, 0, 0, g_w, g_h);
    }

    g_bgSharp = src;
    g_bgBlur = makeBlur(g_bgSharp, g_blurRadius);
}

static FontFamily &ffDatePlaceholder();

// Шрифты держим статиками: FontFamily должен жить, пока живёт Font.
static FontFamily &familyLight()
{
    static FontFamily light(L"Segoe UI Light");
    static FontFamily regular(L"Segoe UI");
    static FontFamily fallback(L"Arial");
    if (light.GetLastStatus() == Ok)   return light;
    if (regular.GetLastStatus() == Ok) return regular;
    return fallback;
}

static FontFamily &familyRegular()
{
    static FontFamily regular(L"Segoe UI");
    static FontFamily fallback(L"Arial");
    return regular.GetLastStatus() == Ok ? regular : fallback;
}

static FontFamily &familySymbol()
{
    static FontFamily sym(L"Segoe UI Symbol");
    static FontFamily fallback(L"Arial");
    return sym.GetLastStatus() == Ok ? sym : fallback;
}

static void drawCentered(Graphics &g, const std::wstring &text, Font &font,
                         const RectF &box, const Color &color)
{
    StringFormat fmt;
    fmt.SetAlignment(StringAlignmentCenter);
    fmt.SetLineAlignment(StringAlignmentCenter);
    SolidBrush br(color);
    g.DrawString(text.c_str(), -1, &font, box, &fmt, &br);
}

// ---------------------------------------------------------------------------
// отрисовка
// ---------------------------------------------------------------------------
static void paintLock(Graphics &g)
{
    g.DrawImage(g_bgSharp, 0, 0, g_w, g_h);

    SYSTEMTIME st;
    GetLocalTime(&st);

    wchar_t clock[32];
    swprintf_s(clock, L"%02d:%02d", st.wHour, st.wMinute);

    wchar_t date[128] = L"";
    GetDateFormatEx(LOCALE_NAME_USER_DEFAULT, DATE_LONGDATE, &st, L"dddd, d MMMM",
                    date, 128, nullptr);

    const int clockSize = g_h / 9;
    FontFamily &ffClock = familyLight();

    Font fClock(&ffClock, (REAL)clockSize, FontStyleRegular, UnitPixel);

    const REAL x = g_w * 0.09f;
    const REAL cy = g_h * 0.60f;
    const REAL dy = g_h * 0.085f;

    {
        StringFormat fmt;
        fmt.SetAlignment(StringAlignmentNear);
        SolidBrush br(Color(255, 255, 255, 255));
        RectF box(x - 10, cy, (REAL)g_w, (REAL)clockSize * 1.3f);
        g.DrawString(clock, -1, &fClock, box, &fmt, &br);
    }

    FontFamily &ffDate = familyRegular();
    Font fDate(&ffDate, (REAL)(g_h * 0.028f), FontStyleRegular, UnitPixel);

    {
        StringFormat fmt;
        fmt.SetAlignment(StringAlignmentNear);
        SolidBrush br(Color(230, 255, 255, 255));
        RectF box(x, cy + (REAL)clockSize * 1.15f, (REAL)g_w, (REAL)g_h * 0.06f);
        g.DrawString(date, -1, &fDate, box, &fmt, &br);
    }

    // подсказка внизу
    Font fHint(&ffDate, (REAL)(g_h * 0.020f), FontStyleRegular, UnitPixel);
    drawCentered(g, L"Нажмите любую клавишу", fHint,
                 RectF(0, (REAL)g_h * 0.93f, (REAL)g_w, (REAL)g_h * 0.05f),
                 Color(200, 255, 255, 255));
}

static void paintPin(Graphics &g)
{
    g.DrawImage(g_bgBlur, 0, 0, g_w, g_h);

    const REAL cx = g_w / 2.0f;
    const REAL top = g_h * 0.18f;

    FontFamily &ff = familyRegular();

    // аватар: круг с первой буквой имени
    const REAL av = g_h * 0.13f;
    {
        SolidBrush ring(Color(160, 255, 255, 255));
        g.FillEllipse(&ring, cx - av / 2, top, av, av);

        SolidBrush inner(Color(200, 40, 60, 90));
        g.FillEllipse(&inner, cx - av / 2 + 3, top + 3, av - 6, av - 6);

        Font fInit(&ff, av * 0.5f, FontStyleRegular, UnitPixel);
        std::wstring letter = g_user.empty() ? L"?" : g_user.substr(0, 1);
        CharUpperBuffW(letter.data(), 1);
        drawCentered(g, letter, fInit,
                     RectF(cx - av / 2, top, av, av), Color(255, 255, 255, 255));
    }

    REAL y = top + av + g_h * 0.035f;

    Font fName(&ff, (REAL)(g_h * 0.032f), FontStyleRegular, UnitPixel);
    drawCentered(g, g_user, fName,
                 RectF(0, y, (REAL)g_w, (REAL)g_h * 0.05f), Color(255, 255, 255, 255));
    y += g_h * 0.065f;

    // поле PIN: прямоугольник с точками
    const REAL boxW = g_w * 0.22f;
    const REAL boxH = g_h * 0.055f;
    const REAL shakeX = g_shake > 0 ? (REAL)(sin(g_shake * 0.8) * 12.0) : 0.0f;

    {
        GraphicsPath path;
        REAL r = boxH / 2;
        path.AddArc(cx - boxW / 2 + shakeX, y, r, r, 180, 90);
        path.AddArc(cx + boxW / 2 - r + shakeX, y, r, r, 270, 90);
        path.AddArc(cx + boxW / 2 - r + shakeX, y + boxH - r, r, r, 0, 90);
        path.AddArc(cx - boxW / 2 + shakeX, y + boxH - r, r, r, 90, 90);
        path.CloseFigure();

        SolidBrush fill(Color(120, 0, 0, 0));
        g.FillPath(&fill, &path);
        Pen border(Color(200, 255, 255, 255), 1.6f);
        g.DrawPath(&border, &path);
    }

    // точки вместо цифр
    {
        const REAL dotR = boxH * 0.13f;
        const REAL gap = boxH * 0.42f;
        const int n = (int)g_typed.size();
        const REAL total = (n > 1) ? (n - 1) * gap : 0;
        REAL px = cx - total / 2 + shakeX;
        const REAL py = y + boxH / 2;
        SolidBrush dot(Color(255, 255, 255, 255));
        for (int i = 0; i < n; ++i)
        {
            g.FillEllipse(&dot, px - dotR, py - dotR, dotR * 2, dotR * 2);
            px += gap;
        }
    }
    y += boxH + g_h * 0.025f;

    // подпись под полем
    Font fSmall(&ff, (REAL)(g_h * 0.020f), FontStyleRegular, UnitPixel);
    if (g_error)
    {
        drawCentered(g, L"Введён неверный PIN-код. Повторите попытку.", fSmall,
                     RectF(0, y, (REAL)g_w, (REAL)g_h * 0.04f),
                     Color(255, 255, 190, 190));
        y += g_h * 0.045f;
    }
    drawCentered(g, L"Вход в систему", fSmall,
                 RectF(0, y, (REAL)g_w, (REAL)g_h * 0.04f), Color(200, 255, 255, 255));

    // нижняя панель: значки сети и батареи рисуем символами
    const REAL by = g_h * 0.93f;
    Font fIcons(&ffDatePlaceholder(), (REAL)(g_h * 0.024f), FontStyleRegular, UnitPixel);
    drawCentered(g, L"\u25CF  \u25A3  \u25AE", fIcons,
                 RectF((REAL)g_w * 0.80f, by, (REAL)g_w * 0.18f, (REAL)g_h * 0.05f),
                 Color(190, 255, 255, 255));
}

// маленькая заглушка, чтобы не тянуть лишние объекты
static FontFamily &ffDatePlaceholder()
{
    return familySymbol();
}

static void paint()
{
    HDC hdc = GetDC(g_hwnd);
    if (!hdc)
        return;

    HDC mem = CreateCompatibleDC(hdc);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, g_w, g_h);
    HGDIOBJ old = SelectObject(mem, bmp);

    {
        Graphics g(mem);
        g.SetSmoothingMode(SmoothingModeAntiAlias);
        g.SetTextRenderingHint(TextRenderingHintAntiAliasGridFit);
        g.SetInterpolationMode(InterpolationModeHighQualityBicubic);

        if (g_screen == SCR_LOCK)
            paintLock(g);
        else
            paintPin(g);

        if (g_screen == SCR_FADE)
        {
            SolidBrush black(Color((BYTE)g_fadeAlpha, 0, 0, 0));
            g.FillRectangle(&black, 0, 0, g_w, g_h);
        }
    }

    BitBlt(hdc, 0, 0, g_w, g_h, mem, 0, 0, SRCCOPY);
    SelectObject(mem, old);
    DeleteObject(bmp);
    DeleteDC(mem);
    ReleaseDC(g_hwnd, hdc);
}

// ---------------------------------------------------------------------------
// логика
// ---------------------------------------------------------------------------
static void startFadeOut()
{
    if (g_screen == SCR_FADE)
        return;
    g_screen = SCR_FADE;
    g_fadeAlpha = 0;
    SetTimer(g_hwnd, 2, 16, nullptr);
}

static void submitPin()
{
    if (!g_expected.empty() && g_typed == g_expected)
    {
        appendLog(L"\n[ok]\n");
        startFadeOut();
        return;
    }

    g_error = true;
    g_shake = 18;
    appendLog(L"\n[wrong]\n");
    g_typed.clear();
    InvalidateRect(g_hwnd, nullptr, FALSE);
}

// ---------------------------------------------------------------------------
// окно
// ---------------------------------------------------------------------------
static LRESULT CALLBACK wndProc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg)
    {
    case WM_ERASEBKGND:
        return 1;

    case WM_PAINT:
    {
        PAINTSTRUCT ps;
        BeginPaint(h, &ps);
        paint();
        EndPaint(h, &ps);
        return 0;
    }

    case WM_TIMER:
        if (wp == 1)                     // часы + авто-выход
        {
            if (g_screen == SCR_LOCK)
                InvalidateRect(h, nullptr, FALSE);
            if (g_autoSeconds > 0 &&
                GetTickCount() - g_startTick > (DWORD)g_autoSeconds * 1000)
                PostQuitMessage(0);
        }
        else if (wp == 2)                // затухание
        {
            g_fadeAlpha += 12;
            if (g_fadeAlpha >= 255)
            {
                g_fadeAlpha = 255;
                KillTimer(h, 2);
                PostQuitMessage(0);
            }
            InvalidateRect(h, nullptr, FALSE);
        }
        else if (wp == 3)                // тряска
        {
            if (--g_shake <= 0)
            {
                g_shake = 0;
                KillTimer(h, 3);
            }
            InvalidateRect(h, nullptr, FALSE);
        }
        else if (wp == 4)                // самопроверка: печатаем PIN сами
        {
            KillTimer(h, 4);
            if (g_screen == SCR_LOCK)
                PostMessageW(h, WM_KEYDOWN, VK_SPACE, 0);
            for (wchar_t c : g_expected)
                PostMessageW(h, WM_KEYDOWN, (WPARAM)c, 0);
            PostMessageW(h, WM_KEYDOWN, VK_RETURN, 0);
        }
        return 0;

    case WM_KEYDOWN:
    case WM_SYSKEYDOWN:
    {
        const int vk = (int)wp;

        if (vk == VK_ESCAPE)            // аварийный выход
        {
            PostQuitMessage(0);
            return 0;
        }

        if (g_screen == SCR_LOCK)
        {
            g_screen = SCR_PIN;
            g_typed.clear();
            g_error = false;
            InvalidateRect(h, nullptr, FALSE);
            return 0;
        }

        if (g_screen != SCR_PIN)
            return 0;

        if (vk >= '0' && vk <= '9')
        {
            if ((int)g_typed.size() < kMaxPin)
            {
                wchar_t c[2] = { (wchar_t)vk, 0 };
                g_typed += c;
                appendLog(c);
                g_error = false;
                InvalidateRect(h, nullptr, FALSE);
            }
            return 0;
        }
        if (vk >= VK_NUMPAD0 && vk <= VK_NUMPAD9)
        {
            if ((int)g_typed.size() < kMaxPin)
            {
                wchar_t c[2] = { (wchar_t)(L'0' + (vk - VK_NUMPAD0)), 0 };
                g_typed += c;
                appendLog(c);
                g_error = false;
                InvalidateRect(h, nullptr, FALSE);
            }
            return 0;
        }
        if (vk == VK_BACK)
        {
            if (!g_typed.empty())
            {
                g_typed.pop_back();
                InvalidateRect(h, nullptr, FALSE);
            }
            return 0;
        }
        if (vk == VK_RETURN)
        {
            submitPin();
            return 0;
        }
        return 0;
    }

    case WM_SYSCOMMAND:
        // запрещаем Alt+F4/закрытие, но не мешаем системным вещам
        if ((wp & 0xFFF0) == SC_CLOSE)
            return 0;
        break;

    case WM_CLOSE:
        return 0;      // только Esc

    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

// ---------------------------------------------------------------------------
// разбор аргументов
// ---------------------------------------------------------------------------
static void parseArgs(LPWSTR cmd)
{
    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(cmd, &argc);
    if (!argv)
        return;

    for (int i = 1; i < argc; ++i)
    {
        const std::wstring a = argv[i];
        auto next = [&](std::wstring &dst) {
            if (i + 1 < argc)
                dst = argv[++i];
        };
        if (a == L"--pin")     { std::wstring v; next(v); g_expected = v; }
        else if (a == L"--log"){ next(g_logPath); }
        else if (a == L"--seconds") { std::wstring v; next(v); g_autoSeconds = _wtoi(v.c_str()); }
        else if (a == L"--blur") { std::wstring v; next(v); g_blurRadius = _wtoi(v.c_str()); }
        else if (a == L"--selftest") { g_selfTest = true; }
    }
    LocalFree(argv);
}

// ---------------------------------------------------------------------------
int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, LPWSTR cmd, int)
{
    g_inst = inst;
    parseArgs(GetCommandLineW());
    g_user = userName();

    GdiplusStartupInput gsi;
    if (GdiplusStartup(&g_gdiToken, &gsi, nullptr) != Ok)
        return 1;

    g_offX = GetSystemMetrics(SM_XVIRTUALSCREEN);
    g_offY = GetSystemMetrics(SM_YVIRTUALSCREEN);
    g_w = GetSystemMetrics(SM_CXVIRTUALSCREEN);
    g_h = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    if (g_w <= 0 || g_h <= 0)
    {
        g_w = GetSystemMetrics(SM_CXSCREEN);
        g_h = GetSystemMetrics(SM_CYSCREEN);
    }

    buildBackdrops();

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = wndProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = L"FakeLockWin11";
    RegisterClassExW(&wc);

    g_hwnd = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
        wc.lpszClassName, L"",
        WS_POPUP,
        g_offX, g_offY, g_w, g_h,
        nullptr, nullptr, inst, nullptr);
    if (!g_hwnd)
    {
        GdiplusShutdown(g_gdiToken);
        return 1;
    }

    ShowWindow(g_hwnd, SW_SHOW);
    SetWindowPos(g_hwnd, HWND_TOPMOST, g_offX, g_offY, g_w, g_h, SWP_SHOWWINDOW);
    SetForegroundWindow(g_hwnd);
    SetFocus(g_hwnd);
    SetTimer(g_hwnd, 1, 1000, nullptr);
    SetTimer(g_hwnd, 3, 30, nullptr);
    g_startTick = GetTickCount();

    if (g_selfTest)
        SetTimer(g_hwnd, 4, 800, nullptr);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0)
    {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    delete g_bgSharp;
    delete g_bgBlur;
    // GdiplusShutdown не зовём: статические FontFamily умирают позже, уже
    // после shutdown, и это даёт падение на выходе. Процесс всё равно
    // завершается — память забирает ОС.
    return 0;
}

