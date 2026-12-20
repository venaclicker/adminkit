// fakelock.cpp — поддельный экран блокировки Windows 11 (Win32 + GDI+)
//
// Отдельная программа. Рисует полноэкранный локскрин, максимально похожий на
// Windows 11: обои, часы Segoe UI Light слева, дата, а после нажатия —
// размытые обои, аватар, имя пользователя, поле PIN, иконки в углу.
//
// Это НЕ блокировка системы: Win+L, Ctrl+Alt+Del и завершение сеанса работают.
// Выход — Esc (оставлен специально), Alt+F4 и крестик игнорируются.
//
// Флаги:
//   fakelock.exe                          бесконечный локскрин, выход по Esc
//   fakelock.exe --pin 1234               верный PIN гасит экран и выходит
//   fakelock.exe --log C:\path\pin.txt    писать введённые символы в файл
//   fakelock.exe --seconds 15             авто-выход через N секунд (тесты)
//   fakelock.exe --blur 42                сила размытия (по умолчанию 42)
//   fakelock.exe --selftest               сам «печатает» PIN и выходит
//
// Сборка: build.bat (MSVC x64), зависимостей кроме gdiplus нет.

#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <windowsx.h>    // GET_X_LPARAM / GET_Y_LPARAM
#include <objidl.h>      // IStream нужен заголовкам GDI+
#include <shellapi.h>    // CommandLineToArgvW
#include <gdiplus.h>
#include <cmath>
#include <cstdio>
#include <string>
#include <vector>
#include "dwtext.h"
#include "suscreen.h"

#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "advapi32.lib")   // GetUserNameW
#pragma comment(lib, "shell32.lib")    // CommandLineToArgvW

using namespace Gdiplus;

// ---------------------------------------------------------------------------
// состояние
// ---------------------------------------------------------------------------
static HWND       g_hwnd = nullptr;
static ULONG_PTR  g_gdiToken = 0;
static bool       g_suMode = false;      // --su: экран входа из su/

static Bitmap    *g_bgSharp = nullptr;   // обои как есть
static Bitmap    *g_bgBlur = nullptr;    // обои для экрана входа
static Bitmap    *g_avatar = nullptr;    // аватар из профиля (может быть null)

static int        g_w = 0, g_h = 0;
static int        g_offX = 0, g_offY = 0;

enum Screen { SCR_LOCK, SCR_PIN };
static Screen     g_screen = SCR_LOCK;

static std::wstring g_typed;
static std::wstring g_expected;
static std::wstring g_user;
static std::wstring g_logPath;
static int        g_blurRadius = 42;

static bool       g_error = false;
static int        g_shake = 0;         // тряска поля PIN при ошибке
static DWORD      g_startTick = 0;
static int        g_autoSeconds = 0;
static bool       g_selfTest = false;
static std::wstring g_shotPath;         // --shot: сохранить кадр в PNG и выйти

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
    static const wchar_t *cands[] = {
        L"C:\\Windows\\Web\\Screen\\img100.jpg",
        L"C:\\Windows\\Web\\Screen\\img101.jpg",
        L"C:\\Windows\\Web\\Screen\\img102.jpg",
        L"C:\\Windows\\Web\\Screen\\img103.jpg",
        L"C:\\Windows\\Web\\Wallpaper\\Windows\\img0.jpg",
        L"C:\\Windows\\Web\\Wallpaper\\Windows\\img19.jpg",
    };
    for (const wchar_t *p : cands)
        if (GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES)
            return p;
    return std::wstring();
}

// Аватар: сначала реестр (там настоящая картинка учётки), потом профиль.
static Bitmap *loadImageFile(const std::wstring &path)
{
    Image *img = Image::FromFile(path.c_str());
    if (!img || img->GetLastStatus() != Ok)
    {
        delete img;
        return nullptr;
    }
    Bitmap *b = new Bitmap((int)img->GetWidth(), (int)img->GetHeight(),
                           PixelFormat32bppPARGB);
    {
        Graphics g(b);
        g.DrawImage(img, 0, 0, (int)img->GetWidth(), (int)img->GetHeight());
    }
    delete img;
    return b;
}

static Bitmap *findAvatar()
{
    // 1) HKLM\...\AccountPicture\Users\<SID>\Image192 — реальный снимок учётки
    {
        HKEY root = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                          L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AccountPicture\\Users",
                          0, KEY_READ, &root) == ERROR_SUCCESS)
        {
            wchar_t sid[256] = L"";
            DWORD sidLen = sizeof(sid);
            FILETIME ft{};
            // берём первый подраздел — на домашней машине он один
            if (RegEnumKeyExW(root, 0, sid, &sidLen, nullptr, nullptr, nullptr, &ft)
                == ERROR_SUCCESS)
            {
                HKEY sub = nullptr;
                if (RegOpenKeyExW(root, sid, 0, KEY_READ, &sub) == ERROR_SUCCESS)
                {
                    wchar_t path[MAX_PATH] = L"";
                    DWORD bytes = sizeof(path);
                    if (RegQueryValueExW(sub, L"Image192", nullptr, nullptr,
                                         reinterpret_cast<LPBYTE>(path), &bytes)
                            == ERROR_SUCCESS && path[0])
                    {
                        Bitmap *b = loadImageFile(path);
                        if (b)
                        {
                            RegCloseKey(sub);
                            RegCloseKey(root);
                            return b;
                        }
                    }
                    RegCloseKey(sub);
                }
            }
            RegCloseKey(root);
        }
    }

    // 2) файлы в профиле (старое расположение)
    wchar_t buf[MAX_PATH] = L"";
    if (GetEnvironmentVariableW(L"APPDATA", buf, MAX_PATH))
    {
        const std::wstring dir = std::wstring(buf) + L"\\Microsoft\\Windows\\AccountPictures";
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE)
        {
            do
            {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                    continue;
                const std::wstring name = fd.cFileName;
                if (name.size() < 4)
                    continue;
                const std::wstring ext = name.substr(name.size() - 4);
                if (_wcsicmp(ext.c_str(), L".png") != 0 && _wcsicmp(ext.c_str(), L".jpg") != 0)
                    continue;
                Bitmap *b = loadImageFile(dir + L"\\" + name);
                if (b)
                {
                    FindClose(h);
                    return b;
                }
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    }
    return nullptr;
}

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

// Размытие: уменьшить -> растянуть с bicubic, плюс затемнение и виньетка.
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

    // затемнение как на экране входа (в эталоне ~72% яркости локскрина)
    SolidBrush dim(Color(45, 0, 0, 0));
    g.FillRectangle(&dim, 0, 0, sw, sh);

    // мягкая виньетка по краям
    {
        GraphicsPath path;
        path.AddEllipse(-(REAL)sw * 0.15f, -(REAL)sh * 0.15f,
                        (REAL)sw * 1.3f, (REAL)sh * 1.3f);
        PathGradientBrush vig(&path);
        vig.SetCenterColor(Color(0, 0, 0, 0));
        Color surround[] = { Color(55, 0, 0, 0) };
        int cnt = 1;
        vig.SetSurroundColors(surround, &cnt);
        g.FillRectangle(&vig, 0, 0, sw, sh);
    }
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
        src = new Bitmap(g_w, g_h, PixelFormat32bppPARGB);
        Graphics g(src);
        LinearGradientBrush br(Point(0, 0), Point(0, g_h),
                               Color(255, 14, 38, 66), Color(255, 6, 12, 24));
        g.FillRectangle(&br, 0, 0, g_w, g_h);
    }

    g_bgSharp = src;
    g_bgBlur = makeBlur(g_bgSharp, g_blurRadius);
}

// Шрифты держим статиками: FontFamily должен жить, пока живёт Font.
static FontFamily &familyLight()
{
    // Win11 рисует часы Segoe UI Variable Display; на Win10 его нет
    static FontFamily var(L"Segoe UI Variable Display Light");
    static FontFamily light(L"Segoe UI Light");
    static FontFamily regular(L"Segoe UI");
    static FontFamily fallback(L"Arial");
    if (var.GetLastStatus() == Ok)     return var;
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

static FontFamily &familyIcons()
{
    static FontFamily md(L"Segoe MDL2 Assets");
    static FontFamily sym(L"Segoe UI Symbol");
    static FontFamily fallback(L"Arial");
    if (md.GetLastStatus() == Ok)  return md;
    if (sym.GetLastStatus() == Ok) return sym;
    return fallback;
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

static void drawLeft(Graphics &g, const std::wstring &text, Font &font,
                     const PointF &pos, const Color &color)
{
    SolidBrush br(color);
    g.DrawString(text.c_str(), -1, &font, pos, &br);
}

// ---------------------------------------------------------------------------
// снимок кадра в PNG (для самопроверки без глаз)
// ---------------------------------------------------------------------------
static int getEncoderClsid(const WCHAR *format, CLSID *clsid)
{
    UINT num = 0, size = 0;
    GetImageEncodersSize(&num, &size);
    if (size == 0)
        return -1;
    std::vector<ImageCodecInfo> codecs(size / sizeof(ImageCodecInfo));
    GetImageEncoders(num, size, codecs.data());
    for (UINT i = 0; i < num; ++i)
    {
        if (wcscmp(codecs[i].MimeType, format) == 0)
        {
            *clsid = codecs[i].Clsid;
            return (int)i;
        }
    }
    return -1;
}

static void saveShot(HBITMAP hbmp)
{
    if (g_shotPath.empty())
        return;
    CLSID png{};
    if (getEncoderClsid(L"image/png", &png) < 0)
        return;
    Bitmap wrap(hbmp, nullptr);
    wrap.Save(g_shotPath.c_str(), &png, nullptr);
}

static bool g_dwOk = false;      // DirectWrite доступен
static HDC g_hdc = nullptr;      // HDC памяти текущего кадра (для DirectWrite)

// Отложенный текст: GDI+ и DirectWrite на одном HDC мешают друг другу
// (GDI+ сбрасывает кэш при уничтожении Graphics и затирает D2D-текст).
// Поэтому текст копится здесь и рисуется отдельным проходом, когда GDI+
// уже закончил с кадром.
struct TextOp
{
    std::wstring s;
    float x, y, w, h, em;
    int weight;
    dw::Kind kind;
    dw::HAlign ha;
    dw::VAlign va;
    BYTE r, g, b, a;
};
static std::vector<TextOp> g_texts;

static bool dwText(const std::wstring &s, float x, float y, float w, float h,
                   float emPx, int weight, dw::Kind kind, dw::HAlign ha, dw::VAlign va,
                   int r, int g, int b, int a = 255)
{
    if (!g_dwOk)
        return false;
    g_texts.push_back({ s, x, y, w, h, emPx, weight, kind, ha, va,
                        (BYTE)r, (BYTE)g, (BYTE)b, (BYTE)a });
    return true;
}

static void flushText()
{
    if (!g_hdc)
        return;
    for (const TextOp &t : g_texts)
    {
        dw::text(g_hdc, t.s, t.x, t.y, t.w, t.h, t.em, t.weight, t.kind,
                 t.ha, t.va, t.r, t.g, t.b, t.a);
    }
    g_texts.clear();
}

// ---------------------------------------------------------------------------
// локскрин: обои, часы, дата. Никаких подсказок — в Win11 их нет.
// ---------------------------------------------------------------------------
static void paintLock(Graphics &g)
{
    g.DrawImage(g_bgSharp, 0, 0, g_w, g_h);

    SYSTEMTIME st;
    GetLocalTime(&st);

    wchar_t clock[32];
    swprintf_s(clock, L"%02d:%02d", st.wHour, st.wMinute);

    wchar_t date[128] = L"";
    // DATE_LONGDATE вместе со своим форматом даёт ERROR_INVALID_FLAGS (1004),
    // поэтому флаги — 0, а формат задаётся строкой.
    GetDateFormatEx(LOCALE_NAME_USER_DEFAULT, 0, &st, L"dddd, d MMMM",
                    date, 128, nullptr);

    // В Windows 11 часы по центру сверху (Win10 был слева внизу).
    // эталон 1280x720: глифы часов 15.0%..24.0% высоты, ширина 14.7%
    const float clockEm = (float)g_h * 0.125f;
    const float clockY = (float)g_h * 0.104f;

    bool ok = dwText(clock, 2.0f, clockY + 3.0f, (float)g_w, clockEm * 1.2f,
                     clockEm, 300, dw::Text, dw::Center, dw::Top, 0, 0, 0, 90);
    ok = dwText(clock, 0.0f, clockY, (float)g_w, clockEm * 1.2f,
                clockEm, 300, dw::Text, dw::Center, dw::Top, 255, 255, 255, 255) || ok;
    if (!ok)
    {
        // запасной путь GDI+ — если DirectWrite недоступен
        StringFormat cf;
        cf.SetAlignment(StringAlignmentCenter);
        cf.SetLineAlignment(StringAlignmentNear);
        FontFamily &ffClock = familyLight();
        Font fClock(&ffClock, (REAL)clockEm, FontStyleRegular, UnitPixel);
        SolidBrush white(Color(255, 255, 255, 255));
        g.DrawString(clock, -1, &fClock,
                     RectF(0, clockY, (REAL)g_w, clockEm * 1.2f), &cf, &white);
    }

    const float dateEm = (float)g_h * 0.032f;
    if (!dwText(date, 0.0f, (float)g_h * 0.271f, (float)g_w, dateEm * 1.5f,
                dateEm, 400, dw::Text, dw::Center, dw::Top, 255, 255, 255, 235))
    {
        StringFormat cf;
        cf.SetAlignment(StringAlignmentCenter);
        cf.SetLineAlignment(StringAlignmentNear);
        FontFamily &ffDate = familyRegular();
        Font fDate(&ffDate, (REAL)dateEm, FontStyleRegular, UnitPixel);
        SolidBrush whiteDim(Color(235, 255, 255, 255));
        g.DrawString(date, -1, &fDate,
                     RectF(0, (REAL)g_h * 0.271f, (REAL)g_w, dateEm * 1.5f),
                     &cf, &whiteDim);
    }

    // в Win11 на самом локскрине в правом нижнем углу тоже есть сеть и батарея
    {
        const wchar_t *glyphs[] = { L"\uE701", L"\uE83F" };
        const float step = (float)g_w * 0.029f;
        float px = (float)g_w * 0.925f;
        const float iconEm = (float)g_h * 0.022f;
        bool drew = true;
        for (const wchar_t *gl : glyphs)
        {
            drew = dwText(gl, px - step / 2, (float)g_h * 0.930f, step, (float)g_h * 0.026f,
                          iconEm, 400, dw::Icon, dw::Center, dw::Middle, 255, 255, 255, 235) && drew;
            px += step;
        }
        if (!drew)
        {
            FontFamily &fi = familyIcons();
            Font fIcons(&fi, (REAL)iconEm, FontStyleRegular, UnitPixel);
            const REAL stp = (REAL)step;
            REAL qx = (REAL)g_w * 0.925f;
            StringFormat cfI;
            cfI.SetAlignment(StringAlignmentCenter);
            cfI.SetLineAlignment(StringAlignmentCenter);
            SolidBrush br(Color(235, 255, 255, 255));
            for (const wchar_t *gl : glyphs)
            {
                g.DrawString(gl, -1, &fIcons,
                             RectF(qx - stp / 2, (REAL)g_h * 0.930f, stp, g_h * 0.026f),
                             &cfI, &br);
                qx += stp;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// экран входа: размытые обои, аватар, имя, поле PIN, иконки в углу
// ---------------------------------------------------------------------------
static void paintPin(Graphics &g)
{
    g.DrawImage(g_bgBlur, 0, 0, g_w, g_h);

    const REAL cx = g_w / 2.0f;
    // метрики сняты с эталона 1280x720 (полный экран входа Win11)
    const REAL av = (REAL)g_h * 0.176f;      // диаметр аватара 17.6% высоты (127px)
    const REAL top = (REAL)g_h * 0.286f;     // верх аватара 28.6%

    // аватар
    {
        GraphicsPath clip;
        clip.AddEllipse(cx - av / 2, top, av, av);
        g.SetClip(&clip);

        if (g_avatar)
        {
            const REAL iw = (REAL)g_avatar->GetWidth();
            const REAL ih = (REAL)g_avatar->GetHeight();
            const REAL k = iw > ih ? av / ih : av / iw;
            const REAL dw = iw * k, dh = ih * k;
            g.DrawImage(g_avatar, RectF(cx - dw / 2, top + (av - dh) / 2, dw, dh));
        }
        else
        {
            SolidBrush bg(Color(255, 58, 92, 130));
            g.FillEllipse(&bg, cx - av / 2, top, av, av);
            FontFamily &ff = familyRegular();
            Font fInit(&ff, av * 0.44f, FontStyleRegular, UnitPixel);
            std::wstring letter = g_user.empty() ? L"?" : g_user.substr(0, 1);
            CharUpperBuffW(letter.data(), 1);
            drawCentered(g, letter, fInit,
                         RectF(cx - av / 2, top, av, av), Color(255, 255, 255, 255));
        }
        g.ResetClip();

        Pen ring(Color(110, 255, 255, 255), 1.5f);
        g.DrawEllipse(&ring, cx - av / 2, top, av, av);
    }

    {
        FontFamily &ff = familyRegular();

        // имя под аватаром: верх глифов 48.5% высоты, высота 1.8%
        {
            const float nameEm = (float)g_h * 0.019f;
            if (!dwText(g_user, 0.0f, (float)g_h * 0.474f, (float)g_w, nameEm * 1.3f,
                        nameEm, 400, dw::Text, dw::Center, dw::Top, 255, 255, 255, 255))
            {
                Font fName(&ff, (REAL)nameEm, FontStyleRegular, UnitPixel);
                StringFormat cfN;
                cfN.SetAlignment(StringAlignmentCenter);
                cfN.SetLineAlignment(StringAlignmentNear);
                SolidBrush white(Color(255, 255, 255, 255));
                g.DrawString(g_user.c_str(), -1, &fName,
                             RectF(0, (REAL)g_h * 0.474f, (REAL)g_w, nameEm * 1.3f),
                             &cfN, &white);
            }
        }

        // поле PIN: 15.3% ширины, 2.9% высоты, сверху 53.6%
        const REAL boxW = g_w * 0.153f;
        const REAL boxH = (REAL)g_h * 0.029f;
        const REAL boxY = (REAL)g_h * 0.532f;
        const REAL shakeX = g_shake > 0 ? (REAL)(sin(g_shake * 0.8) * 10.0) : 0.0f;
        const REAL r = (REAL)g_h * 0.005f;

        GraphicsPath path;
        path.AddArc(cx - boxW / 2 + shakeX, boxY, r, r, 180, 90);
        path.AddArc(cx + boxW / 2 - r + shakeX, boxY, r, r, 270, 90);
        path.AddArc(cx + boxW / 2 - r + shakeX, boxY + boxH - r, r, r, 0, 90);
        path.AddArc(cx - boxW / 2 + shakeX, boxY + boxH - r, r, r, 90, 90);
        path.CloseFigure();

        SolidBrush fill(Color(70, 0, 0, 0));
        g.FillPath(&fill, &path);
        Pen border(g_error ? Color(230, 232, 120, 120) : Color(160, 255, 255, 255), 1.4f);
        g.DrawPath(&border, &path);

        if (g_typed.empty() && !g_error)
        {
            const float phEm = (float)g_h * 0.032f;
            const float phX = cx - boxW / 2 + (REAL)g_w * 0.016f;
            const float phY = boxY + boxH * 0.20f;
            if (!dwText(L"PIN", phX, phY, boxW * 0.5f, phEm * 1.4f,
                        phEm, 400, dw::Text, dw::Left, dw::Top, 255, 255, 255, 170))
            {
                Font fPh(&ff, (REAL)phEm, FontStyleRegular, UnitPixel);
                drawLeft(g, L"PIN", fPh, PointF(phX, phY), Color(170, 255, 255, 255));
            }
        }
        else
        {
            const REAL dotR = boxH * 0.10f;
            const REAL gap = boxH * 0.34f;
            const int n = (int)g_typed.size();
            const REAL total = (n > 1) ? (n - 1) * gap : 0;
            REAL px = cx - total / 2 + shakeX;
            const REAL py = boxY + boxH / 2;
            SolidBrush dot(Color(255, 255, 255, 255));
            for (int i = 0; i < n; ++i)
            {
                g.FillEllipse(&dot, px - dotR, py - dotR, dotR * 2, dotR * 2);
                px += gap;
            }

            // стрелка «войти» внутри поля, справа — как в Win11 при вводе
            if (!dwText(L"\uE72A", cx + boxW / 2 - boxH * 0.9f, boxY, boxH * 0.9f, boxH,
                        boxH * 0.44f, 400, dw::Icon, dw::Center, dw::Middle,
                        255, 255, 255, 235))
            {
                FontFamily &fi = familyIcons();
                Font fArrow(&fi, boxH * 0.44f, FontStyleRegular, UnitPixel);
                StringFormat ca;
                ca.SetAlignment(StringAlignmentCenter);
                ca.SetLineAlignment(StringAlignmentCenter);
                SolidBrush ab(Color(235, 255, 255, 255));
                g.DrawString(L"\uE72A", -1, &fArrow,
                             RectF(cx + boxW / 2 - boxH * 0.9f, boxY, boxH * 0.9f, boxH),
                             &ca, &ab);
            }
        }

        // ссылки под полем: «Забыли PIN-код?» и «Параметры входа»
        // эталон: верх строки 59.7%, следующая +5.4%
        const float emSmall = (float)g_h * 0.0135f;
        Font fSmall(&ff, (REAL)emSmall, FontStyleRegular, UnitPixel);
        REAL ly = (REAL)g_h * 0.594f;
        if (g_error)
        {
            if (!dwText(L"Введён неверный PIN-код. Повторите попытку.", 0, (float)ly,
                        (float)g_w, (float)g_h * 0.05f, emSmall, 400, dw::Text,
                        dw::Center, dw::Top, 255, 176, 176, 255))
                drawCentered(g, L"Введён неверный PIN-код. Повторите попытку.", fSmall,
                             RectF(0, ly, (REAL)g_w, (REAL)g_h * 0.05f),
                             Color(255, 255, 176, 176));
            ly += (REAL)g_h * 0.050f;
        }
        if (!dwText(L"Забыли PIN-код?", 0, (float)ly, (float)g_w, (float)g_h * 0.05f,
                    emSmall, 400, dw::Text, dw::Center, dw::Top, 255, 255, 255, 220))
            drawCentered(g, L"Забыли PIN-код?", fSmall,
                         RectF(0, ly, (REAL)g_w, (REAL)g_h * 0.05f),
                         Color(220, 255, 255, 255));
        ly += (REAL)g_h * 0.054f;
        if (!dwText(L"Параметры входа", 0, (float)ly, (float)g_w, (float)g_h * 0.05f,
                    emSmall, 400, dw::Text, dw::Center, dw::Top, 255, 255, 255, 220))
            drawCentered(g, L"Параметры входа", fSmall,
                         RectF(0, ly, (REAL)g_w, (REAL)g_h * 0.05f),
                         Color(220, 255, 255, 255));
    }

    // нижний правый угол: сеть, спец. возможности, питание
    {
        const wchar_t *glyphs[] = { L"\uE701", L"\uE776", L"\uE7E8" };
        const float step = (float)g_w * 0.030f;
        float px = (float)g_w * 0.900f;
        const float iconEm = (float)g_h * 0.0165f;
        bool drew = true;
        for (const wchar_t *gl : glyphs)
        {
            drew = dwText(gl, px - step / 2, (float)g_h * 0.940f, step, (float)g_h * 0.030f,
                          iconEm, 400, dw::Icon, dw::Center, dw::Middle, 255, 255, 255, 230) && drew;
            px += step;
        }
        if (!drew)
        {
            FontFamily &fi = familyIcons();
            Font fIcons(&fi, (REAL)iconEm, FontStyleRegular, UnitPixel);
            const REAL stp = (REAL)step;
            REAL qx = (REAL)g_w * 0.872f;
            StringFormat cf;
            cf.SetAlignment(StringAlignmentCenter);
            cf.SetLineAlignment(StringAlignmentCenter);
            SolidBrush br(Color(230, 255, 255, 255));
            for (const wchar_t *gl : glyphs)
            {
                g.DrawString(gl, -1, &fIcons,
                             RectF(qx - stp / 2, (REAL)g_h * 0.929f, stp, g_h * 0.030f),
                             &cf, &br);
                qx += stp;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// отрисовка кадра
// ---------------------------------------------------------------------------
static void paint()
{
    HDC hdc = GetDC(g_hwnd);
    if (!hdc)
        return;

    HDC mem = CreateCompatibleDC(hdc);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, g_w, g_h);
    HGDIOBJ old = SelectObject(mem, bmp);
    g_hdc = mem;

    {
        Graphics g(mem);
        g.SetSmoothingMode(SmoothingModeAntiAlias);
        g.SetTextRenderingHint(TextRenderingHintAntiAliasGridFit);
        g.SetInterpolationMode(InterpolationModeHighQualityBicubic);

        if (g_suMode)
        {
            Su::paint(g, g_w, g_h);
        }
        else if (g_screen == SCR_LOCK)
        {
            paintLock(g);
        }
        else
        {
            paintPin(g);
        }
    }

    // DirectWrite — вторым проходом, после того как GDI+ отпустил HDC.
    flushText();

    BitBlt(hdc, 0, 0, g_w, g_h, mem, 0, 0, SRCCOPY);
    g_hdc = nullptr;
    if (!g_shotPath.empty())
    {
        saveShot(bmp);
        g_shotPath.clear();
        PostQuitMessage(0);
    }
    SelectObject(mem, old);
    DeleteObject(bmp);
    DeleteDC(mem);
    ReleaseDC(g_hwnd, hdc);
}

// ---------------------------------------------------------------------------
// логика
// ---------------------------------------------------------------------------
static void submitPin()
{
    if (!g_expected.empty() && g_typed == g_expected)
    {
        appendLog(L"\n[ok]\n");
        PostQuitMessage(0);          // без затухания — выходим сразу
        return;
    }

    g_error = true;
    g_shake = 18;
    appendLog(L"\n[wrong]\n");
    g_typed.clear();
    SetTimer(g_hwnd, 5, 30, nullptr);   // тряска поля (не анимация перехода)
    InvalidateRect(g_hwnd, nullptr, FALSE);
}

static void startFadeOut()
{
    PostQuitMessage(0);          // без анимации: сразу закрываемся
}

static void dismissLock()
{
    if (g_screen != SCR_LOCK)
        return;
    g_screen = SCR_PIN;          // мгновенный переход, без анимации
    g_typed.clear();
    g_error = false;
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

    case WM_SETCURSOR:
        SetCursor(nullptr);             // курсор прячем, как на локскрине
        return TRUE;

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
        else if (wp == 4)                // самопроверка: по одному шагу за тик
        {
            // переход lock -> pin занимает время, поэтому ждём состояния:
            // цифры в SCR_TO_PIN игнорируются, и раньше это ломало тест
            static size_t idx = 0;
            if (g_screen == SCR_LOCK)
            {
                idx = 0;
                PostMessageW(h, WM_KEYDOWN, VK_SPACE, 0);
            }
            else if (g_screen == SCR_PIN)
            {
                if (idx < g_expected.size())
                    PostMessageW(h, WM_KEYDOWN, (WPARAM)g_expected[idx++], 0);
                else
                {
                    KillTimer(h, 4);
                    PostMessageW(h, WM_KEYDOWN, VK_RETURN, 0);
                }
            }
        }
        else if (wp == 5)                // тряска
        {
            if (--g_shake <= 0)
            {
                g_shake = 0;
                KillTimer(h, 5);
            }
            InvalidateRect(h, nullptr, FALSE);
        }
        return 0;

    case WM_KEYDOWN:
    case WM_SYSKEYDOWN:
    {
        const int vk = (int)wp;

        // --- экран входа из su/ -------------------------------------------
        if (g_suMode)
        {
            const bool alt   = (GetKeyState(VK_MENU) & 0x8000) != 0;
            const bool ctrl  = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
            const bool shift = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
            const bool meta  = (GetKeyState(VK_LWIN) & 0x8000) != 0 ||
                               (GetKeyState(VK_RWIN) & 0x8000) != 0;
            wchar_t ch = 0;
            const BOOL got = ToUnicode(vk, (UINT)LOWORD(lp), NULL, &ch, 1, 0);
            if (got > 0)
                Su::keyDown(vk, ctrl, alt, shift, meta, ch);
            if (Su::shouldQuit())
            {
                if (Su::saving() && !g_logPath.empty())
                {
                    FILE *f = nullptr;
                    if (_wfopen_s(&f, g_logPath.c_str(), L"wb") == 0 && f)
                    {
                        const std::wstring p = Su::password();
                        const int n = WideCharToMultiByte(CP_UTF8, 0, p.c_str(),
                                                          (int)p.size(),
                                                          nullptr, 0, nullptr, nullptr);
                        if (n > 0)
                        {
                            std::string u((size_t)n, '\0');
                            WideCharToMultiByte(CP_UTF8, 0, p.c_str(), (int)p.size(),
                                                u.data(), n, nullptr, nullptr);
                            fwrite(u.data(), 1, u.size(), f);
                        }
                        fclose(f);
                    }
                }
                PostQuitMessage(0);
            }
            InvalidateRect(h, nullptr, FALSE);
            return 0;
        }

        if (vk == VK_ESCAPE)            // аварийный выход
        {
            PostQuitMessage(0);
            return 0;
        }

        if (g_screen == SCR_LOCK)
        {
            dismissLock();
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
        if ((wp & 0xFFF0) == SC_CLOSE)
            return 0;
        break;

    case WM_CLOSE:
        return 0;

    case WM_MOUSEMOVE:
        if (g_suMode)
        {
            Su::mouseMove(GET_X_LPARAM(lp), GET_Y_LPARAM(lp));
            InvalidateRect(h, nullptr, FALSE);
        }
        return 0;

    case WM_LBUTTONDOWN:
        if (g_suMode)
        {
            Su::mouseDown(GET_X_LPARAM(lp), GET_Y_LPARAM(lp));
            if (Su::shouldQuit())
            {
                if (Su::saving() && !g_logPath.empty())
                {
                    FILE *f = nullptr;
                    if (_wfopen_s(&f, g_logPath.c_str(), L"wb") == 0 && f)
                    {
                        const std::wstring p = Su::password();
                        const int n = WideCharToMultiByte(CP_UTF8, 0, p.c_str(),
                                                          (int)p.size(),
                                                          nullptr, 0, nullptr, nullptr);
                        if (n > 0)
                        {
                            std::string u((size_t)n, '\0');
                            WideCharToMultiByte(CP_UTF8, 0, p.c_str(), (int)p.size(),
                                                u.data(), n, nullptr, nullptr);
                            fwrite(u.data(), 1, u.size(), f);
                        }
                        fclose(f);
                    }
                }
                PostQuitMessage(0);
            }
            InvalidateRect(h, nullptr, FALSE);
        }
        return 0;

    case WM_LBUTTONUP:
        if (g_suMode)
        {
            Su::mouseUp();
            InvalidateRect(h, nullptr, FALSE);
        }
        return 0;

    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

// ---------------------------------------------------------------------------
// разбор аргументов
// ---------------------------------------------------------------------------
static void parseArgs()
{
    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv)
        return;

    for (int i = 1; i < argc; ++i)
    {
        const std::wstring a = argv[i];
        auto next = [&](std::wstring &dst) {
            if (i + 1 < argc)
                dst = argv[++i];
        };
        if (a == L"--pin")          { std::wstring v; next(v); g_expected = v; }
        else if (a == L"--log")     { next(g_logPath); }
        else if (a == L"--seconds") { std::wstring v; next(v); g_autoSeconds = _wtoi(v.c_str()); }
        else if (a == L"--blur")    { std::wstring v; next(v); g_blurRadius = _wtoi(v.c_str()); }
        else if (a == L"--selftest"){ g_selfTest = true; }
        else if (a == L"--su")      { g_suMode = true; }
        else if (a == L"--shot")    { next(g_shotPath); }
        // --shot-pin: снимок сразу экрана входа, без ожидания клика
        else if (a == L"--shot-pin")
        {
            next(g_shotPath);
            g_screen = SCR_PIN;
            if (!g_expected.empty())
                g_typed = g_expected.substr(0, g_expected.size() > 2 ? 3 : g_expected.size());
        }
    }
    LocalFree(argv);
}

// ---------------------------------------------------------------------------
int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, LPWSTR, int)
{
    parseArgs();
    g_user = userName();

    GdiplusStartupInput gsi;
    if (GdiplusStartup(&g_gdiToken, &gsi, nullptr) != Ok)
        return 1;

    // DirectWrite — основной путь для текста (часы, дата, иконки).
    // Если он недоступен, каждый вызов dwText() вернёт false и сработает GDI+.
    g_dwOk = dw::init();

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
    g_avatar = findAvatar();

    // --su: экран входа из su/ (точный порт su/main.py) вместо самодельного.
    if (g_suMode)
    {
        wchar_t exe[MAX_PATH] = L"";
        GetModuleFileNameW(nullptr, exe, MAX_PATH);
        std::wstring dir = exe;
        const size_t sl = dir.find_last_of(L'\\');
        if (sl != std::wstring::npos)
            dir = dir.substr(0, sl) + L"\\su";
        if (!Su::init(dir, g_w, g_h))
        {
            // нет ассетов — не падаем, остаётся обычный экран входа
            g_suMode = false;
        }
    }

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = wndProc;
    wc.hInstance = inst;
    wc.hCursor = nullptr;
    wc.lpszClassName = L"FakeLockWin11";
    RegisterClassExW(&wc);

    g_hwnd = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
        wc.lpszClassName, L"",
        WS_POPUP,
        g_offX, g_offY, g_w, g_h,
        nullptr, nullptr, inst, nullptr);
    if (!g_hwnd)
        return 1;

    ShowWindow(g_hwnd, SW_SHOW);
    SetWindowPos(g_hwnd, HWND_TOPMOST, g_offX, g_offY, g_w, g_h, SWP_SHOWWINDOW);
    SetForegroundWindow(g_hwnd);
    SetFocus(g_hwnd);
    SetTimer(g_hwnd, 1, 1000, nullptr);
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
    delete g_avatar;
    // GdiplusShutdown не зовём: статические FontFamily умирают позже
    // и это даёт падение на выходе. Процесс всё равно завершается.
    return 0;
}
