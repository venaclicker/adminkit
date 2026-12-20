#include "suscreen.h"

#include <gdiplus.h>
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <vector>

using namespace Gdiplus;

namespace {

// ---------------------------------------------------------------------------
// ассеты
// ---------------------------------------------------------------------------
std::wstring g_dir;
Bitmap *g_fon = nullptr;
Bitmap *g_poleN = nullptr, *g_poleH = nullptr;
Bitmap *g_av = nullptr;
Bitmap *g_strN = nullptr, *g_strH = nullptr;
Bitmap *g_glazN = nullptr, *g_glazH = nullptr;
Bitmap *g_pitN = nullptr, *g_pitH = nullptr;
Bitmap *g_chelN = nullptr, *g_chelH = nullptr;
Bitmap *g_wfN = nullptr, *g_wfH = nullptr;
Bitmap *g_t = nullptr;

bool g_ready = false;
int  g_sw = 0, g_sh = 0;

// состояние ввода (как в main.py)
std::wstring g_pwd;
bool  g_show = false;
bool  g_pAct = false;
bool  g_quit = false;
bool  g_save = false;
std::wstring g_layout = L"РУС";

int   g_mx = 0, g_my = 0;
DWORD g_actTick = 0;

// раскладка
RectF r_pole, r_str, r_glaz, r_pit, r_chel, r_wf, r_lang, r_title, r_ava;
RectF h_str, h_glaz, h_pit, h_chel, h_wf, h_lang;   // ховер-зоны (видимые)
float g_dotW = 14, g_dotH = 14;
Font *g_fName = nullptr, *g_fSmall = nullptr, *g_fPlace = nullptr;
float g_nameW = 124.0f;      // ширина «Home-PC» в Segoe UI Bold 28
float g_chH = 18.0f;         // высота «П» в Segoe UI Semilight 18

// ---------------------------------------------------------------------------
// загрузка и обработка картинок (аналоги load/crop/cpair/smoothscale)
// ---------------------------------------------------------------------------
Bitmap *loadPng(const std::wstring &name)
{
    const std::wstring p = g_dir + L"\\" + name + L".png";
    Bitmap *b = new Bitmap(p.c_str());
    if (b->GetLastStatus() != Ok)
    {
        delete b;
        return nullptr;
    }
    return b;
}

// get_bounding_rect(): прямоугольник непрозрачных пикселей
Rect boundingRect(Bitmap *b)
{
    if (!b)
        return Rect(0, 0, 0, 0);
    const int w = (int)b->GetWidth(), h = (int)b->GetHeight();
    int minX = w, minY = h, maxX = -1, maxY = -1;
    Rect lock(0, 0, w, h);
    BitmapData data;
    if (b->LockBits(&lock, ImageLockModeRead, PixelFormat32bppARGB, &data) != Ok)
        return Rect(0, 0, w, h);
    for (int y = 0; y < h; ++y)
    {
        const BYTE *row = (const BYTE *)data.Scan0 + y * data.Stride;
        for (int x = 0; x < w; ++x)
        {
            if (row[x * 4 + 3] > 8)
            {
                if (x < minX) minX = x;
                if (x > maxX) maxX = x;
                if (y < minY) minY = y;
                if (y > maxY) maxY = y;
            }
        }
    }
    b->UnlockBits(&data);
    if (maxX < 0)
        return Rect(0, 0, w, h);
    return Rect(minX, minY, maxX - minX + 1, maxY - minY + 1);
}

// subsurface: копия области
Bitmap *sub(Bitmap *src, const Rect &r)
{
    Rect clip(r.X, r.Y,
              std::min(r.Width, (int)src->GetWidth() - r.X),
              std::min(r.Height, (int)src->GetHeight() - r.Y));
    if (clip.X < 0) clip.X = 0;
    if (clip.Y < 0) clip.Y = 0;
    Bitmap *out = new Bitmap(clip.Width, clip.Height, PixelFormat32bppPARGB);
    Graphics g(out);
    g.DrawImage(src, Rect(0, 0, clip.Width, clip.Height), clip.X, clip.Y,
                clip.Width, clip.Height, UnitPixel);
    return out;
}

// cpair(sn, sh): обе режутся по объединённому bbox
void cpair(Bitmap *&n, Bitmap *&h)
{
    const Rect bn = boundingRect(n);
    const Rect bh = boundingRect(h);
    const int left = std::min(bn.X, bh.X);
    const int top = std::min(bn.Y, bh.Y);
    const int right = std::max(bn.X + bn.Width, bh.X + bh.Width);
    const int bottom = std::max(bn.Y + bn.Height, bh.Y + bh.Height);
    const Rect u(left, top, right - left, bottom - top);

    Bitmap *n2 = sub(n, u);
    Bitmap *h2 = sub(h, u);
    delete n;
    delete h;
    n = n2;
    h = h2;
}

// smoothscale: перерисовка в новый размер
Bitmap *scaleTo(Bitmap *src, int w, int h)
{
    if (!src || w <= 0 || h <= 0)
        return src;
    Bitmap *out = new Bitmap(w, h, PixelFormat32bppPARGB);
    Graphics g(out);
    g.SetInterpolationMode(InterpolationModeHighQualityBicubic);
    g.SetPixelOffsetMode(PixelOffsetModeHighQuality);
    g.DrawImage(src, Rect(0, 0, w, h));
    delete src;
    return out;
}

// ---------------------------------------------------------------------------
// раскладка — дословный перенос main.py (1920x1080 даёт 372x50 поле и т.д.)
// ---------------------------------------------------------------------------
void layout()
{
    if (!g_ready)
        return;

    const int SW = g_sw, SH = g_sh;

    // pw, ph = ts.get_width()*3, max(36, p_img.get_height()-6)
    const float pw = g_nameW * 3.0f;
    const float ph = std::max(36.0f, (float)g_poleN->GetHeight() - 6.0f);

    // pr = p_img.get_rect(center=(SW//2, SH//2+100))
    r_pole = RectF(SW / 2.0f - pw / 2.0f, SH / 2.0f + 100.0f - ph / 2.0f, pw, ph);

    // tr = ts.get_rect(midbottom=(pr.centerx, pr.top-17))
    const float trW = g_nameW, trH = (float)g_fName->GetHeight(nullptr);
    r_title = RectF(r_pole.X + r_pole.Width / 2.0f - trW / 2.0f,
                    r_pole.Y - 17.0f - trH, trW, trH);

    // av_r = av.get_rect(midbottom=(tr.centerx, tr.top-18))
    r_ava = RectF(r_title.X + r_title.Width / 2.0f - g_av->GetWidth() / 2.0f,
                  r_title.Y - 18.0f - g_av->GetHeight(),
                  (float)g_av->GetWidth(), (float)g_av->GetHeight());

    // sr = sn.get_rect(midright=(pr.right-12, pr.centery))
    // стрелка — поверхность фиксированного размера, чернила внутри
    r_str = RectF(r_pole.X + r_pole.Width - 12.0f - g_strN->GetWidth(),
                  r_pole.Y + (r_pole.Height - g_strN->GetHeight()) / 2.0f,
                  (float)g_strN->GetWidth(), (float)g_strN->GetHeight());
    h_str = RectF(r_str.X, r_str.Y, 35.0f, 35.0f);

    // gr = gn.get_rect(midright=(sr.left-10, pr.centery))
    r_glaz = RectF(r_str.X - 10.0f - g_glazN->GetWidth(),
                   r_pole.Y + (r_pole.Height - g_glazN->GetHeight()) / 2.0f,
                   (float)g_glazN->GetWidth(), (float)g_glazN->GetHeight());
    h_glaz = RectF(r_glaz.X, r_glaz.Y, 35.0f, 35.0f);

    // иконки в углу: wf, chel, pit справа налево
    // dx = cx - vn.right, dy = SH - inm.get_height() - 25; vr = (dx+vn.left, dy+vn.top)
    float cx = (float)SW - 55.0f;
    auto placeIcon = [&](Bitmap *imm, RectF &drawR, RectF &hitR) {
        const Rect vn = boundingRect(imm);
        const float dx = cx - (float)(vn.X + vn.Width);
        const float dy = (float)SH - (float)imm->GetHeight() - 25.0f;
        drawR = RectF(dx, dy, (float)imm->GetWidth(), (float)imm->GetHeight());
        hitR = RectF(dx + vn.X, dy + vn.Y, (float)vn.Width, (float)vn.Height);
        cx = hitR.X - 36.0f;
    };
    placeIcon(g_wfN, r_wf, h_wf);
    placeIcon(g_chelN, r_chel, h_chel);
    placeIcon(g_pitN, r_pit, h_pit);

    // lr = Rect(0,0,35,35); lr.midright = (wf_vr.left-36, wf_vr.centery)
    r_lang = RectF(h_wf.X - 36.0f - 35.0f,
                   h_wf.Y + h_wf.Height / 2.0f - 17.5f, 35.0f, 35.0f);
    h_lang = r_lang;

    // точка: crop + smoothscale /1.15
    g_dotW = std::max(3.0f, std::round((float)boundingRect(g_t).Width / 1.15f));
    g_dotH = std::max(3.0f, std::round((float)boundingRect(g_t).Height / 1.15f));
}

} // namespace

// ---------------------------------------------------------------------------
namespace Su {

bool init(const std::wstring &dir, int screenW, int screenH)
{
    g_dir = dir;
    g_sw = screenW;
    g_sh = screenH;

    g_fon = loadPng(L"fon");
    g_poleN = loadPng(L"pole");
    g_poleH = loadPng(L"polen");
    g_av = loadPng(L"av");
    g_strN = loadPng(L"strelka");
    g_strH = loadPng(L"strelkan");
    g_glazN = loadPng(L"glaz");
    g_glazH = loadPng(L"glazn");
    g_pitN = loadPng(L"pit");
    g_pitH = loadPng(L"pitn");
    g_chelN = loadPng(L"chel");
    g_chelH = loadPng(L"cheln");
    g_wfN = loadPng(L"wf");
    g_wfH = loadPng(L"wfn");
    g_t = loadPng(L"t");

    if (!g_fon || !g_poleN || !g_av || !g_strN || !g_glazN ||
        !g_pitN || !g_chelN || !g_wfN || !g_t)
        return false;

    // фон на весь экран
    g_fon = scaleTo(g_fon, screenW, screenH);

    // пары normal/hover
    cpair(g_poleN, g_poleH);
    cpair(g_strN, g_strH);
    cpair(g_glazN, g_glazH);
    cpair(g_pitN, g_pitH);
    cpair(g_chelN, g_chelH);
    cpair(g_wfN, g_wfH);

    // точка: crop + smoothscale /1.15
    {
        const Rect tb = boundingRect(g_t);
        Bitmap *c = sub(g_t, tb);
        delete g_t;
        g_t = scaleTo(c, std::max(3, (int)std::round(tb.Width / 1.15f)),
                         std::max(3, (int)std::round(tb.Height / 1.15f)));
    }

    // аватар: crop + smoothscale /1.18
    {
        const Rect ab = boundingRect(g_av);
        Bitmap *c = sub(g_av, ab);
        delete g_av;
        g_av = scaleTo(c, std::max(10, (int)std::round(ab.Width / 1.18f)),
                          std::max(10, (int)std::round(ab.Height / 1.18f)));
    }

    // шрифты как в main.py
    FontFamily famName(L"Segoe UI");
    g_fName = new Font(&famName, 28.0f, FontStyleBold, UnitPixel);

    FontFamily famPlace(L"Segoe UI Semilight");
    g_fPlace = new Font(&famPlace, 18.0f, FontStyleRegular, UnitPixel);

    FontFamily famSmall(L"Segoe UI");
    g_fSmall = new Font(&famSmall, 13.0f, FontStyleBold, UnitPixel);

    // ts = ft.render("Home-PC", ...) — ширина нужна для pw = w*3
    {
        Bitmap tmp(8, 8);
        Graphics gr(&tmp);
        const wchar_t *nm = L"Home-PC";
        RectF box;
        gr.MeasureString(nm, -1, g_fName, PointF(0, 0), &box);
        g_nameW = std::ceil(box.Width);

        RectF cbox;
        gr.MeasureString(L"П", -1, g_fPlace, PointF(0, 0), &cbox);
        g_chH = std::ceil(cbox.Height);
    }

    g_ready = true;
    layout();
    return true;
}

void paint(Graphics &g, int w, int h)
{
    if (!g_ready)
        return;

    g.SetInterpolationMode(InterpolationModeHighQualityBicubic);
    g.SetSmoothingMode(SmoothingModeAntiAlias);
    g.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);

    // 1) фон
    g.DrawImage(g_fon, 0, 0, w, h);

    // 2) язык
    {
        const bool hov = h_lang.Contains((float)g_mx, (float)g_my);
        if (hov)
        {
            SolidBrush hovered(Color(35, 255, 255, 255));
            g.FillRectangle(&hovered, r_lang);
        }
        StringFormat cf;
        cf.SetAlignment(StringAlignmentCenter);
        cf.SetLineAlignment(StringAlignmentCenter);
        SolidBrush white(Color(255, 255, 255, 255));
        if (g_fSmall)
            g.DrawString(g_layout.c_str(), -1, g_fSmall, r_lang, &cf, &white);
    }

    // 3) иконки в углу
    {
        g.DrawImage(h_pit.Contains((float)g_mx, (float)g_my) ? g_pitH : g_pitN, r_pit);
        g.DrawImage(h_chel.Contains((float)g_mx, (float)g_my) ? g_chelH : g_chelN, r_chel);
        g.DrawImage(h_wf.Contains((float)g_mx, (float)g_my) ? g_wfH : g_wfN, r_wf);
    }

    // 4) аватар
    g.DrawImage(g_av, r_ava);

    // 5) поле
    g.DrawImage(g_pAct ? g_poleH : g_poleN, r_pole);

    // 6) имя
    {
        StringFormat cf;
        cf.SetAlignment(StringAlignmentCenter);
        cf.SetLineAlignment(StringAlignmentCenter);
        SolidBrush white(Color(255, 255, 255, 255));
        if (g_fName)
            g.DrawString(L"Home-PC", -1, g_fName, r_title, &cf, &white);
    }

    // 7) содержимое поля
    const float cxLeft = r_pole.X + 14.0f;
    const float cyMid = r_pole.Y + r_pole.Height / 2.0f;
    {
        StringFormat ml;
        ml.SetAlignment(StringAlignmentNear);
        ml.SetLineAlignment(StringAlignmentCenter);
        SolidBrush white(Color(255, 255, 255, 255));

        if (g_pwd.empty())
        {
            if (g_fPlace)
                g.DrawString(L"Пароль", -1, g_fPlace,
                             RectF(cxLeft, r_pole.Y, r_pole.Width, r_pole.Height), &ml, &white);
        }
        else if (g_show)
        {
            if (g_fPlace)
                g.DrawString(g_pwd.c_str(), -1, g_fPlace,
                             RectF(cxLeft, r_pole.Y, r_pole.Width, r_pole.Height), &ml, &white);
        }
        else
        {
            const float dsp = g_dotW + 4.0f;
            for (size_t i = 0; i < g_pwd.size(); ++i)
            {
                g.DrawImage(g_t, RectF(cxLeft + i * dsp,
                                       cyMid + g_chH / 2.0f - g_dotH,
                                       g_dotW, g_dotH));
            }
        }

        // глаз
        if (!g_pwd.empty())
        {
            const bool hov = h_glaz.Contains((float)g_mx, (float)g_my);
            g.DrawImage(hov ? g_glazH : g_glazN, r_glaz);
        }

        // каретка
        if (g_pAct && (GetTickCount() / 800) % 2 == 0)
        {
            float curX = cxLeft;
            if (!g_pwd.empty())
            {
                if (g_show)
                {
                    RectF box;
                    g.MeasureString(g_pwd.c_str(), -1, g_fPlace, PointF(0, 0), &box);
                    curX = cxLeft + box.Width + 2.0f;
                }
                else
                {
                    curX = cxLeft + g_pwd.size() * (g_dotW + 4.0f);
                }
            }
            SolidBrush caret(Color(255, 255, 255, 255));
            g.FillRectangle(&caret, curX, cyMid - g_chH / 2.0f + 2.0f, 1.0f, g_chH);
        }
    }

    // 8) стрелка
    {
        const bool hov = h_str.Contains((float)g_mx, (float)g_my);
        g.DrawImage(hov ? g_strH : g_strN, r_str);
    }
}

void mouseMove(int x, int y)
{
    g_mx = x;
    g_my = y;
}

void mouseDown(int x, int y)
{
    g_mx = x;
    g_my = y;
    if (!g_ready)
        return;

    if (h_str.Contains((float)x, (float)y))
    {
        g_save = true;
        g_quit = true;
    }
    else if (!g_pwd.empty() && h_glaz.Contains((float)x, (float)y))
    {
        g_show = true;
    }
    else if (h_lang.Contains((float)x, (float)y))
    {
        g_layout = (g_layout == L"РУС") ? L"ENG" : L"РУС";
    }
    else if (r_pole.Contains((float)x, (float)y))
    {
        g_pAct = true;
        g_actTick = GetTickCount();
    }
}

void mouseUp()
{
    g_show = false;
}

bool keyDown(int vk, bool ctrl, bool alt, bool shift, bool meta, wchar_t ch)
{
    if (!g_ready)
        return false;

    if (vk == VK_ESCAPE)
    {
        g_quit = true;
        return true;
    }

    // переключение раскладки: Alt+Shift / Shift+Alt / Win+Space
    if ((alt && (vk == VK_SHIFT || vk == VK_LSHIFT || vk == VK_RSHIFT)) ||
        (shift && (vk == VK_MENU || vk == VK_LMENU || vk == VK_RMENU)) ||
        (meta && vk == VK_SPACE))
    {
        g_layout = (g_layout == L"РУС") ? L"ENG" : L"РУС";
        return true;
    }

    if (vk == VK_RETURN)
    {
        g_save = true;
        g_quit = true;
        return true;
    }

    if (!g_pAct)
        return false;

    if (vk == VK_BACK)
    {
        if (!g_pwd.empty())
        {
            g_pwd.pop_back();
            if (g_pwd.empty())
                g_show = false;
        }
        return true;
    }

    if (ch >= 32 && g_pwd.size() < 26)
    {
        // перевод в другую раскладку как str.maketrans в main.py
        static const std::wstring EN =
            L"`qwertyuiop[]asdfghjkl;'zxcvbnm,./~QWERTYUIOP{}ASDFGHJKL:\"ZXCVBNM<>?";
        static const std::wstring RU =
            L"ёйцукенгшщзхъфывапролджэячсмитьбю.ЁЙЦУКЕНГШЩЗХЪФЫВАПРОЛДЖЭЯЧСМИТЬБЮ,";
        wchar_t c = ch;
        if (g_layout == L"РУС")
        {
            const size_t i = EN.find(ch);
            if (i != std::wstring::npos && i < RU.size())
                c = RU[i];
        }
        else
        {
            const size_t i = RU.find(ch);
            if (i != std::wstring::npos && i < EN.size())
                c = EN[i];
        }
        g_pwd += c;
        return true;
    }
    return false;
}

void refreshLayout()
{
    layout();
}

bool shouldQuit() { return g_quit; }
void clearQuit()  { g_quit = false; }

bool saving() { return g_save; }

std::wstring password()
{
    return g_pwd;
}

} // namespace Su
