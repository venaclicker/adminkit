#include "dwtext.h"

#include <d2d1.h>
#include <dwrite.h>
#include <wrl/client.h>
#include <cmath>
#include <vector>

using Microsoft::WRL::ComPtr;

namespace {

ComPtr<IDWriteFactory> g_factory;
ComPtr<ID2D1Factory> g_d2d;
ComPtr<ID2D1DCRenderTarget> g_rt;
ComPtr<ID2D1SolidColorBrush> g_brush;
std::wstring g_familyCache[3];   // 0 — display light, 1 — ui regular, 2 — icons
bool g_ready = false;

std::wstring resolveFamily(dw::Kind kind, int weight, int *outWeight)
{
    switch (kind)
    {
    case dw::Icon:
        if (!g_familyCache[2].empty())
        {
            if (outWeight) *outWeight = 400;
            return g_familyCache[2];
        }
        // Win11 использует Segoe Fluent Icons; MDL2 — запасной для Win10
        {
            static bool checked = false;
            static bool haveFluent = false;
            static bool haveMd = false;
            if (!checked)
            {
                checked = true;
                ComPtr<IDWriteFontCollection> col;
                if (SUCCEEDED(g_factory->GetSystemFontCollection(&col)) && col)
                {
                    UINT32 idx = 0;
                    BOOL exists = FALSE;
                    haveFluent = SUCCEEDED(col->FindFamilyName(L"Segoe Fluent Icons", &idx, &exists)) && exists;
                    exists = FALSE;
                    haveMd = SUCCEEDED(col->FindFamilyName(L"Segoe MDL2 Assets", &idx, &exists)) && exists;
                }
            }
            if (haveFluent)
                g_familyCache[2] = L"Segoe Fluent Icons";
            else if (haveMd)
                g_familyCache[2] = L"Segoe MDL2 Assets";
            else
                g_familyCache[2] = L"Segoe UI Symbol";
        }
        if (outWeight) *outWeight = 400;
        return g_familyCache[2];

    case dw::Text:
    default:
    {
        // часы (weight <= 300): Segoe UI Variable Display / Light; иначе Segoe UI
        const int slot = (weight <= 300) ? 0 : 1;
        if (!g_familyCache[slot].empty())
        {
            if (outWeight) *outWeight = weight;
            return g_familyCache[slot];
        }

        ComPtr<IDWriteFontCollection> col;
        if (SUCCEEDED(g_factory->GetSystemFontCollection(&col)) && col)
        {
            auto has = [&](const wchar_t *name) -> bool {
                UINT32 idx = 0;
                BOOL exists = FALSE;
                return SUCCEEDED(col->FindFamilyName(name, &idx, &exists)) && exists;
            };

            if (weight <= 300)
            {
                if (has(L"Segoe UI Variable Display"))
                {
                    g_familyCache[slot] = L"Segoe UI Variable Display";
                }
                else if (has(L"Segoe UI Light"))
                {
                    g_familyCache[slot] = L"Segoe UI Light";
                }
                else if (has(L"Segoe UI"))
                {
                    g_familyCache[slot] = L"Segoe UI";
                }
                else
                {
                    g_familyCache[slot] = L"Arial";
                }
            }
            else
            {
                g_familyCache[slot] = has(L"Segoe UI") ? L"Segoe UI" : L"Arial";
            }
        }
        if (outWeight) *outWeight = weight;
        return g_familyCache[slot];
    }
    }
}

bool ensureTarget(HDC hdc)
{
    if (!g_factory)
        return false;

    if (!g_rt)
    {
        if (!g_d2d)
        {
            D2D1_FACTORY_OPTIONS opts{};
            if (FAILED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED,
                                         __uuidof(ID2D1Factory), &opts, &g_d2d)) || !g_d2d)
                return false;
        }

        D2D1_RENDER_TARGET_PROPERTIES props = D2D1::RenderTargetProperties(
            D2D1_RENDER_TARGET_TYPE_DEFAULT,
            D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED),
            96.0f, 96.0f,          // ровно DIP=пиксель, без масштаба DPI монитора
            D2D1_RENDER_TARGET_USAGE_GDI_COMPATIBLE,
            D2D1_FEATURE_LEVEL_DEFAULT);
        if (FAILED(g_d2d->CreateDCRenderTarget(&props, &g_rt)) || !g_rt)
            return false;
    }

    RECT rc = { 0, 0, 1, 1 };
    RECT window{};
    HWND hwnd = WindowFromDC(hdc);
    if (hwnd) GetClientRect(hwnd, &window);
    if (window.right > window.left && window.bottom > window.top)
        rc = window;
    else { GetClipBox(hdc, &rc); if (rc.right <= rc.left) { rc.right = 1; } if (rc.bottom <= rc.top) rc.bottom = 1; }

    if (FAILED(g_rt->BindDC(hdc, &rc)))
        return false;
    return true;
}

} // namespace

namespace dw {

bool init()
{
    if (g_ready)
        return true;

    DWRITE_FACTORY_TYPE type = DWRITE_FACTORY_TYPE_SHARED;
    IUnknown *unk = nullptr;
    if (FAILED(DWriteCreateFactory(type, __uuidof(IDWriteFactory), &unk)) || !unk)
        return false;
    if (FAILED(unk->QueryInterface(IID_PPV_ARGS(g_factory.GetAddressOf()))))
    {
        unk->Release();
        return false;
    }
    unk->Release();

    g_ready = true;
    return true;
}

void shutdown()
{
    g_brush.Reset();
    g_rt.Reset();
    g_factory.Reset();
    g_familyCache[0].clear();
    g_familyCache[1].clear();
    g_familyCache[2].clear();
    g_ready = false;
}

bool text(HDC hdc, const std::wstring &s,
          float x, float y, float w, float h,
          float emPx, int weight, Kind kind, HAlign ha, VAlign va,
          BYTE r, BYTE g, BYTE b, BYTE alpha,
          float offsetX, float offsetY)
{
    if (!g_ready || s.empty())
        return false;
    if (!ensureTarget(hdc))
        return false;

    int realWeight = weight;
    const std::wstring fam = resolveFamily(kind, weight, &realWeight);

    ComPtr<IDWriteTextFormat> fmt;
    if (FAILED(g_factory->CreateTextFormat(fam.c_str(), nullptr,
                                           static_cast<DWRITE_FONT_WEIGHT>(realWeight),
                                           DWRITE_FONT_STYLE_NORMAL,
                                           DWRITE_FONT_STRETCH_NORMAL,
                                           emPx, L"", fmt.GetAddressOf())) || !fmt)
        return false;

    fmt->SetTextAlignment(ha == dw::Center ? DWRITE_TEXT_ALIGNMENT_CENTER
                                           : ha == dw::Right ? DWRITE_TEXT_ALIGNMENT_TRAILING
                                                             : DWRITE_TEXT_ALIGNMENT_LEADING);
    fmt->SetParagraphAlignment(va == dw::Middle ? DWRITE_PARAGRAPH_ALIGNMENT_CENTER
                                                : va == dw::Bottom ? DWRITE_PARAGRAPH_ALIGNMENT_FAR
                                                                   : DWRITE_PARAGRAPH_ALIGNMENT_NEAR);
    fmt->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);

    // D2D рисует премультиплицированным цветом
    const float a = alpha / 255.0f;
    const D2D1_COLOR_F col = D2D1::ColorF(r / 255.0f * a, g / 255.0f * a, b / 255.0f * a, a);

    if (!g_brush)
    {
        if (FAILED(g_rt->CreateSolidColorBrush(col, g_brush.GetAddressOf())) || !g_brush)
            return false;
    }
    else
    {
        g_brush->SetColor(col);
    }

    ComPtr<IDWriteTextLayout> layout;
    if (FAILED(g_factory->CreateTextLayout(s.c_str(), (UINT32)s.size(), fmt.Get(),
                                           w, h, layout.GetAddressOf())) || !layout)
        return false;

    g_rt->BeginDraw();
    g_rt->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);
    g_rt->DrawTextLayout(D2D1::Point2F(x + offsetX, y + offsetY), layout.Get(),
                         g_brush.Get(), D2D1_DRAW_TEXT_OPTIONS_ENABLE_COLOR_FONT);
    const HRESULT hr = g_rt->EndDraw();
    return SUCCEEDED(hr);
}

float measure(HDC hdc, const std::wstring &s, float emPx, int weight, Kind kind)
{
    if (!g_ready || s.empty())
        return 0.0f;
    if (!ensureTarget(hdc))
        return 0.0f;

    int realWeight = weight;
    const std::wstring fam = resolveFamily(kind, weight, &realWeight);

    ComPtr<IDWriteTextFormat> fmt;
    if (FAILED(g_factory->CreateTextFormat(fam.c_str(), nullptr,
                                           static_cast<DWRITE_FONT_WEIGHT>(realWeight),
                                           DWRITE_FONT_STYLE_NORMAL,
                                           DWRITE_FONT_STRETCH_NORMAL,
                                           emPx, L"", &fmt)) || !fmt)
        return 0.0f;
    fmt->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);

    ComPtr<IDWriteTextLayout> layout;
    if (FAILED(g_factory->CreateTextLayout(s.c_str(), (UINT32)s.size(), fmt.Get(),
                                           4096.0f, 4096.0f, &layout)) || !layout)
        return 0.0f;

    DWRITE_TEXT_METRICS tm{};
    if (FAILED(layout->GetMetrics(&tm)))
        return 0.0f;
    return tm.widthIncludingTrailingWhitespace;
}

} // namespace dw
