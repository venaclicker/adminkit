// dwtext.h — рисование текста через DirectWrite на GDI-HDC (как в Win11).
//
// GDI+ (GdipDrawString) рендерит текст своим антиалиасингом и своими
// метриками — часы и дата заметно отличаются от системных. Windows 11 рисует
// локскрин DirectWrite'ом, поэтому здесь тот же путь: DWriteFactory ->
// IDWriteTextFormat -> IDWriteTextLayout -> DrawTextLayout на HDC.
//
// API: один вызов dw_text(hdc, text, x, y, w, h, fontFamily, emPx, weight,
//                        familyKind, hAlign, vAlign, rgb, alpha)
#pragma once

#include <windows.h>
#include <d2d1.h>
#include <dwrite.h>
#include <string>

#pragma comment(lib, "dwrite.lib")
#pragma comment(lib, "d2d1.lib")

namespace dw {

enum Kind { Text = 0, Icon = 1 };   // Icon = Segoe MDL2/Symbol glyph run

enum HAlign { Left = 0, Center = 1, Right = 2 };
enum VAlign { Top = 0, Middle = 1, Bottom = 2 };

// Инициализация (один раз). true — DirectWrite доступен.
bool init();
void shutdown();

// Рисует текст в прямоугольник HDC. Возвращает true при успехе.
// Если DirectWrite недоступен — false (вызывающий откатывается на GDI+).
bool text(HDC hdc, const std::wstring &s,
          float x, float y, float w, float h,
          float emPx, int weight /*400=regular,300=light,600=semibold*/,
          Kind kind, HAlign ha, VAlign va,
          BYTE r, BYTE g, BYTE b, BYTE alpha = 255,
          float offsetX = 0.0f, float offsetY = 0.0f);

// Ширина строки без рисования (для ручного выравнивания).
float measure(HDC hdc, const std::wstring &s, float emPx, int weight, Kind kind);

} // namespace dw
