#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <objidl.h>
#include <gdiplus.h>
#include <string>

// Экран входа — точный порт su/main.py (pygame) на GDI+.
// Ассеты берутся из <exe>\su\ (fon, pole/polen, av, strelka, glaz, pit, chel,
// wf, t). Логика и раскладка повторяют оригинал: те же размеры, порядок
// отрисовки, ховеры, курсор, язык РУС/ENG, сохранение в lel.txt.
namespace Su {

// dir — папка с ассетами (обычно <exe>\su). false — ассетов нет.
bool init(const std::wstring &dir, int screenW, int screenH);

void paint(Gdiplus::Graphics &g, int w, int h);

void mouseMove(int x, int y);
void mouseDown(int x, int y);
void mouseUp();

// Обработка клавиши; возвращает true, если клавиша обработана экраном.
bool keyDown(int vk, bool ctrl, bool alt, bool shift, bool meta, wchar_t ch);

void refreshLayout();

bool shouldQuit();          // Esc или успешное сохранение
void clearQuit();

bool saving();              // только что нажали «стрелку» — сохранить
std::wstring password();

} // namespace Su
