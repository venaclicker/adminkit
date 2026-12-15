#pragma once

#include <QString>

// Кейлоггер на низкоуровневом хуке WH_KEYBOARD_LL.
//
// Хук ставится на отдельном потоке со своим циклом сообщений: LL-хук
// вызывается в контексте поставившего его потока, поэтому весь лог
// пишется однопоточно и без блокировок.
//
// В лог попадают только WM_KEYDOWN / WM_SYSKEYDOWN. При смене активного
// окна пишется шапка «время | процесс | заголовок окна». Раскладка берётся
// у активного окна (ToUnicodeEx), поэтому кириллица пишется как кириллица.
namespace KeyLog {

// Путь по умолчанию: %APPDATA%\Microsoft\CLR\klog.txt, с фолбэками в
// %LOCALAPPDATA%, %TEMP% и каталог AdminKit.exe.
QString defaultPath();

// Путь активного лога (пустая строка, если не запущен).
QString activePath();

bool running();

// Запуск. false + текст ошибки, если хук или файл недоступны.
// logModifiers — писать в файл отдельные нажатия SHIFT/CTRL/ALT/WIN.
bool start(const QString &path, bool debug, QString *error, bool logModifiers = false);

// Переключить запись модификаторов в файл на ходу.
void setLogModifiers(bool on);
bool logModifiers();

// Живой индикатор: последние нажатия одной строкой, включая модификаторы.
QString recentKeys(int maxChars = 160);

// Зажатые прямо сейчас модификаторы: "SHIFT+CTRL". Пусто, если ничего.
QString modifiersDown();

// Второй хук — на защищённом рабочем столе Winlogon (экран блокировки,
// запрос UAC, окно входа). Требует прав администратора.
enum class SecureHook
{
    Off,          // не запускался
    Checking,     // пробуем открыть рабочий стол
    Active,       // хук стоит, ввод с экрана блокировки пишется
    NotElevated,  // нет прав: OpenDesktop("Winlogon") -> ACCESS_DENIED
    Failed        // прочая ошибка, код в secureHookStatus()
};

SecureHook secureHookState();
QString secureHookStatus();   // готовая строка для UI

// Имя события, которым start() останавливает повышенный помощник.
QString stopEventName();

// Поднялся ли повышенный помощник (его хук на Winlogon уже стоит).
bool secureHelperReady();

// Режим «только защищённый стол». Запускается уже повышенным процессом:
// открывает Winlogon, ставит там WH_KEYBOARD_LL и пишет в тот же файл.
// Выходит по событию stop или когда исчезает родительский процесс.
int runSecureOnly(const QString &logPath, const QString &stopEventName,
                  unsigned long parentPid);

// Останов с досбросом буфера на диск.
void stop();

// Автозапуск: HKCU\...\Run → «AdminKit.exe --keylog <path>».
bool setAutostart(bool on, const QString &path);
bool autostartEnabled();

// Обнулить файл лога.
bool clearLog(const QString &path);

// Самопроверка пайплайна без реального ввода: прогоняет последовательность
// через ту же процедуру хука, пишет файл и возвращает его содержимое.
// Вызывать только когда кейлоггер не запущен.
bool selfTest(const QString &path, QString *report);

} // namespace KeyLog
