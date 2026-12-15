#include "stealth.h"

#include <QTimer>
#include <QWidget>
#include <QApplication>

#include <windows.h>

#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x00000011
#endif

static const LONG kGwlExStyle   = GWL_EXSTYLE;
static const LONG kWsExToolWindow = 0x00000080;  // WS_EX_TOOLWINDOW
static const LONG kWsExAppWindow  = 0x00040000;  // WS_EX_APPWINDOW

namespace {

bool SetOwnAffinity(HWND hwnd, DWORD value)
{
    SetLastError(0);
    if (SetWindowDisplayAffinity(hwnd, value))
        return true;

    // Pre-2004 builds reject WDA_EXCLUDEFROMCAPTURE; WDA_MONITOR still blacks
    // the window out in the capture instead of hiding it.
    if (value == WDA_EXCLUDEFROMCAPTURE && GetLastError() == ERROR_INVALID_PARAMETER)
        return SetWindowDisplayAffinity(hwnd, WDA_MONITOR) != FALSE;

    return false;
}

struct EnumCtx
{
    DWORD pid;
    bool hide;
    int windows;
    int failed;
};

BOOL CALLBACK EnumProc(HWND hwnd, LPARAM lp)
{
    EnumCtx *ctx = reinterpret_cast<EnumCtx *>(lp);

    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != ctx->pid)
        return TRUE;

    // Display affinity is a top-level-window property. Tooltips, popups and
    // IME surfaces inherit it from their owner, so skip them.
    if (GetAncestor(hwnd, GA_ROOT) != hwnd)
        return TRUE;

    wchar_t cls[128]{};
    GetClassNameW(hwnd, cls, ARRAYSIZE(cls));
    if (!wcscmp(cls, L"IME") || !wcscmp(cls, L"MSCTFIME UI") ||
        !wcscmp(cls, L"ConsoleWindowClass"))
        return TRUE;

    ++ctx->windows;

    const DWORD want = ctx->hide ? WDA_EXCLUDEFROMCAPTURE : WDA_NONE;
    DWORD current = 0;
    if (!GetWindowDisplayAffinity(hwnd, &current) || current != want)
    {
        if (!SetOwnAffinity(hwnd, want))
            ++ctx->failed;
    }

    // Hide from taskbar / Alt-Tab while stealth is on. Only touch the style
    // (and force a frame recalculation) when it actually differs: this runs
    // every 300 ms, and a blind SetWindowPos would make windows flicker.
    LONG_PTR ex = GetWindowLongPtrW(hwnd, kGwlExStyle);
    if (ex)
    {
        const LONG_PTR desired = ctx->hide
            ? ((ex | kWsExToolWindow) & ~kWsExAppWindow)
            : ((ex & ~kWsExToolWindow) | kWsExAppWindow);

        if (desired != ex)
        {
            SetWindowLongPtrW(hwnd, kGwlExStyle, desired);
            SetWindowPos(hwnd, nullptr, 0, 0, 0, 0,
                         SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER |
                         SWP_NOACTIVATE | SWP_FRAMECHANGED);
        }
    }

    return TRUE;
}

}  // namespace

Stealth &Stealth::instance()
{
    static Stealth s;
    return s;
}

Stealth::Stealth(QObject *parent)
    : QObject(parent)
{
    timer_ = new QTimer(this);
    timer_->setInterval(300);
    connect(timer_, &QTimer::timeout, this, [this] { applyToOwnWindows(enabled_); });
}

void Stealth::setEnabled(bool on)
{
    enabled_ = on;
    applyNow();

    if (enabled_)
        timer_->start();
    else
        timer_->stop();

    emit changed(enabled_);
}

void Stealth::applyNow()
{
    // winId() forces native window creation, which is what we want here: the
    // flag has to be in place before the window can be captured for the first
    // time. Newly created top-level widgets are covered on the next pass.
    for (QWidget *w : QApplication::topLevelWidgets())
    {
        if (w && w->isWindow())
            w->winId();
    }
    applyToOwnWindows(enabled_);
}

void Stealth::applyToOwnWindows(bool hide)
{
    EnumCtx ctx{GetCurrentProcessId(), hide, 0, 0};
    EnumWindows(EnumProc, reinterpret_cast<LPARAM>(&ctx));
}

QString Stealth::status() const
{
    EnumCtx ctx{GetCurrentProcessId(), enabled_, 0, 0};
    EnumWindows(
        [](HWND hwnd, LPARAM lp) -> BOOL {
            EnumCtx *c = reinterpret_cast<EnumCtx *>(lp);
            DWORD pid = 0;
            GetWindowThreadProcessId(hwnd, &pid);
            if (pid != c->pid || GetAncestor(hwnd, GA_ROOT) != hwnd)
                return TRUE;
            wchar_t cls[128]{};
            GetClassNameW(hwnd, cls, ARRAYSIZE(cls));
            if (!wcscmp(cls, L"IME") || !wcscmp(cls, L"ConsoleWindowClass"))
                return TRUE;
            ++c->windows;
            DWORD a = 0;
            if (!GetWindowDisplayAffinity(hwnd, &a) || a == WDA_NONE)
                ++c->failed;
            return TRUE;
        },
        reinterpret_cast<LPARAM>(&ctx));

    const int protectedCount = ctx.windows - ctx.failed;

    if (!enabled_)
        return QStringLiteral("Невидимость выключена");

    if (ctx.windows == 0)
        return QStringLiteral("Невидимость включена, окон ещё нет");

    if (ctx.failed == 0)
        return QStringLiteral("Невидимость включена: %1 окон скрыто").arg(protectedCount);

    return QStringLiteral("Невидимость включена: %1 из %2 окон скрыто")
        .arg(protectedCount)
        .arg(ctx.windows);
}
