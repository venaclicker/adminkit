#pragma once

#include <QObject>
#include <QString>

class QTimer;
class QWidget;

// Capture invisibility for the AdminKit process.
//
// Ported from stealth_browser/main.py::apply_stealth():
//   * WDA_EXCLUDEFROMCAPTURE - the window is absent from any screen capture
//     (OBS, Discord, Teams, Zoom, Snipping Tool, Windows.Graphics.Capture);
//   * WS_EX_TOOLWINDOW - and absent from the taskbar / Alt-Tab list.
//
// Windows only lets a process change the affinity of its OWN windows, so this
// runs in-process. A timer re-applies both properties because Qt creates new
// top-level windows (dialogs, message boxes) after startup, and each of them
// would otherwise leak into the capture.
class Stealth : public QObject
{
    Q_OBJECT
public:
    static Stealth &instance();

    // Turn the flag on/off. Enabling is immediate, not deferred.
    void setEnabled(bool on);
    bool enabled() const { return enabled_; }

    // One-shot pass over the current windows (also used right after show()).
    void applyNow();

    // Human readable summary for the UI.
    QString status() const;

signals:
    void changed(bool on);

private:
    explicit Stealth(QObject *parent = nullptr);
    void applyToOwnWindows(bool hide);

    QTimer *timer_ = nullptr;
    bool enabled_ = false;
};
