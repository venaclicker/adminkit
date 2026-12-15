#pragma once

#include <QObject>
#include <QString>

// Elevation engine.
//
// The lesson from the working ICMLuaUtil bypass: AppInfo grants silent
// auto-elevation only for a while per logon session — after a couple of
// activations it starts answering ERROR_CANCELLED and a reboot/logoff is the
// only reset. Re-activating on every click is therefore a dead end.
//
// So the engine activates exactly once and then keeps a resident elevated
// helper (AdminKitHelper.exe) that executes commands over a per-user spool
// directory. While the helper lives, no further elevation happens, which is why
// repeated "run as admin" keeps working until the session ends.
enum class UacMethod {
    ICMLuaUtil = 0,     // CMSTPLUA elevation moniker -> elevated helper
    LinkedToken = 1,    // duplicate the linked full token, run directly
    Auto = 99,          // helper first, linked token as fallback
};

struct UacMethodInfo
{
    UacMethod id;
    const char *key;
    const char *label;
    const char *note;
};

const UacMethodInfo *uacMethods();
int uacMethodCount();
UacMethod uacMethodFromKey(const QString &key);

// Where the helper and the GUI exchange request/result files.
QString helperSpoolDir();
QString helperExePath();

struct RunResult
{
    bool ok = false;        // the command was actually executed
    bool elevated = false;  // executed by the HIGH helper
    int exitCode = -1;
    unsigned long pid = 0;  // spawn mode only
    QString output;
    QString note;           // human-readable status, shown in the GUI log
};

class Elevator : public QObject
{
    Q_OBJECT
public:
    explicit Elevator(QObject *parent = nullptr);

    // True when the elevated helper answered its heartbeat recently.
    bool helperAlive() const;

    // Starts the helper if it is not running. Blocks while the elevation
    // moniker resolves. Never shows a UAC prompt by design; a refusal is
    // reported instead.
    bool ensureHelper(QString &detail);

    // Writes quit.flag so the helper exits; the next run needs a new elevation.
    void stopHelper();

    // Runs a command synchronously. interactive == true starts it with its own
    // window and returns at once; false runs it hidden and captures output.
    // Call from a worker thread: it blocks for the duration of the command.
    bool run(UacMethod method, const QString &commandLine, bool interactive, RunResult &res);

    // Same, detached on its own thread; delivers finished().
    void runAsync(UacMethod method, const QString &commandLine, bool interactive = false);

signals:
    void finished(bool ok, QString detail);
};
