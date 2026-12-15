#pragma once

#include <QMainWindow>
#include <QString>

#include "elevator.h"

class QTabWidget;
class QPlainTextEdit;
class QLineEdit;
class QPushButton;
class QLabel;
class QThread;
class QComboBox;
class QCheckBox;
class QTextEdit;
class QCloseEvent;
class QDoubleSpinBox;
class QStackedWidget;
class AiClient;
class QLabel;

class MainWindow : public QMainWindow
{
    Q_OBJECT
public:
    explicit MainWindow(QWidget *parent = nullptr);

    // Applies capture invisibility to this window (used by --stealth too).
    void setStealth(bool on);
    bool stealthActive() const;

private slots:
    void runAdminCmd();
    void runAdminPayload();
    void refreshSysinfo();
    void openSystem32();
    void openControlPanel();
    void openTemp();
    void logResult(bool ok, QString detail);
    void stopHelper();
    void refreshHelperState();
    void refreshCredReport();
    void saveCredReport();
    void credCheckPassword();
    void aiSend();
    void aiFetchModels();
    void aiApplySettings();
    void aiClearChat();
    void aiOnModels(const QStringList &models);
    void aiOnReply(const QString &text);
    void aiOnError(const QString &message);
    void aiOnBusy(bool busy);
    void aiChooseFolder();
    void aiClearFolder();
    void aiOnToolLog(const QString &line);
    void aiOnToolCall(const QString &name, const QString &args);

    // конфиги
    void aiNewConfig();
    void aiDeleteConfig();
    void aiConfigChanged(int index);
    void toggleStealth(bool on);
    void refreshStealthState();

    // keylogger
    void keylogToggle();
    void keylogBrowse();
    void keylogOpen();
    void keylogClear();
    void keylogAutostartToggled(bool on);
    void keylogModifiersToggled(bool on);

    // SAM -> хеши
    void samDumpNow();
    void samDumpWithUac();
    void samOpenFolder();

    // network diagnosis
    void netScan();
    void netResetProxy();
    void netSaveReport();

    // VPN
    void vpnModeChanged(int index);
    void vpnPrimaryAction();
    void vpnDisconnect();
    void vpnLoadSubscription();
    void vpnLog(const QString &line);
    void vpnRefreshState();
    void vpnSubReady(int count);
    void vpnSubFailed(const QString &error);

protected:
    void closeEvent(QCloseEvent *event) override;

private:
    QWidget *buildHeader();
    QWidget *buildLaunchTab();
    QWidget *buildAnalyzeTab();
    QWidget *buildUtilsTab();
    QWidget *buildCredTab();
    QWidget *buildAiTab();
    QWidget *buildVpnTab();
    void appendChatBubble(const QString &role, const QString &html, int tone);
    static void setChipState(QLabel *chip, const char *state);
    static void setLabelRole(QLabel *label, const char *role);
    void saveAiSettings();
    void loadAiSettings();
    void applyDarkTheme();
    UacMethod selectedMethod() const;
    void appendLog(const QString &text);
    void keylogRefreshState();
    void startSecureHelper();

    QTabWidget *tabs_ = nullptr;

    Elevator *elevator_ = nullptr;

    // header
    QLabel *integrityChip_ = nullptr;
    QLabel *helperChip_ = nullptr;
    QLabel *vpnChip_ = nullptr;
    QLabel *stealthChip_ = nullptr;

    // launch tab
    QComboBox *cmdCombo_ = nullptr;
    QLineEdit *payloadLine_ = nullptr;
    QComboBox *methodCombo_ = nullptr;
    QTextEdit *log_ = nullptr;
    QLabel *helperLabel_ = nullptr;

    // analyze tab
    QPlainTextEdit *sysout_ = nullptr;
    QLabel *statusLabel_ = nullptr;

    // cred hygiene tab
    QPlainTextEdit *credout_ = nullptr;
    QLineEdit *credPw_ = nullptr;
    QLabel *credPwResult_ = nullptr;
    QCheckBox *credPwShow_ = nullptr;

    // AI assistant tab
    AiClient *ai_ = nullptr;
    QLineEdit *aiEndpoint_ = nullptr;
    QLineEdit *aiKey_ = nullptr;
    QComboBox *aiModel_ = nullptr;
    QLineEdit *aiPrompt_ = nullptr;
    QDoubleSpinBox *aiTemp_ = nullptr;
    QTextEdit *aiChat_ = nullptr;
    QLineEdit *aiInput_ = nullptr;
    QPushButton *aiSendBtn_ = nullptr;
    QLabel *aiStatus_ = nullptr;
    QWidget *aiSettingsPanel_ = nullptr;
    QPushButton *aiToggleBtn_ = nullptr;

    // конфиги AI
    QComboBox *aiConfigCombo_ = nullptr;
    QWidget *aiConfigPanel_ = nullptr;
    QPushButton *aiConfigToggleBtn_ = nullptr;
    QLabel *aiConfigLabel_ = nullptr;
    QString aiCurrentConfig_;
    QLineEdit *aiFolder_ = nullptr;
    QLabel *aiFolderState_ = nullptr;

    // stealth
    QCheckBox *stealthCheck_ = nullptr;
    QLabel *stealthLabel_ = nullptr;

    // keylogger
    QLineEdit *keylogPath_ = nullptr;
    QPushButton *keylogBtn_ = nullptr;
    QLabel *keylogStatus_ = nullptr;
    QCheckBox *keylogAuto_ = nullptr;
    QLabel *keylogLive_ = nullptr;
    QLabel *keylogMods_ = nullptr;
    QCheckBox *keylogLogMods_ = nullptr;
    bool keylogHelperTried_ = false;
    qint64 keylogHelperTriedAt_ = 0;

    // SAM -> хеши
    QPlainTextEdit *samOut_ = nullptr;
    QLabel *samStatus_ = nullptr;
    bool samBusy_ = false;
    qint64 samStartedAt_ = 0;

    // network diagnosis
    QPlainTextEdit *netOut_ = nullptr;
    QLabel *netVerdict_ = nullptr;
    QString netReportCache_;

    // vpn
    QComboBox *vpnMode_ = nullptr;
    QStackedWidget *vpnStack_ = nullptr;
    QLineEdit *vpnUri_ = nullptr;
    QComboBox *vpnProxyType_ = nullptr;
    QLineEdit *vpnHost_ = nullptr;
    QLineEdit *vpnPort_ = nullptr;
    QLineEdit *vpnUser_ = nullptr;
    QLineEdit *vpnPass_ = nullptr;
    QLineEdit *vpnSubUrl_ = nullptr;
    QComboBox *vpnServers_ = nullptr;
    QPushButton *vpnPrimary_ = nullptr;
    QLabel *vpnStatus_ = nullptr;
    QPlainTextEdit *vpnLogView_ = nullptr;

    QThread *worker_ = nullptr;
};