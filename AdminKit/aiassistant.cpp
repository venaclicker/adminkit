#include "aiassistant.h"

#include "elevator.h"
#include "toolcall.h"

#include <windows.h>
#include <dpapi.h>

#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QJsonParseError>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QProcess>
#include <QRegularExpression>
#include <QUrl>
#include <QDir>
#include <QHash>
#include <QDebug>

#pragma comment(lib, "crypt32.lib")

QString aiNormalizeBase(QString base)
{
    base = base.trimmed();
    if (base.isEmpty())
        return QStringLiteral("https://api.openai.com/v1");
    while (base.endsWith(QLatin1Char('/')))
        base.chop(1);
    if (!base.contains(QLatin1String("/v1")))
        base += QStringLiteral("/v1");
    return base;
}

// --- DPAPI: шифрование ключа под текущий профиль --------------------------
QByteArray AiClient::protect(const QByteArray &plain)
{
    if (plain.isEmpty()) return QByteArray();

    DATA_BLOB in{};
    in.pbData = reinterpret_cast<BYTE *>(const_cast<char *>(plain.constData()));
    in.cbData = static_cast<DWORD>(plain.size());

    DATA_BLOB out{};
    if (!CryptProtectData(&in, L"AdminKit API key", nullptr, nullptr, nullptr,
                          CRYPTPROTECT_UI_FORBIDDEN, &out))
        return QByteArray();

    QByteArray blob(reinterpret_cast<char *>(out.pbData), static_cast<int>(out.cbData));
    LocalFree(out.pbData);
    return blob;
}

QByteArray AiClient::unprotect(const QByteArray &blob)
{
    if (blob.isEmpty()) return QByteArray();

    DATA_BLOB in{};
    in.pbData = reinterpret_cast<BYTE *>(const_cast<char *>(blob.constData()));
    in.cbData = static_cast<DWORD>(blob.size());

    DATA_BLOB out{};
    if (!CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr,
                            CRYPTPROTECT_UI_FORBIDDEN, &out))
        return QByteArray();

    QByteArray plain(reinterpret_cast<char *>(out.pbData), static_cast<int>(out.cbData));
    SecureZeroMemory(out.pbData, out.cbData);
    LocalFree(out.pbData);
    return plain;
}

// --- клиент --------------------------------------------------------------
AiClient::AiClient(QObject *parent)
    : QObject(parent)
    , net_(new QNetworkAccessManager(this))
{
    base_ = QStringLiteral("https://api.openai.com/v1");
    model_ = QStringLiteral("gpt-4o-mini");
    system_ = QStringLiteral("Ты помогаешь с администрированием Windows. Отвечай кратко и по делу.");
}

void AiClient::setEndpoint(const QString &baseUrl, const QString &apiKey)
{
    base_ = aiNormalizeBase(baseUrl);
    key_ = apiKey.trimmed();
}

void AiClient::setModel(const QString &model) { model_ = model.trimmed(); }
void AiClient::setSystemPrompt(const QString &prompt) { system_ = prompt; }
void AiClient::setTemperature(double t) { temp_ = qBound(0.0, t, 2.0); }
void AiClient::clearHistory() { history_ = QJsonArray(); }

void AiClient::setWorkspaceRoot(const QString &root)
{
    ws_.setRoot(root);
}

void AiClient::setBusy(bool b)
{
    if (busy_ == b) return;
    busy_ = b;
    emit busyChanged(b);
}

void AiClient::emitError(const QString &msg)
{
    // Неудачный запрос не должен оставлять в истории ход без ответа:
    // иначе в следующий раз уйдут два "user" подряд, и слабая модель
    // начинает повторять предыдущие ответы вместо нового.
    if (!history_.isEmpty())
    {
        const QJsonObject last = history_.last().toObject();
        if (last.value(QStringLiteral("role")).toString() == QLatin1String("user"))
            history_.removeAt(history_.size() - 1);
    }
    setBusy(false);
    emit errorOccurred(msg);
}

static QString httpReason(int status, const QByteArray &body)
{
    QString detail = QString::fromUtf8(body.left(600)).trimmed();
    return QStringLiteral("HTTP %1: %2").arg(status).arg(detail);
}

// Слабые модели иногда начинают ответ с копии предыдущей своей реплики —
// и она же попадает в историю, после чего эхо растёт с каждым ходом.
// Если новый текст начинается с прошлого ответа дословно, срезаем префикс.
QString AiClient::deEcho(const QString &content) const
{
    QString cur = content;

    // Модель может склеить сразу несколько прошлых ответов — срезаем
    // любой из них, пока начало совпадает.
    for (int guard = 0; guard < 8; ++guard)
    {
        bool stripped = false;
        for (int i = history_.size() - 1; i >= 0; --i)
        {
            const QJsonObject m = history_.at(i).toObject();
            if (m.value(QStringLiteral("role")).toString() != QLatin1String("assistant"))
                continue;

            const QString prev = m.value(QStringLiteral("content")).toString();
            if (prev.size() < 12 || !cur.startsWith(prev))
                continue;

            const QString rest = cur.mid(prev.size()).trimmed();
            if (!rest.isEmpty())
            {
                cur = rest;
                stripped = true;
            }
            break;
        }
        if (!stripped)
            break;
    }
    return cur;
}

QString AiClient::buildSystemPrompt() const
{
    QStringList parts;
    if (!system_.isEmpty())
        parts << system_;

    parts << QStringLiteral(
        "Ты НЕ ChatGPT и не облачный ассистент. Ты локальный агент, запущенный\n"
        "на этом Windows-компьютере прямо сейчас.\n"
        "У тебя ДЕЙСТВИТЕЛЬНО есть инструменты: listdir, readfile, exec, exec_admin.\n"
        "Если спрашивают про доступ к папке или файлу — не рассуждай о своих\n"
        "возможностях, а просто вызови listdir/readfile и покажи результат.\n\n"
        "СНАЧАЛА ПРО ЧЕЛОВЕКА:\n"
        "Если пользователь здоровается, спрашивает «кто ты», «что умеешь»,\n"
        "благодарит или просто болтает — отвечай ОБЫЧНЫМ ТЕКСТОМ.\n"
        "На «привет» нужен ответ вида «Привет! Чем помочь?», а НЕ вызов инструмента.\n"
        "Инструмент — это когда нужны реальные данные с машины, а не для знакомства.\n\n"
        "Чтобы вызвать инструмент, ответь ОДНИМ блоком ровно такого вида:\n\n"
        "```tool\n"
        "{\"name\": \"listdir\", \"args\": {\"path\": \"C:\\\\\", \"depth\": 1}}\n"
        "```\n\n"
        "Имя инструмента — в поле \"name\", аргументы — в объекте \"args\".\n"
        "После блока твой ход заканчивается, результат придёт следующим сообщением.\n\n"
        "Инструменты:\n"
        "- listdir    {\"path\": \"C:\\\\\", \"depth\": 1}   — содержимое любого каталога\n"
        "- readfile   {\"path\": \"C:\\\\file.txt\"}        — текст любого файла (до 512 КБ)\n"
        "- exec       {\"command\": \"ipconfig /all\"}     — команда cmd.exe (до 120 с)\n"
        "- exec_admin {\"command\": \"...\"}               — та же команда с правами админа\n\n"
        "Правила:\n"
        "- один блок за сообщение; сначала смотри вывод, потом делай выводы;\n"
        "- не выдумывай содержимое файлов и вывод команд — вызывай инструмент;\n"
        "- exec_admin только когда прав администратора действительно не хватает;\n"
        "- если инструмент не нужен, отвечай обычным текстом без блоков;\n"
        "- на приветствие, болтовню и вопросы о тебе — только текст, без JSON.");

    if (ws_.valid())
        parts << workspaceToolPrompt(ws_.root());

    return parts.join(QStringLiteral("\n\n"));
}

QString AiClient::buildChatPrompt() const
{
    QStringList parts;
    if (!system_.isEmpty())
        parts << system_;

    parts << QStringLiteral(
        "Сейчас обычный разговор. Инструменты в этом ответе НЕДОСТУПНЫ.\n"
        "Ответь живым текстом по-русски: поздоровайся, если здороваются,\n"
        "и коротко предложи помощь. Никакого JSON и никаких блоков ```tool.");

    return parts.join(QStringLiteral("\n\n"));
}

// Просьба про файлы/доступ: маленькой модели полезно напомнить про
// инструменты прямо в ходе пользователя — системный промпт она часто игнорит.
static bool needsToolNudge(const QString &text)
{
    const QString t = text.toLower();

    // голый путь вида C:\... тоже означает «посмотри сюда»
    static const QRegularExpression pathRe(QStringLiteral(R"([A-Za-z]:\\[^\s]*)"));

    static const QStringList markers = {
        QStringLiteral("папк"), QStringLiteral("каталог"), QStringLiteral("файл"),
        QStringLiteral("доступ"), QStringLiteral("диск"), QStringLiteral("проверь"),
        QStringLiteral("проверяй"), QStringLiteral("listdir"), QStringLiteral("readfile"),
        QStringLiteral("содержимое"), QStringLiteral("что лежит"),
    };
    for (const QString &m : markers)
        if (t.contains(m))
            return true;

    return pathRe.match(text).hasMatch();
}

// Отказ «у меня нет инструментов» — типичная галлюцинация слабой модели.
static bool looksLikeRefusal(const QString &content)
{
    const QString t = content.toLower();
    static const QStringList markers = {
        QStringLiteral("нет доступа"), QStringLiteral("не имею доступа"),
        QStringLiteral("не могу проверить"), QStringLiteral("не могу получить доступ"),
        QStringLiteral("недоступны"), QStringLiteral("не доступны"),
        QStringLiteral("нет подключ"), QStringLiteral("не подключен"),
        QStringLiteral("chatgpt"), QStringLiteral("не могу открыть"),
        QStringLiteral("прямого доступа"), QStringLiteral("инструменты") ,
    };
    int hits = 0;
    for (const QString &m : markers)
        if (t.contains(m))
            ++hits;
    return hits >= 2;   // одного слова мало: «инструменты» встречается и по делу
}


static bool looksLikeSmallTalk(const QString &text)
{
    QString t = text.trimmed().toLower();
    if (t.isEmpty() || t.size() > 60)
        return false;

    // если в сообщении есть задача — это уже не болтовня
    static const QStringList tasks = {
        QStringLiteral("файл"), QStringLiteral("папк"), QStringLiteral("каталог"),
        QStringLiteral("покажи"), QStringLiteral("запусти"), QStringLiteral("команд"),
        QStringLiteral("найди"), QStringLiteral("прочитай"), QStringLiteral("сделай"),
        QStringLiteral("проверь"), QStringLiteral("выполни"), QStringLiteral("открой"),
        QStringLiteral("скачай"), QStringLiteral("установи"), QStringLiteral("лог"),
    };
    for (const QString &w : tasks)
        if (t.contains(w))
            return false;

    static const QStringList markers = {
        QStringLiteral("привет"), QStringLiteral("прив"), QStringLiteral("здравствуй"),
        QStringLiteral("здорово"), QStringLiteral("хай"), QStringLiteral("ку"),
        QStringLiteral("добрый день"), QStringLiteral("добрый вечер"),
        QStringLiteral("доброе утро"), QStringLiteral("доброй ночи"),
        QStringLiteral("как дела"), QStringLiteral("как ты"), QStringLiteral("ты тут"),
        QStringLiteral("кто ты"), QStringLiteral("что ты умеешь"), QStringLiteral("что умеешь"),
        QStringLiteral("help"), QStringLiteral("помощь"), QStringLiteral("спасибо"),
        QStringLiteral("благодарю"), QStringLiteral("hello"), QStringLiteral("hi"),
    };

    for (const QString &m : markers)
        if (t.contains(m))
            return true;
    return false;
}

// --- разбор вызова инструмента -------------------------------------------

bool AiClient::extractToolCall(const QString &text, QString &name, QJsonObject &args,
                               bool *sawBlock)
{
    return aiParseToolCall(text, name, args, sawBlock);
}

QString AiClient::runTool(const QString &name, const QJsonObject &args)
{
    // --- команды (работают всегда) ---------------------------------------
    if (name == QLatin1String("exec"))
    {
        const QString command = args.value(QStringLiteral("command")).toString().trimmed();
        if (command.isEmpty())
            return QStringLiteral("нужен аргумент command");
        QProcess p;
        p.start(QStringLiteral("cmd.exe"), QStringList{ QStringLiteral("/c"), command });
        if (!p.waitForStarted(5000))
            return QStringLiteral("не удалось запустить cmd.exe");
        if (!p.waitForFinished(120000))
        {
            p.kill();
            p.waitForFinished(3000);
            return QStringLiteral("команда не уложилась в 120 с, остановлена. Вывод:\n%1")
                .arg(QString::fromLocal8Bit(p.readAllStandardOutput()
                     + p.readAllStandardError()));
        }
        const QString out = QString::fromLocal8Bit(
            p.readAllStandardOutput() + p.readAllStandardError()).trimmed();
        return QStringLiteral("exit=%1\n%2")
            .arg(p.exitCode()).arg(out.isEmpty() ? QStringLiteral("(нет вывода)") : out);
    }

    if (name == QLatin1String("exec_admin"))
    {
        if (!el_)
            return QStringLiteral("exec_admin недоступен: повышенный помощник не привязан");
        const QString command = args.value(QStringLiteral("command")).toString().trimmed();
        if (command.isEmpty())
            return QStringLiteral("нужен аргумент command");

        // Блокирует до завершения: CLI-инструмент выполняется синхронно.
        RunResult res;
        const bool ok = el_->run(UacMethod::Auto, command, false, res);
        return QStringLiteral("ok=%1 elevated=%2 exit=%3\n%4")
            .arg(ok ? QStringLiteral("true") : QStringLiteral("false"),
                 res.elevated ? QStringLiteral("true") : QStringLiteral("false"))
            .arg(res.exitCode)
            .arg(res.output.isEmpty() ? res.note : res.output);
    }

    // --- просмотр: абсолютный путь — весь диск, иначе рабочая папка -------
    const QString path = args.value(QStringLiteral("path")).toString().trimmed();
    const bool absolute = !path.isEmpty() && QDir::isAbsolutePath(path);

    if (name == QLatin1String("listdir") || name == QLatin1String("list"))
    {
        const int depth = args.value(QStringLiteral("depth")).toInt(1);
        if (absolute || !ws_.valid())
        {
            if (path.isEmpty())
                return QStringLiteral("нужен аргумент path, например \"C:\\\\\" или \"C:\\\\Users\"");
            QString err;
            const QStringList items = listLocalDir(path, depth, err);
            if (!err.isEmpty()) return err;
            return items.join(QLatin1Char('\n'));
        }
        const QStringList items = ws_.list(path.isEmpty() ? QStringLiteral(".") : path, depth);
        return items.isEmpty() ? QStringLiteral("(пусто)") : items.join(QLatin1Char('\n'));
    }

    if (name == QLatin1String("readfile") || name == QLatin1String("read"))
    {
        if (path.isEmpty())
            return QStringLiteral("нужен аргумент path");
        QString content, err;
        if (!absolute && ws_.valid() && ws_.readFile(path, content, 512 * 1024))
            return content;
        if (!readLocalFile(path, content, err, 512 * 1024))
            return err;
        return content;
    }

    // --- изменяющие операции: строго внутри рабочей папки ------------------
    if (!ws_.valid())
        return QStringLiteral("нужна рабочая папка: нажми «Выбрать папку» на вкладке AI-помощник");

    if (name == QLatin1String("write"))
    {
        const QString content = args.value(QStringLiteral("content")).toString();
        QString err;
        if (!ws_.writeFile(path, content, err))
            return QStringLiteral("ошибка записи: %1").arg(err);
        return QStringLiteral("записано: %1 (%2 байт)").arg(path).arg(content.toUtf8().size());
    }

    if (name == QLatin1String("mkdir"))
    {
        QString err;
        if (!ws_.makeDir(path, err))
            return QStringLiteral("ошибка: %1").arg(err);
        return QStringLiteral("каталог создан: %1").arg(path);
    }

    if (name == QLatin1String("remove"))
    {
        QString err;
        if (!ws_.removePath(path, err))
            return QStringLiteral("ошибка: %1").arg(err);
        return QStringLiteral("удалено: %1").arg(path);
    }

    if (name == QLatin1String("search"))
    {
        const QString pattern = args.value(QStringLiteral("pattern")).toString();
        const QStringList hits = ws_.search(path.isEmpty() ? QStringLiteral(".") : path, pattern, 100);
        if (hits.isEmpty()) return QStringLiteral("совпадений нет");
        return hits.join(QLatin1Char('\n'));
    }

    return QStringLiteral("неизвестный инструмент: %1").arg(name);
}

// --- запросы -------------------------------------------------------------
void AiClient::fetchModels()
{
    if (busy_) return;
    if (key_.isEmpty())
    {
        emit errorOccurred(QStringLiteral("не задан API-ключ"));
        return;
    }

    QUrl url(base_ + QStringLiteral("/models"));
    QNetworkRequest req(url);
    req.setRawHeader("Authorization", "Bearer " + key_.toUtf8());
    req.setRawHeader("Accept", "application/json");
    req.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
                     QNetworkRequest::NoLessSafeRedirectPolicy);

    setBusy(true);
    pending_ = net_->get(req);
    connect(pending_, &QNetworkReply::finished, this, [this]() {
        QNetworkReply *r = pending_;
        pending_ = nullptr;
        if (!r) return;
        r->deleteLater();

        const int status = r->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const QByteArray body = r->readAll();

        if (r->error() != QNetworkReply::NoError && status == 0)
        {
            emitError(QStringLiteral("сеть: %1").arg(r->errorString()));
            return;
        }
        if (status < 200 || status >= 300)
        {
            emitError(httpReason(status, body));
            return;
        }

        const QJsonDocument doc = QJsonDocument::fromJson(body);
        const QJsonArray arr = doc.object().value(QStringLiteral("data")).toArray();
        QStringList models;
        for (const QJsonValue &v : arr)
        {
            const QString id = v.toObject().value(QStringLiteral("id")).toString();
            if (!id.isEmpty())
                models << id;
        }
        models.sort(Qt::CaseInsensitive);
        setBusy(false);
        emit modelsReady(models);
    });
}

void AiClient::postChat()
{
    QJsonArray messages;
    const QString sys = chatOnly_ ? buildChatPrompt() : buildSystemPrompt();
    if (!sys.isEmpty())
        messages.append(QJsonObject{
            { QStringLiteral("role"), QStringLiteral("system") },
            { QStringLiteral("content"), sys }
        });
    for (const QJsonValue &v : history_)
        messages.append(v);

    QJsonObject payload{
        { QStringLiteral("model"), model_ },
        { QStringLiteral("messages"), messages },
        { QStringLiteral("temperature"), temp_ }
    };

    QNetworkRequest req(QUrl(base_ + QStringLiteral("/chat/completions")));
    req.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    req.setRawHeader("Authorization", "Bearer " + key_.toUtf8());
    req.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
                     QNetworkRequest::NoLessSafeRedirectPolicy);

    setBusy(true);
    pending_ = net_->post(req, QJsonDocument(payload).toJson(QJsonDocument::Compact));
    connect(pending_, &QNetworkReply::finished, this, [this]() {
        QNetworkReply *r = pending_;
        pending_ = nullptr;
        if (!r) return;
        r->deleteLater();

        const int status = r->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const QByteArray body = r->readAll();

        if (r->error() != QNetworkReply::NoError && status == 0)
        {
            emitError(QStringLiteral("сеть: %1").arg(r->errorString()));
            return;
        }
        if (status < 200 || status >= 300)
        {
            emitError(httpReason(status, body));
            return;
        }

        const QJsonDocument doc = QJsonDocument::fromJson(body);
        const QJsonArray choices = doc.object().value(QStringLiteral("choices")).toArray();
        if (choices.isEmpty())
        {
            emitError(QStringLiteral("пустой ответ от API"));
            return;
        }
        QString content = choices.first().toObject()
                                    .value(QStringLiteral("message")).toObject()
                                    .value(QStringLiteral("content")).toString();
        if (content.isEmpty())
        {
            emitError(QStringLiteral("модель вернула пустой текст"));
            return;
        }

        content = deEcho(content);

        history_.append(QJsonObject{
            { QStringLiteral("role"), QStringLiteral("assistant") },
            { QStringLiteral("content"), content }
        });

        // Если в ответе есть вызов инструмента — выполняем его и отправляем
        // результат обратно модели. В режиме болтовни инструменты не трогаем:
        // маленькие модели любят отвечать JSON даже на «привет».
        QString toolName;
        QJsonObject toolArgs;
        bool sawBlock = false;

        if (chatOnly_)
        {
            if (extractToolCall(content, toolName, toolArgs, &sawBlock))
            {
                // модель всё равно прислала вызов — отвечаем по-человечески
                toolRetries_ = 0;
                chatOnly_ = false;
                setBusy(false);
                emit replyReady(QStringLiteral(
                    "Привет! Я на связи. Могу посмотреть файлы и каталоги, "
                    "запустить команду или выполнить её от админа. "
                    "Что нужно сделать?"));
                return;
            }
            chatOnly_ = false;
            toolRetries_ = 0;
            setBusy(false);
            emit replyReady(content);
            return;
        }

        if (extractToolCall(content, toolName, toolArgs, &sawBlock))
        {
            toolRetries_ = 0;
            refuseRetries_ = 0;

            // Компактная строка аргументов для плашки в чате.
            QString oneLine;
            for (auto it = toolArgs.begin(); it != toolArgs.end(); ++it)
            {
                QString v;
                if (it.value().isString())
                    v = QStringLiteral("\"%1\"").arg(it.value().toString());
                else if (it.value().isDouble())
                    v = QString::number(it.value().toDouble(), 'g', 10);
                else if (it.value().isBool())
                    v = it.value().toBool() ? QStringLiteral("true") : QStringLiteral("false");
                else
                    v = QStringLiteral("…");
                if (v.size() > 56)
                    v = v.left(56) + QChar(0x2026);
                if (!oneLine.isEmpty())
                    oneLine += QLatin1Char(' ');
                oneLine += QStringLiteral("%1=%2").arg(it.key(), v);
            }
            emit toolCall(toolName, oneLine);

            const QString result = runTool(toolName, toolArgs);

            QString brief = result;
            if (brief.size() > 80)
                brief = brief.left(80) + QStringLiteral("…");
            emit toolLog(QStringLiteral("%1 · %2").arg(toolName, brief.trimmed()));

            history_.append(QJsonObject{
                { QStringLiteral("role"), QStringLiteral("user") },
                { QStringLiteral("content"),
                  QStringLiteral("Результат инструмента %1:\n```\n%2\n```")
                      .arg(toolName, result) }
            });

            postChat();
            return;
        }

        // Модель отказалась, хотя инструменты есть. Переубеждаем.
        if (toolIntent_ && refuseRetries_ < 2 && looksLikeRefusal(content))
        {
            ++refuseRetries_;
            emit toolLog(QStringLiteral("модель отрицает инструменты — переубеждаю"));
            history_.append(QJsonObject{
                { QStringLiteral("role"), QStringLiteral("user") },
                { QStringLiteral("content"), QStringLiteral(
                      "Стоп. Ты работаешь на этом Windows-компьютере, и инструменты "
                      "listdir, readfile, exec РЕАЛЬНО доступны в этой сессии. "
                      "Не объясняй свои возможности и не предлагай PowerShell. "
                      "Ответь ровно одним блоком, без текста вокруг:\n"
                      "```tool\n"
                      "{\"name\": \"listdir\", \"args\": {\"path\": \"C:\\\\\", \"depth\": 1}}\n"
                      "```") }
            });
            postChat();
            return;
        }

        // Блок был, но не разобрался (например, без поля "name").
        // Просим модель повторить в точном формате — до двух раз.
        if (sawBlock && toolRetries_ < 2)
        {
            ++toolRetries_;
            emit toolLog(QStringLiteral("tool: блок не разобран, прошу модель повторить формат"));
            history_.append(QJsonObject{
                { QStringLiteral("role"), QStringLiteral("user") },
                { QStringLiteral("content"),
                  QStringLiteral(
                      "Блок вызова не разобрался. Нужен ровно такой формат:\n"
                      "```tool\n"
                      "{\"name\": \"listdir\", \"args\": {\"path\": \"C:\\\\\", \"depth\": 1}}\n"
                      "```\n"
                      "Имя инструмента — в поле \"name\", аргументы — в объекте \"args\". "
                      "Повтори вызов в этом виде.") }
            });
            postChat();
            return;
        }

        toolRetries_ = 0;
        setBusy(false);
        emit replyReady(content);
    });
}

void AiClient::send(const QString &userText)
{
    if (busy_) return;
    if (key_.isEmpty())
    {
        emit errorOccurred(QStringLiteral("не задан API-ключ"));
        return;
    }
    if (model_.isEmpty())
    {
        emit errorOccurred(QStringLiteral("не выбрана модель"));
        return;
    }

    history_.append(QJsonObject{
        { QStringLiteral("role"), QStringLiteral("user") },
        { QStringLiteral("content"), userText }
    });

    // Гарантия чередования ролей: два "user" подряд некоторые модели
    // воспринимают как продолжение своей же реплики и начинают эхо.
    if (history_.size() >= 2)
    {
        const QJsonObject prev = history_.at(history_.size() - 2).toObject();
        if (prev.value(QStringLiteral("role")).toString() == QLatin1String("user"))
        {
            QJsonObject merged = prev;
            merged[QStringLiteral("content")] =
                prev.value(QStringLiteral("content")).toString() + QLatin1Char('\n') + userText;
            history_.removeAt(history_.size() - 1);
            history_.removeAt(history_.size() - 1);
            history_.append(merged);
        }
    }

    // Держим контекст коротким: длинная история усиливает эхо.
    while (history_.size() > 24)
        history_.removeAt(0);

    // На приветствие просим обычный текст: маленькие модели иначе сразу
    // зовут listdir вместо «Привет! Чем помочь?».
    chatOnly_ = looksLikeSmallTalk(userText);
    toolIntent_ = !chatOnly_ && needsToolNudge(userText);
    refuseRetries_ = 0;

    if (toolIntent_)
    {
        QJsonObject lastUser = history_.at(history_.size() - 1).toObject();
        lastUser[QStringLiteral("content")] =
            lastUser.value(QStringLiteral("content")).toString() +
            QStringLiteral("\n\n[напоминание: ты работаешь на этой машине, инструменты "
                           "listdir/readfile/exec реально доступны. Чтобы проверить "
                           "доступ — вызови listdir с нужным путём и покажи результат.]");
        history_.removeAt(history_.size() - 1);
        history_.append(lastUser);
    }

    toolRetries_ = 0;
    postChat();
}
