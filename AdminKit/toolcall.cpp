#include "toolcall.h"

#include <QHash>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QJsonValue>

QString aiCanonicalToolName(const QString &raw)
{
    static const QHash<QString, QString> alias = {
        { QStringLiteral("listdir"),       QStringLiteral("listdir") },
        { QStringLiteral("list_dir"),      QStringLiteral("listdir") },
        { QStringLiteral("dir"),           QStringLiteral("listdir") },
        { QStringLiteral("ls"),            QStringLiteral("listdir") },
        { QStringLiteral("ll"),            QStringLiteral("listdir") },
        { QStringLiteral("list"),          QStringLiteral("listdir") },
        { QStringLiteral("readfile"),      QStringLiteral("readfile") },
        { QStringLiteral("read_file"),     QStringLiteral("readfile") },
        { QStringLiteral("cat"),           QStringLiteral("readfile") },
        { QStringLiteral("open"),          QStringLiteral("readfile") },
        { QStringLiteral("read"),          QStringLiteral("readfile") },
        { QStringLiteral("view"),          QStringLiteral("readfile") },
        { QStringLiteral("type"),          QStringLiteral("readfile") },
        { QStringLiteral("show"),          QStringLiteral("readfile") },
        { QStringLiteral("run"),           QStringLiteral("exec") },
        { QStringLiteral("cmd"),           QStringLiteral("exec") },
        { QStringLiteral("shell"),         QStringLiteral("exec") },
        { QStringLiteral("execute"),       QStringLiteral("exec") },
        { QStringLiteral("exec_cmd"),      QStringLiteral("exec") },
        { QStringLiteral("command"),       QStringLiteral("exec") },
        { QStringLiteral("sh"),            QStringLiteral("exec") },
        { QStringLiteral("ps"),            QStringLiteral("exec") },
        { QStringLiteral("powershell"),    QStringLiteral("exec") },
        { QStringLiteral("admin"),         QStringLiteral("exec_admin") },
        { QStringLiteral("execadmin"),     QStringLiteral("exec_admin") },
        { QStringLiteral("exec_as_admin"), QStringLiteral("exec_admin") },
        { QStringLiteral("sudo"),          QStringLiteral("exec_admin") },
        { QStringLiteral("save"),          QStringLiteral("write") },
        { QStringLiteral("write_file"),    QStringLiteral("write") },
        { QStringLiteral("create"),        QStringLiteral("write") },
        { QStringLiteral("delete"),        QStringLiteral("remove") },
        { QStringLiteral("del"),           QStringLiteral("remove") },
        { QStringLiteral("rm"),            QStringLiteral("remove") },
        { QStringLiteral("grep"),          QStringLiteral("search") },
        { QStringLiteral("find"),          QStringLiteral("search") },
        { QStringLiteral("md"),            QStringLiteral("mkdir") },
    };
    return alias.value(raw, raw);
}

// Разбор одного JSON-объекта вызова. Плоский вариант ({name, path}) тоже годится.
static bool parseOne(const QString &json, QString &name, QJsonObject &args)
{
    QJsonParseError err{};
    const QJsonDocument doc = QJsonDocument::fromJson(json.toUtf8(), &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject())
        return false;

    const QJsonObject obj = doc.object();
    const QString n = obj.value(QStringLiteral("name")).toString().trimmed().toLower();
    if (n.isEmpty())
        return false;

    QJsonObject a = obj.value(QStringLiteral("args")).toObject();
    if (a.isEmpty())
    {
        for (auto it = obj.begin(); it != obj.end(); ++it)
        {
            const QString k = it.key();
            if (k == QLatin1String("name") || k == QLatin1String("args"))
                continue;
            a.insert(k, it.value());
        }
    }

    name = aiCanonicalToolName(n);
    args = a;
    return true;
}

// Первый сбалансированный JSON-объект. Регулярка резала бы вложенный JSON,
// поэтому считаем глубину и пропускаем скобки внутри строк.
static bool extractBalancedJson(const QString &text, QString &out)
{
    const int start = text.indexOf(QLatin1Char('{'));
    if (start < 0)
        return false;

    int depth = 0;
    bool inString = false;
    bool escaped = false;

    for (int i = start; i < text.size(); ++i)
    {
        const QChar c = text.at(i);
        if (inString)
        {
            if (escaped)                        escaped = false;
            else if (c == QLatin1Char('\\'))    escaped = true;
            else if (c == QLatin1Char('"'))     inString = false;
            continue;
        }
        if (c == QLatin1Char('"')) { inString = true; continue; }
        if (c == QLatin1Char('{')) { ++depth; continue; }
        if (c == QLatin1Char('}'))
        {
            --depth;
            if (depth == 0)
            {
                out = text.mid(start, i - start + 1);
                return true;
            }
        }
    }
    return false;
}

bool aiParseToolCall(const QString &text, QString &name, QJsonObject &args,
                     bool *sawBlock)
{
    if (sawBlock)
        *sawBlock = false;

    bool unparsedBlock = false;

    int pos = 0;
    while (true)
    {
        const int open = text.indexOf(QLatin1String("```"), pos);
        if (open < 0)
            break;
        const int close = text.indexOf(QLatin1String("```"), open + 3);
        if (close < 0)
            break;

        QString inner = text.mid(open + 3, close - open - 3);
        pos = close + 3;

        // Первая строка может быть языковой меткой: tool / json / пусто.
        const int nl = inner.indexOf(QLatin1Char('\n'));
        if (nl >= 0)
        {
            const QString tag = inner.left(nl).trimmed().toLower();
            if (tag.isEmpty() || tag == QLatin1String("tool") || tag == QLatin1String("json"))
                inner = inner.mid(nl + 1);
        }

        if (!inner.contains(QLatin1Char('{')))
            continue;

        // Блок с JSON есть — если он не разберётся, это попытка кривого вызова.
        unparsedBlock = true;

        QString json;
        if (!extractBalancedJson(inner, json))
            continue;

        if (parseOne(json, name, args))
        {
            if (sawBlock)
                *sawBlock = false;
            return true;
        }
    }

    // Модели часто шлют вызов БЕЗ ```-блока: {"name": "list", "path": "."}.
    // Такой ответ раньше уходил в чат как обычный текст — ловим его здесь.
    {
        QString json;
        if (text.contains(QLatin1Char('{')) && extractBalancedJson(text, json) &&
            parseOne(json, name, args))
        {
            if (sawBlock)
                *sawBlock = false;
            return true;
        }
    }

    if (sawBlock)
        *sawBlock = unparsedBlock;
    return false;
}
