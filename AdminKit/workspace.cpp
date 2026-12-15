#include "workspace.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QTextStream>
#include <QRegularExpression>
#include <QStringList>

static const int kMaxDepth = 6;
static const int kMaxEntries = 800;

void Workspace::setRoot(const QString &root)
{
    root_ = QDir::cleanPath(QDir(root).absolutePath());
    if (!QDir(root_).exists())
        root_.clear();
}

QString Workspace::resolve(const QString &rel) const
{
    if (root_.isEmpty())
        return QString();

    const QString cleaned = rel.trimmed();
    // Абсолютный путь принимается только если он уже внутри корня.
    QString candidate;
    if (QDir::isAbsolutePath(cleaned))
        candidate = QDir::cleanPath(cleaned);
    else
        candidate = QDir::cleanPath(root_ + QLatin1Char('/') + cleaned);

    // Граница: путь должен быть равен корню или лежать внутри него.
    if (candidate.compare(root_, Qt::CaseInsensitive) == 0)
        return candidate;
    if (!candidate.startsWith(root_ + QLatin1Char('/'), Qt::CaseInsensitive))
        return QString();

    // Симлинк, ведущий наружу, тоже отсекаем.
    const QFileInfo fi(candidate);
    if (fi.isSymLink())
    {
        const QString real = QDir::cleanPath(fi.canonicalFilePath());
        if (real.isEmpty() || (!real.startsWith(root_, Qt::CaseInsensitive)))
            return QString();
    }
    return candidate;
}

QStringList Workspace::list(const QString &rel, int depth) const
{
    QStringList out;
    const QString base = resolve(rel.isEmpty() ? QStringLiteral(".") : rel);
    if (base.isEmpty())
        return out;

    if (depth <= 0) depth = 2;
    if (depth > kMaxDepth) depth = kMaxDepth;

    QDir dir(base);
    if (!dir.exists())
        return out;

    // Обход в ширину, чтобы не провалиться в огромное дерево.
    struct Item { QString path; int level; };
    QList<Item> queue;
    queue.append({ base, 0 });
    const QString prefix = rel.isEmpty() ? QString() : QDir(root_).relativeFilePath(base);

    while (!queue.isEmpty() && out.size() < kMaxEntries)
    {
        const Item cur = queue.takeFirst();
        const QFileInfoList entries = QDir(cur.path).entryInfoList(
            QDir::Files | QDir::Dirs | QDir::NoDotAndDotDot | QDir::Hidden, QDir::Name);

        for (const QFileInfo &fi : entries)
        {
            if (out.size() >= kMaxEntries) break;

            const QString relPath = QDir(root_).relativeFilePath(fi.absoluteFilePath());
            if (fi.isDir())
            {
                out << QStringLiteral("[dir]  %1").arg(relPath);
                if (cur.level + 1 < depth)
                    queue.append({ fi.absoluteFilePath(), cur.level + 1 });
            }
            else
            {
                out << QStringLiteral("[file] %1  (%2 B)").arg(relPath).arg(fi.size());
            }
        }
    }
    Q_UNUSED(prefix);
    return out;
}

bool Workspace::readFile(const QString &rel, QString &out, int maxBytes) const
{
    const QString path = resolve(rel);
    if (path.isEmpty()) return false;

    QFileInfo fi(path);
    if (!fi.isFile()) return false;
    if (fi.size() > maxBytes) return false;

    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) return false;
    const QByteArray raw = f.readAll();
    f.close();

    // Бинарные файлы не отдаём: NUL в первых 4 КБ считаем признаком бинарника.
    const QByteArray head = raw.left(4096);
    if (head.contains('\0'))
        return false;

    out = QString::fromUtf8(raw);
    return true;
}

bool Workspace::writeFile(const QString &rel, const QString &content, QString &err) const
{
    const QString path = resolve(rel);
    if (path.isEmpty())
    {
        err = QStringLiteral("путь вне рабочей папки");
        return false;
    }

    QDir().mkpath(QFileInfo(path).absolutePath());

    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate))
    {
        err = f.errorString();
        return false;
    }
    f.write(content.toUtf8());
    f.close();
    return true;
}

bool Workspace::makeDir(const QString &rel, QString &err) const
{
    const QString path = resolve(rel);
    if (path.isEmpty())
    {
        err = QStringLiteral("путь вне рабочей папки");
        return false;
    }
    if (!QDir().mkpath(path))
    {
        err = QStringLiteral("не удалось создать каталог");
        return false;
    }
    return true;
}

bool Workspace::removePath(const QString &rel, QString &err) const
{
    const QString path = resolve(rel);
    if (path.isEmpty())
    {
        err = QStringLiteral("путь вне рабочей папки");
        return false;
    }
    if (path.compare(root_, Qt::CaseInsensitive) == 0)
    {
        err = QStringLiteral("нельзя удалить корень рабочей папки");
        return false;
    }

    QFileInfo fi(path);
    if (!fi.exists())
    {
        err = QStringLiteral("путь не существует");
        return false;
    }

    bool ok = fi.isDir() ? QDir(path).removeRecursively() : QFile::remove(path);
    if (!ok)
        err = QStringLiteral("не удалось удалить");
    return ok;
}

QStringList Workspace::search(const QString &rel, const QString &pattern, int limit) const
{
    QStringList out;
    const QString base = resolve(rel.isEmpty() ? QStringLiteral(".") : rel);
    if (base.isEmpty()) return out;
    if (limit <= 0) limit = 100;

    QRegularExpression rx(pattern, QRegularExpression::CaseInsensitiveOption);
    if (!rx.isValid())
        return out;

    QDir dir(base);
    if (!dir.exists()) return out;

    const QFileInfoList entries = dir.entryInfoList(
        QDir::Files | QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);

    for (const QFileInfo &fi : entries)
    {
        if (out.size() >= limit) break;

        if (fi.isDir())
        {
            out += search(QDir(root_).relativeFilePath(fi.absoluteFilePath()), pattern, limit - out.size());
            continue;
        }

        if (fi.size() > 2 * 1024 * 1024) continue;
        QFile f(fi.absoluteFilePath());
        if (!f.open(QIODevice::ReadOnly)) continue;
        const QByteArray raw = f.readAll();
        f.close();
        if (raw.left(4096).contains('\0')) continue;

        const QStringList lines = QString::fromUtf8(raw).split(QLatin1Char('\n'));
        for (int i = 0; i < lines.size() && out.size() < limit; ++i)
        {
            if (rx.match(lines.at(i)).hasMatch())
                out << QStringLiteral("%1:%2: %3")
                           .arg(QDir(root_).relativeFilePath(fi.absoluteFilePath()))
                           .arg(i + 1)
                           .arg(lines.at(i).trimmed().left(200));
        }
    }
    return out;
}

QStringList listLocalDir(const QString &path, int depth, QString &err)
{
    const QString base = QDir::cleanPath(QDir(path).absolutePath());
    QDir dir(base);
    if (!dir.exists())
    {
        err = QStringLiteral("каталог не существует: %1").arg(QDir::toNativeSeparators(base));
        return {};
    }

    if (depth <= 0) depth = 1;
    if (depth > kMaxDepth) depth = kMaxDepth;

    QStringList out;
    struct Item { QString path; int level; };
    QList<Item> queue;
    queue.append({ base, 0 });

    while (!queue.isEmpty() && out.size() < kMaxEntries)
    {
        const Item cur = queue.takeFirst();
        const QFileInfoList entries = QDir(cur.path).entryInfoList(
            QDir::Files | QDir::Dirs | QDir::NoDotAndDotDot | QDir::Hidden, QDir::Name);

        for (const QFileInfo &fi : entries)
        {
            if (out.size() >= kMaxEntries) break;
            const QString native = QDir::toNativeSeparators(fi.absoluteFilePath());
            if (fi.isDir())
            {
                out << QStringLiteral("[dir]  %1").arg(native);
                if (cur.level + 1 < depth)
                    queue.append({ fi.absoluteFilePath(), cur.level + 1 });
            }
            else
            {
                out << QStringLiteral("[file] %1  (%2 B)").arg(native).arg(fi.size());
            }
        }
    }
    if (out.isEmpty()) out << QStringLiteral("(пусто)");
    return out;
}

bool readLocalFile(const QString &path, QString &out, QString &err, int maxBytes)
{
    const QFileInfo fi(QDir::cleanPath(QDir(path).absolutePath()));
    if (!fi.exists())
    {
        err = QStringLiteral("файл не существует: %1").arg(QDir::toNativeSeparators(fi.absoluteFilePath()));
        return false;
    }
    if (!fi.isFile())
    {
        err = QStringLiteral("это не файл: %1").arg(QDir::toNativeSeparators(fi.absoluteFilePath()));
        return false;
    }
    if (fi.size() > maxBytes)
    {
        err = QStringLiteral("файл слишком большой (%1 байт, лимит %2)").arg(fi.size()).arg(maxBytes);
        return false;
    }

    QFile f(fi.absoluteFilePath());
    if (!f.open(QIODevice::ReadOnly))
    {
        err = QStringLiteral("нет доступа: %1").arg(f.errorString());
        return false;
    }
    const QByteArray raw = f.readAll();
    f.close();

    // Бинарные файлы не отдаём: NUL в первых 4 КБ считаем признаком бинарника.
    if (raw.left(4096).contains('\0'))
    {
        err = QStringLiteral("похоже на бинарный файл, текст не извлечён");
        return false;
    }
    out = QString::fromUtf8(raw);
    return true;
}

QString workspaceToolPrompt(const QString &root)
{
    return QStringLiteral(
        "Ты работаешь в папке: %1\n\n"
        "Чтобы читать и менять файлы, отвечай БЛОКАМИ вызовов, максимум по одному блоку за раз:\n\n"
        "```tool\n"
        "{\"name\": \"list\", \"path\": \".\", \"depth\": 2}\n"
        "```\n\n"
        "Доступные инструменты:\n"
        "- list        {\"path\": \".\", \"depth\": 2}                      — показать содержимое\n"
        "- read        {\"path\": \"src/main.cpp\"}                         — прочитать файл\n"
        "- write       {\"path\": \"src/main.cpp\", \"content\": \"...\"}     — создать или перезаписать\n"
        "- mkdir       {\"path\": \"new/dir\"}                               — создать каталог\n"
        "- remove      {\"path\": \"old/file\"}                              — удалить\n"
        "- search      {\"path\": \".\", \"pattern\": \"regex\"}              — поиск по содержимому\n\n"
        "Правила:\n"
        "- пути только относительные, внутри рабочей папки; абсолютные и '..' отклоняются;\n"
        "- сначала читай файл, потом меняй — не перезаписывай вслепую;\n"
        "- после write коротко скажи, что изменил;\n"
        "- один блок ```tool за сообщение, результат придёт следующим сообщением."
    ).arg(QDir::toNativeSeparators(root));
}
