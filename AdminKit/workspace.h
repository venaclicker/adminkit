#pragma once

#include <QString>
#include <QStringList>

// Безопасный доступ к файлам внутри выбранной рабочей папки.
//
// Любая операция сначала проверяет, что итоговый путь остаётся внутри корня:
// "..", абсолютные пути снаружи и симлинки наружу отсекаются. Вне корня
// операции не выполняются, даже если модель попросит.
class Workspace
{
public:
    void setRoot(const QString &root);
    QString root() const { return root_; }
    bool valid() const { return !root_.isEmpty(); }

    // Приводит запрошенный путь к абсолютному внутри корня.
    // Возвращает пустую строку, если путь выходит за пределы.
    QString resolve(const QString &rel) const;

    QStringList list(const QString &rel, int depth) const;
    bool readFile(const QString &rel, QString &out, int maxBytes) const;
    bool writeFile(const QString &rel, const QString &content, QString &err) const;
    bool makeDir(const QString &rel, QString &err) const;
    bool removePath(const QString &rel, QString &err) const;
    QStringList search(const QString &rel, const QString &pattern, int limit) const;

private:
    QString root_;
};

// Описание инструментов, которое уходит модели в системном промпте.
QString workspaceToolPrompt(const QString &root);

// --- доступ к компу вне рабочей папки (только чтение) ---------------------

// Содержимое любого каталога на диске. err — причина неудачи, если пусто.
QStringList listLocalDir(const QString &path, int depth, QString &err);

// Текст любого файла на диске. Бинарники не отдаём. err — причина неудачи.
bool readLocalFile(const QString &path, QString &out, QString &err, int maxBytes);
