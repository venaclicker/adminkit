#include "workspace.h"
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QTextStream>
#include <cstdio>

#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

static int g_fail = 0;

static unsigned procId()
{
#ifdef _WIN32
    return static_cast<unsigned>(GetCurrentProcessId());
#else
    return static_cast<unsigned>(getpid());
#endif
}

static void check(bool ok, const char *what)
{
    printf("%s %s\n", ok ? "[ok]  " : "[FAIL]", what);
    if (!ok) ++g_fail;
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);

    const QString root = QDir::tempPath() + "/ws_test_" + QString::number(procId());
    QDir(root).removeRecursively();
    QDir().mkpath(root + "/src");

    Workspace ws;
    ws.setRoot(root);
    check(ws.valid(), "корень принят");

    // 1. запись внутри
    QString err;
    check(ws.writeFile("src/main.cpp", "int main(){return 0;}\n", err), "запись внутри корня");

    // 2. чтение
    QString content;
    check(ws.readFile("src/main.cpp", content, 1024) && content.contains("return 0"), "чтение файла");

    // 3. границы: ".." наружу
    check(ws.resolve("../../etc/passwd").isEmpty(), "отклонён ../..");
    check(ws.resolve("/etc/passwd").isEmpty(), "отклонён абсолютный снаружи");
    check(ws.resolve("C:/Windows/System32/cmd.exe").isEmpty(), "отклонён чужой диск");

    // 4. запись наружу должна провалиться
    check(!ws.writeFile("../escape.txt", "x", err), "запись наружу отклонена");

    // 5. list
    const QStringList items = ws.list(".", 2);
    check(!items.isEmpty(), "list вернул элементы");

    // 6. search
    check(ws.writeFile("src/util.cpp", "// marker_xyz\n", err), "второй файл");
    const QList<QString> hits = ws.search(".", "marker_xyz", 10);
    check(!hits.isEmpty(), "search нашёл строку");

    // 7. mkdir
    check(ws.makeDir("new/nested", err), "mkdir вложенный");

    // 8. remove
    check(ws.writeFile("tmp.txt", "x", err), "временный файл");
    check(ws.removePath("tmp.txt", err), "удаление файла");

    // 9. нельзя удалить корень
    check(!ws.removePath(".", err), "корень удалить нельзя");

    QDir(root).removeRecursively();
    printf("\n%s (%d провалов)\n", g_fail == 0 ? "ВСЁ ПРОШЛО" : "ЕСТЬ ОШИБКИ", g_fail);
    return g_fail == 0 ? 0 : 1;
}
