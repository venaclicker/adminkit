#pragma once

#include <QString>

// Снятие локальных хешей из SAM.
//
// Схема: теневая копия тома (vssadmin) -> копия SYSTEM/SAM/SECURITY ->
// расшифровка через impacket secretsdump -> строки вида user:rid:lm:nt:::
// в формате hashcat -m 1000.
//
// Всё требует прав администратора: SAM залочен и доступен только SYSTEM,
// поэтому берём файл из теневой копии, а не из живой системы.
namespace SamDump {

bool elevated();

// Куда складывать: %LOCALAPPDATA%\AdminKit\sam
QString defaultOutDir();

// Полный цикл. Возвращает отчёт (его же пишет в <outDir>\report.txt).
// При ошибке возвращает пустую строку и заполняет error.
QString run(const QString &outDir, QString *error);

// Разбор вывода secretsdump: оставляет только строки с хешами.
QString parseHashes(const QString &dumpOutput);

// Команда для hashcat по готовому файлу.
QString hashcatCommand(const QString &hashesFile);

} // namespace SamDump
