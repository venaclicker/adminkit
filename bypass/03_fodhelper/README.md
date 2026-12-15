# 03_fodhelper — перехват ms-settings

Классический метод: запись команды в `HKCU\Software\Classes\ms-settings\Shell\Open\command`
и запуск auto-elevated `fodhelper.exe` с URI `ms-settings:`.

## Статус на этом хосте

**Не работает и по умолчанию заблокирован в самом инструменте.**

Две причины:

1. `HKLM\Software\Classes\ms-settings\Shell\Open\command` содержит
   `DelegateExecute = {4ed3a719-cea8-4bd9-910d-e252f997afc2}` — URI уходит в
   пакетное приложение «Параметры» мимо shell-команды. Убрать значение можно
   только записью в HKLM, прав нет.
2. Запуск `fodhelper.exe` поднимает **видимое окно UAC** — ровно то, чего не
   должно быть. Процесс `fodhelper` при этом может висеть в ожидании согласия.

Поэтому без `--force` программа только печатает объяснение и выходит с кодом 1.
Реестр не трогается.

## Использование

```
fodhelper.exe                       # объяснение, код 1
fodhelper.exe --force "cmd.exe /c echo test"   # реальная попытка
```

## Сборка

```bat
build.cmd
```

Метод оставлен для других сборок Windows, где `DelegateExecute` отсутствует.
