# 01_icmlua — CMSTPLUA / ICMLuaUtil

Прямая активация auto-elevated COM-сервера `CMSTPLUA` через elevation-моникер
и вызов `ShellExec` с корректным слотом vtable.

## Как работает

1. PEB-маска: `ImagePathName` и `CommandLine` перезаписываются на доверенный
   бинарник Microsoft — AppInfo сверяет имя клиента, без этого отказ.
2. `CoGetObject("Elevation:Administrator!new:{CLSID}")` — тихая активация
   через `cmstplua.dll` в повышенном `dllhost.exe`.
3. `ShellExec` (9-й слот vtable) запускает нужный процесс уже с HIGH-токеном.

## Ротация масок

AppInfo разрешает тихое повышение один раз на пару (имя образа из PEB, CLSID)
за сессию входа. Повторная активация с той же маской даёт `0x800704C7`.
Поэтому каждая маска используется один раз, а индекс хранится в
`%LOCALAPPDATA%\uacbypass\mask.idx`.

## Использование

```
icmlua.exe                          # cmd.exe от админа
icmlua.exe "whoami /groups"         # команда
icmlua.exe --mask mshta.exe "cmd"   # конкретная маска
icmlua.exe --mask reset             # сбросить ротацию
icmlua.exe --list-masks             # список масок
icmlua.exe --hide "cmd /c echo x"   # без окна консоли
```

## Сборка

```bat
build.cmd
```

## Проверено

4 запуска подряд в одной сессии — все дали HIGH-процесс (`S-1-16-12288`).
Подробности в [../RESULTS.md](../RESULTS.md).
