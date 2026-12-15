# 02_linkedtoken — связанный полный токен

Дублирование полного (linked) токена из фильтрованного токена split-админа и
запуск процесса через `CreateProcessWithTokenW` / `CreateProcessAsUserW`.

## Как работает

Split-токен администратора всегда несёт внутри полный токен (`TokenLinkedToken`).
Идея: достать его и запустить процесс напрямую — без COM и AppInfo.

## Статус на этом хосте

**Не работает.**

```
[*] связанный токен получен и повышен
[*] CreateProcessWithTokenW...
[-] CreateProcessWithTokenW: 1314 (0x00000522)
[-] CreateProcessAsUser:      1346 (0x00000546)
```

- `1314` = `ERROR_PRIVILEGE_NOT_HELD` — в фильтрованном токене нет
  `SeImpersonatePrivilege` и `SeAssignPrimaryTokenPrivilege`.
- `1346` = `ERROR_BAD_IMPERSONATION_LEVEL` — токен нельзя применить как primary.

## Использование

```
linkedtoken.exe "whoami /groups"
```

## Сборка

```bat
build.cmd
```

Полезен на сборках, где привилегии не урезаны; на Win11 22631 — нет.
