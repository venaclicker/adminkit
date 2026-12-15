# StealthIt / uac — исследование обхода UAC + AdminKit

Личный стенд для изучения механизмов повышения прав в Windows и админского
тулинга. Всё проверялось **на собственной машине** (Windows 11 22631, split-token
администратор).

> Код работает только для split-token администратора: учётка входит в
> «Администраторы», но без повышения. Для обычного пользователя скрытого
> полного токена не существует — поднимать нечего.

## Что внутри

| каталог | назначение |
|---|---|
| `bypass/` | методы повышения: ICMLuaUtil (CMSTPLUA), LinkedToken, fodhelper, cmstp, авто-перебор, резидентный демон + помощник |
| `AdminKit/` | Qt-приложение: запуск от админа, анализ токена, VPN/DPI, AI-помощник, кейлоггер, SAM |
| `nocap/` | пробы и заметки |
| `*.cpp`, `elvint.h` | отдельные проверки механизмов |

## AdminKit

Qt 6 + MinGW. Вкладки: запуск от админа, анализ системы, гигиена учёток,
AI-помощник (OpenAI-совместимый API, конфиги, инструменты чтения/запуска),
VPN (Xray/Zapret), утилиты (кейлоггер на `WH_KEYBOARD_LL`, SAM → хеши).

Сборка:

```bat
set PATH=C:\Qt\6.11.1\mingw_64\bin;C:\Qt\Tools\mingw1310_64\bin;%PATH%
cmake -S AdminKit -B AdminKit/build -G Ninja -DCMAKE_PREFIX_PATH=C:\Qt\6.11.1\mingw_64 -DCMAKE_BUILD_TYPE=Release
cmake --build AdminKit/build
```

Подробности — в `AdminKit/README.md`, результаты замеров — в `RESEARCH.md`.

## Ограничения

- Только свои машины и свои учётки.
- Код не подписан, драйверов не ставит.
- Цифры и поведение зависят от сборки Windows; всё, что здесь написано,
  измерено на конкретной версии и может отличаться на другой.

  curl https://api.melonapi.online/v1/chat/completions \
  -H "Authorization: Bearer sk-QhsVoTVeltzoh1qLPNRdatHJGtuenXlD2ydvvwuyL6wOWGSr" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "Apertus-v1.5-8B",
    "messages": [{"role": "user", "content": "Привет, Melon!"}]
  }'

  DeepSeek V4.1 Flash 1214 Free

  GPT 6 Luna Free

  
GPT 6.3 Astra Free

  
