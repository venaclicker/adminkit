#pragma once

#include <QString>
#include <QJsonObject>

// Разбор блока вызова инструмента из ответа модели.
//
// Модель отвечает блоком одного из видов:
//   ```tool
//   {"name": "listdir", "args": {"path": "C:\\", "depth": 1}}
//   ```
// и допускается плоский вариант {"name": "listdir", "path": "C:\\"}.
//
// Возвращает true, если вызов разобран. sawBlock выставляется в true, когда
// блок в тексте есть, но разобрать его не удалось — это позволяет попросить
// модель повторить в верном формате вместо молчаливого игнорирования.
bool aiParseToolCall(const QString &text, QString &name, QJsonObject &args,
                     bool *sawBlock = nullptr);

// Каноническое имя инструмента по синониму модели ("ls" → "listdir").
QString aiCanonicalToolName(const QString &raw);
