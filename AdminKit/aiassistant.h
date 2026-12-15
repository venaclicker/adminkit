#pragma once

#include <QObject>
#include <QString>
#include <QStringList>
#include <QJsonArray>

#include "workspace.h"

class QNetworkAccessManager;
class QNetworkReply;
class Elevator;

// Клиент к OpenAI-совместимому API (chat/completions + models).
//
// Поддерживает любой провайдер с тем же протоколом: OpenAI, DeepSeek,
// OpenRouter, Groq, Together, локальные llama.cpp/ollama с /v1 и т.д.
// Ключ хранится зашифрованным через DPAPI — в открытом виде на диске его нет.
class AiClient : public QObject
{
    Q_OBJECT
public:
    explicit AiClient(QObject *parent = nullptr);

    void setEndpoint(const QString &baseUrl, const QString &apiKey);
    void setModel(const QString &model);
    void setSystemPrompt(const QString &prompt);
    void setTemperature(double t);

    // Рабочая папка: пока задана, модель получает инструменты и может
    // читать/править файлы внутри неё. Пустая строка выключает инструменты.
    void setWorkspaceRoot(const QString &root);
    QString workspaceRoot() const { return ws_.root(); }
    Workspace &workspace() { return ws_; }

    QString endpoint() const { return base_; }
    QString apiKey() const { return key_; }
    QString model() const { return model_; }
    QString systemPrompt() const { return system_; }

    void clearHistory();
    void send(const QString &userText);
    void fetchModels();

    bool busy() const { return busy_; }

    // Шифрование ключа для хранения в настройках (DPAPI, текущий профиль).
    static QByteArray protect(const QByteArray &plain);
    static QByteArray unprotect(const QByteArray &blob);

    // Привязка Elevator для выполнения команд с повышенными правами.
    void setElevator(Elevator *el) { el_ = el; }

signals:
    void modelsReady(const QStringList &models);
    void replyReady(const QString &text);
    void errorOccurred(const QString &message);
    void busyChanged(bool busy);
    // Строка журнала о выполненном инструменте (для отображения в чате).
    void toolLog(const QString &line);
    void toolCall(const QString &name, const QString &args);

private:
    void emitError(const QString &msg);
    void setBusy(bool b);
    void postChat();
    QString buildSystemPrompt() const;
    QString buildChatPrompt() const;
    QString deEcho(const QString &content) const;

    // Ищет в ответе модели блок ```tool {json} ```.
    // sawBlock выставляется в true, если блок в ответе присутствует, даже когда
    // разобрать его не удалось (тогда модель просят повторить в верном формате).
    static bool extractToolCall(const QString &text, QString &name, QJsonObject &args,
                               bool *sawBlock = nullptr);
    // Выполняет вызов; возвращает текст-результат для следующего запроса.
    QString runTool(const QString &name, const QJsonObject &args);

    QNetworkAccessManager *net_ = nullptr;
    QNetworkReply *pending_ = nullptr;

    QString base_;
    QString key_;
    QString model_;
    QString system_;
    double temp_ = 0.7;

    Workspace ws_;
    Elevator *el_ = nullptr;   // для exec_admin; null = команда недоступна

    QJsonArray history_;
    bool busy_ = false;
    bool chatOnly_ = false;    // текущий ответ — обычная болтовня, без инструментов
    bool toolIntent_ = false;  // пользователь просит данные с машины
    int refuseRetries_ = 0;    // попытки переубедить модель, которая отрицает инструменты
    int toolRetries_ = 0;      // попытки починить кривой вызов инструмента
};

QString aiNormalizeBase(QString base);
