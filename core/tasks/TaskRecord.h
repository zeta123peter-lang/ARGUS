#pragma once

#include <QDateTime>
#include <QJsonObject>
#include <QString>
#include <QMetaType>

namespace Argus {

enum class TaskStatus { Queued, Running, Succeeded, Failed, Cancelled, Interrupted };

struct TaskRecord {
    QString id;
    QString type;
    QJsonObject payload;
    int priority = 0;
    TaskStatus status = TaskStatus::Queued;
    int progress = 0;
    QString message = QStringLiteral("");
    QString error = QStringLiteral("");
    QString resultJson = QStringLiteral(""); // Structured audit output, stored independently from task status text.
    QDateTime createdAtUtc;
    QDateTime updatedAtUtc;
};

struct TaskExecutionResult {
    bool success = true;
    QString message;
    QString error;
    QString resultJson;
};

QString taskStatusName(TaskStatus status);
TaskStatus taskStatusFromName(const QString &name);

} // namespace Argus

Q_DECLARE_METATYPE(Argus::TaskRecord)
