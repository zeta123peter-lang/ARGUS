#pragma once

#include "TaskRecord.h"
#include "TaskRepository.h"
#include "../CancellationToken.h"

#include <QObject>
#include <QHash>
#include <QThreadPool>
#include <functional>

namespace Argus {

class TaskScheduler final : public QObject {
    Q_OBJECT
public:
    using ProgressCallback = std::function<void(int, const QString &)>;
    using TaskHandler = std::function<TaskExecutionResult(const TaskRecord &, const CancellationTokenPtr &, const ProgressCallback &)>;

    explicit TaskScheduler(QString databasePath, int maxConcurrentTasks = 2, QObject *parent = nullptr);
    ~TaskScheduler() override;

    bool initialize(QString *error = nullptr);
    bool registerHandler(const QString &type, TaskHandler handler, QString *error = nullptr);
    QString submit(const QString &type, const QJsonObject &payload, int priority = 0, QString *error = nullptr);
    bool cancel(const QString &taskId, QString *error = nullptr);
    TaskRecord task(const QString &taskId) const;
    QList<TaskRecord> tasks(int limit = 500, QString *error = nullptr) const;
    int activeCount() const { return m_activeCount; }
    int queuedCount() const { return m_pendingIds.size(); }
    QString databasePath() const { return m_repository.path(); }

signals:
    void taskChanged(const Argus::TaskRecord &task);
    void taskCompleted(const Argus::TaskRecord &task);
    void schedulerError(const QString &message);

private:
    void dispatch();
    void handleProgress(const QString &taskId, int progress, const QString &message);
    void handleCompletion(const QString &taskId, const TaskExecutionResult &result, bool cancelled);
    void emitTask(const TaskRecord &task);

    TaskRepository m_repository;
    QThreadPool m_pool;
    QHash<QString, TaskHandler> m_handlers;
    QHash<QString, TaskRecord> m_tasks;
    QHash<QString, CancellationTokenPtr> m_tokens;
    QList<QString> m_pendingIds;
    int m_activeCount = 0;
    bool m_initialized = false;
    bool m_stopping = false;
};

} // namespace Argus
