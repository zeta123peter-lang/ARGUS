#include "TaskScheduler.h"

#include <QDateTime>
#include <QMetaObject>
#include <QRunnable>
#include <QUuid>
#include <algorithm>
#include <exception>
#include <utility>

namespace Argus {
namespace {
class TaskRunnable final : public QRunnable {
public:
    using Progress = std::function<void(int, const QString &)>;
    using Completion = std::function<void(const TaskExecutionResult &, bool)>;

    TaskRunnable(TaskRecord record, TaskScheduler::TaskHandler handler,
                 CancellationTokenPtr token, Progress progress, Completion completion)
        : m_record(std::move(record)), m_handler(std::move(handler)), m_token(std::move(token)),
          m_progress(std::move(progress)), m_completion(std::move(completion))
    {
        setAutoDelete(true);
    }

    void run() override
    {
        TaskExecutionResult result;
        try {
            if (m_token->isCancelled()) {
                result.success = false;
                result.message = QStringLiteral("Annulée avant exécution");
            } else {
                result = m_handler(m_record, m_token, [this](int value, const QString &message) {
                    if (m_token->isCancelled()) return;
                    m_progress(qBound(0, value, 100), message);
                });
            }
        } catch (const std::exception &e) {
            result.success = false;
            result.error = QString::fromUtf8(e.what());
        } catch (...) {
            result.success = false;
            result.error = QStringLiteral("Erreur inconnue dans le gestionnaire de tâche.");
        }
        m_completion(result, m_token->isCancelled());
    }

private:
    TaskRecord m_record;
    TaskScheduler::TaskHandler m_handler;
    CancellationTokenPtr m_token;
    Progress m_progress;
    Completion m_completion;
};
} // namespace

TaskScheduler::TaskScheduler(QString databasePath, int maxConcurrentTasks, QObject *parent)
    : QObject(parent), m_repository(std::move(databasePath))
{
    qRegisterMetaType<Argus::TaskRecord>("Argus::TaskRecord");
    m_pool.setMaxThreadCount(qBound(1, maxConcurrentTasks, 16));
    m_pool.setExpiryTimeout(30000);
}

TaskScheduler::~TaskScheduler()
{
    m_stopping = true;
    const auto activeIds = m_tokens.keys();
    for (const auto &token : m_tokens) token->cancel();
    m_pool.waitForDone();
    // Queued completion callbacks cannot run while the destructor is waiting.
    // Persist a deterministic shutdown state before releasing the repository.
    for (const QString &id : activeIds) {
        QString ignored;
        m_repository.updateStatus(id, TaskStatus::Cancelled,
                                  QStringLiteral("Annulée lors de l'arrêt d'ARGUS"), {}, &ignored);
    }
}

bool TaskScheduler::initialize(QString *error)
{
    if (error) error->clear();
    if (m_initialized) return true;
    QString repositoryError;
    if (!m_repository.initialize(&repositoryError)
        || !m_repository.recoverInterrupted(&repositoryError)) {
        if (error) *error = repositoryError;
        return false;
    }
    const auto restored = m_repository.list(10000, &repositoryError);
    if (!repositoryError.isEmpty()) {
        if (error) *error = repositoryError;
        return false;
    }
    for (const TaskRecord &record : restored) {
        m_tasks.insert(record.id, record);
        if (record.status == TaskStatus::Queued) m_pendingIds.append(record.id);
    }
    std::stable_sort(m_pendingIds.begin(), m_pendingIds.end(), [this](const QString &a, const QString &b) {
        const auto left=m_tasks.value(a), right=m_tasks.value(b);
        if (left.priority != right.priority) return left.priority > right.priority;
        return left.createdAtUtc < right.createdAtUtc;
    });
    m_initialized = true;
    dispatch();
    return true;
}

bool TaskScheduler::registerHandler(const QString &type, TaskHandler handler, QString *error)
{
    if (type.trimmed().isEmpty() || !handler) {
        if (error) *error = QStringLiteral("Type ou gestionnaire de tâche invalide.");
        return false;
    }
    if (m_handlers.contains(type)) {
        if (error) *error = QStringLiteral("Un gestionnaire existe déjà pour ce type.");
        return false;
    }
    m_handlers.insert(type, std::move(handler));
    if (m_initialized)
        dispatch();
    return true;
}

QString TaskScheduler::submit(const QString &type, const QJsonObject &payload, int priority, QString *error)
{
    if (!m_initialized || m_stopping) {
        if (error) *error = QStringLiteral("Le planificateur n'est pas initialisé ou s'arrête.");
        return {};
    }
    if (!m_handlers.contains(type)) {
        if (error) *error = QStringLiteral("Aucun gestionnaire enregistré pour le type demandé.");
        return {};
    }
    TaskRecord record;
    record.id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    record.type = type;
    record.payload = payload;
    record.priority = qBound(-1000, priority, 1000);
    record.status = TaskStatus::Queued;
    record.message = QStringLiteral("En attente");
    record.createdAtUtc = QDateTime::currentDateTimeUtc();
    record.updatedAtUtc = record.createdAtUtc;
    if (!m_repository.insert(record, error)) return {};
    m_tasks.insert(record.id, record);
    m_pendingIds.append(record.id);
    std::stable_sort(m_pendingIds.begin(), m_pendingIds.end(), [this](const QString &a, const QString &b) {
        const auto left=m_tasks.value(a), right=m_tasks.value(b);
        if (left.priority != right.priority) return left.priority > right.priority;
        return left.createdAtUtc < right.createdAtUtc;
    });
    emitTask(record);
    dispatch();
    return record.id;
}

bool TaskScheduler::cancel(const QString &taskId, QString *error)
{
    auto it = m_tasks.find(taskId);
    if (it == m_tasks.end()) {
        if (error) *error = QStringLiteral("Tâche inconnue.");
        return false;
    }
    if (it->status == TaskStatus::Succeeded || it->status == TaskStatus::Failed
        || it->status == TaskStatus::Cancelled || it->status == TaskStatus::Interrupted) {
        if (error) *error = QStringLiteral("Cette tâche est déjà terminée.");
        return false;
    }
    if (m_tokens.contains(taskId)) {
        m_tokens.value(taskId)->cancel();
        it->message = QStringLiteral("Annulation demandée");
        it->updatedAtUtc = QDateTime::currentDateTimeUtc();
        if (!m_repository.update(*it, error)) return false;
        emitTask(*it);
    } else {
        m_pendingIds.removeAll(taskId);
        it->status = TaskStatus::Cancelled;
        it->message = QStringLiteral("Annulée avant exécution");
        it->updatedAtUtc = QDateTime::currentDateTimeUtc();
        if (!m_repository.update(*it, error)) return false;
        emitTask(*it);
        emit taskCompleted(*it);
    }
    return true;
}

TaskRecord TaskScheduler::task(const QString &taskId) const
{
    return m_tasks.value(taskId);
}

QList<TaskRecord> TaskScheduler::tasks(int limit, QString *error) const
{
    return m_repository.list(limit, error);
}

void TaskScheduler::dispatch()
{
    if (!m_initialized || m_stopping) return;
    while (m_activeCount < m_pool.maxThreadCount() && !m_pendingIds.isEmpty()) {
        const QString id = m_pendingIds.takeFirst();
        auto it = m_tasks.find(id);
        if (it == m_tasks.end() || it->status != TaskStatus::Queued) continue;
        const auto handlerIt = m_handlers.constFind(it->type);
        if (handlerIt == m_handlers.cend()) {
            it->status = TaskStatus::Failed;
            it->error = QStringLiteral("Gestionnaire indisponible après restauration.");
            it->message = QStringLiteral("Échec");
            it->updatedAtUtc = QDateTime::currentDateTimeUtc();
            QString dbError; m_repository.update(*it, &dbError);
            if (!dbError.isEmpty()) emit schedulerError(dbError);
            emitTask(*it); emit taskCompleted(*it);
            continue;
        }
        const auto handler = handlerIt.value();
        auto token = std::make_shared<CancellationToken>();
        m_tokens.insert(id, token);
        it->status = TaskStatus::Running;
        it->progress = 0;
        it->message = QStringLiteral("Démarrage");
        it->updatedAtUtc = QDateTime::currentDateTimeUtc();
        QString dbError;
        if (!m_repository.update(*it, &dbError)) {
            m_tokens.remove(id);
            it->status = TaskStatus::Failed;
            it->error = dbError;
            emit schedulerError(dbError); emitTask(*it); emit taskCompleted(*it);
            continue;
        }
        ++m_activeCount;
        const TaskRecord snapshot = *it;
        emitTask(*it);
        auto progress = [this, id](int value, const QString &message) {
            QMetaObject::invokeMethod(this, [this, id, value, message] { handleProgress(id, value, message); }, Qt::QueuedConnection);
        };
        auto completion = [this, id](const TaskExecutionResult &result, bool cancelled) {
            QMetaObject::invokeMethod(this, [this, id, result, cancelled] { handleCompletion(id, result, cancelled); }, Qt::QueuedConnection);
        };
        m_pool.start(new TaskRunnable(snapshot, handler, token, std::move(progress), std::move(completion)));
    }
}

void TaskScheduler::handleProgress(const QString &taskId, int progress, const QString &message)
{
    auto it = m_tasks.find(taskId);
    if (it == m_tasks.end() || it->status != TaskStatus::Running) return;
    it->progress = qBound(0, progress, 100);
    it->message = message;
    it->updatedAtUtc = QDateTime::currentDateTimeUtc();
    QString error;
    if (!m_repository.update(*it, &error)) emit schedulerError(error);
    emitTask(*it);
}

void TaskScheduler::handleCompletion(const QString &taskId, const TaskExecutionResult &result, bool cancelled)
{
    auto it = m_tasks.find(taskId);
    if (it == m_tasks.end()) return;
    m_tokens.remove(taskId);
    m_activeCount = qMax(0, m_activeCount - 1);
    it->updatedAtUtc = QDateTime::currentDateTimeUtc();
    it->error = result.error;
    it->resultJson = result.resultJson;
    if (cancelled) {
        it->status = TaskStatus::Cancelled;
        it->message = result.message.isEmpty() ? QStringLiteral("Annulée — résultats partiels conservés") : result.message;
    } else if (result.success) {
        it->status = TaskStatus::Succeeded;
        it->progress = 100;
        it->message = result.message.isEmpty() ? QStringLiteral("Terminée") : result.message;
    } else {
        it->status = TaskStatus::Failed;
        it->message = result.message.isEmpty() ? QStringLiteral("Échec") : result.message;
    }
    QString error;
    if (!m_repository.update(*it, &error)) emit schedulerError(error);
    emitTask(*it);
    emit taskCompleted(*it);
    dispatch();
}

void TaskScheduler::emitTask(const TaskRecord &taskRecord)
{
    emit taskChanged(taskRecord);
}

} // namespace Argus
