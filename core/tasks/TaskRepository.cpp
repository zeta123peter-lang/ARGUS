#include "TaskRepository.h"

#include <QDir>
#include <QJsonDocument>
#include <QFileInfo>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QUuid>
#include <QVariant>
#include <utility>

namespace Argus {
namespace {
QString connectionName()
{
    return QStringLiteral("argus_tasks_") + QUuid::createUuid().toString(QUuid::WithoutBraces);
}

bool openDatabase(const QString &path, const QString &name, QSqlDatabase *db, QString *error)
{
    *db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), name);
    db->setDatabaseName(path);
    if (db->open()) {
        QSqlQuery pragma(*db);
        pragma.exec(QStringLiteral("PRAGMA busy_timeout=5000"));
        return true;
    }
    if (error) *error = db->lastError().text();
    return false;
}

void closeDatabase(QSqlDatabase &db, const QString &name)
{
    db.close();
    db = QSqlDatabase();
    QSqlDatabase::removeDatabase(name);
}

QVariant dateValue(const QDateTime &value)
{
    return value.toUTC().toString(Qt::ISODateWithMs);
}
} // namespace

QString taskStatusName(TaskStatus status)
{
    switch (status) {
    case TaskStatus::Queued: return QStringLiteral("QUEUED");
    case TaskStatus::Running: return QStringLiteral("RUNNING");
    case TaskStatus::Succeeded: return QStringLiteral("SUCCEEDED");
    case TaskStatus::Failed: return QStringLiteral("FAILED");
    case TaskStatus::Cancelled: return QStringLiteral("CANCELLED");
    case TaskStatus::Interrupted: return QStringLiteral("INTERRUPTED");
    }
    return QStringLiteral("FAILED");
}

TaskStatus taskStatusFromName(const QString &name)
{
    if (name == QLatin1String("RUNNING")) return TaskStatus::Running;
    if (name == QLatin1String("SUCCEEDED")) return TaskStatus::Succeeded;
    if (name == QLatin1String("FAILED")) return TaskStatus::Failed;
    if (name == QLatin1String("CANCELLED")) return TaskStatus::Cancelled;
    if (name == QLatin1String("INTERRUPTED")) return TaskStatus::Interrupted;
    return TaskStatus::Queued;
}

TaskRepository::TaskRepository(QString databasePath) : m_path(std::move(databasePath))
{
    if (m_path.isEmpty())
        m_path = QDir::homePath() + QStringLiteral("/.argus-professional/tasks.sqlite3");
}

bool TaskRepository::initialize(QString *error) const
{
    const QFileInfo info(m_path);
    if (!QDir().mkpath(info.absolutePath())) {
        if (error) *error = QStringLiteral("Impossible de créer le dossier de la base des tâches.");
        return false;
    }
    const QString name = connectionName();
    QSqlDatabase db;
    if (!openDatabase(m_path, name, &db, error)) {
        closeDatabase(db, name);
        return false;
    }
    {
        QSqlQuery journal(db);
        journal.exec(QStringLiteral("PRAGMA journal_mode=WAL"));
    }
    QSqlQuery query(db);
    bool ok = query.exec(QStringLiteral(
        "CREATE TABLE IF NOT EXISTS tasks ("
        "id TEXT PRIMARY KEY, type TEXT NOT NULL, payload_json TEXT NOT NULL, priority INTEGER NOT NULL, "
        "status TEXT NOT NULL, progress INTEGER NOT NULL DEFAULT 0, message TEXT NOT NULL DEFAULT '', "
        "error TEXT NOT NULL DEFAULT '', result_json TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)"))
        && query.exec(QStringLiteral("CREATE INDEX IF NOT EXISTS idx_tasks_status_priority ON tasks(status, priority DESC, created_at ASC)"));
    if (ok) {
        QSqlQuery columns(db);
        bool hasResultJson = false;
        if (columns.exec(QStringLiteral("PRAGMA table_info(tasks)")))
            while (columns.next()) if (columns.value(1).toString() == QLatin1String("result_json")) hasResultJson = true;
        columns = QSqlQuery();
        if (!hasResultJson) {
            QSqlQuery migration(db);
            ok = migration.exec(QStringLiteral("ALTER TABLE tasks ADD COLUMN result_json TEXT NOT NULL DEFAULT ''"));
            if (!ok && error) *error = migration.lastError().text();
        }
    }
    if (!ok && error && error->isEmpty()) *error = query.lastError().text();
    query = QSqlQuery();
    closeDatabase(db, name);
    return ok;
}

bool TaskRepository::insert(const TaskRecord &task, QString *error) const
{
    const QString name = connectionName(); QSqlDatabase db;
    if (!openDatabase(m_path, name, &db, error)) { closeDatabase(db, name); return false; }
    QSqlQuery q(db);
    q.prepare(QStringLiteral("INSERT INTO tasks(id,type,payload_json,priority,status,progress,message,error,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)"));
    q.addBindValue(task.id); q.addBindValue(task.type); q.addBindValue(QString::fromUtf8(QJsonDocument(task.payload).toJson(QJsonDocument::Compact)));
    q.addBindValue(task.priority); q.addBindValue(taskStatusName(task.status)); q.addBindValue(task.progress);
    q.addBindValue(task.message.isNull() ? QStringLiteral("") : task.message);
    q.addBindValue(task.error.isNull() ? QStringLiteral("") : task.error); q.addBindValue(dateValue(task.createdAtUtc)); q.addBindValue(dateValue(task.updatedAtUtc));
    const bool ok = q.exec(); if (!ok && error) *error = q.lastError().text();
    q = QSqlQuery(); closeDatabase(db, name); return ok;
}

bool TaskRepository::update(const TaskRecord &task, QString *error) const
{
    const QString name = connectionName(); QSqlDatabase db;
    if (!openDatabase(m_path, name, &db, error)) { closeDatabase(db, name); return false; }
    QSqlQuery q(db);
    q.prepare(QStringLiteral("UPDATE tasks SET status=?,progress=?,message=?,error=?,result_json=?,updated_at=? WHERE id=?"));
    q.addBindValue(taskStatusName(task.status)); q.addBindValue(task.progress); q.addBindValue(task.message);
    q.addBindValue(task.error.isNull() ? QStringLiteral("") : task.error);
    q.addBindValue(task.resultJson.isNull() ? QStringLiteral("") : task.resultJson);
    q.addBindValue(dateValue(task.updatedAtUtc)); q.addBindValue(task.id);
    const bool ok = q.exec() && q.numRowsAffected() == 1;
    if (!ok && error) *error = q.lastError().text().isEmpty() ? QStringLiteral("Tâche introuvable lors de la mise à jour.") : q.lastError().text();
    q = QSqlQuery(); closeDatabase(db, name); return ok;
}

bool TaskRepository::updateStatus(const QString &id, TaskStatus status, const QString &message,
                                  const QString &errorText, QString *error) const
{
    const QString name = connectionName(); QSqlDatabase db;
    if (!openDatabase(m_path, name, &db, error)) { closeDatabase(db, name); return false; }
    QSqlQuery q(db);
    q.prepare(QStringLiteral("UPDATE tasks SET status=?,message=?,error=?,updated_at=? WHERE id=?"));
    q.addBindValue(taskStatusName(status));
    q.addBindValue(message.isNull() ? QStringLiteral("") : message);
    q.addBindValue(errorText.isNull() ? QStringLiteral("") : errorText);
    q.addBindValue(dateValue(QDateTime::currentDateTimeUtc())); q.addBindValue(id);
    const bool executed = q.exec();
    const bool ok = executed && q.numRowsAffected() == 1;
    if (!ok && error) *error = q.lastError().text().isEmpty()
        ? QStringLiteral("Tâche introuvable lors de la mise à jour du statut.") : q.lastError().text();
    q = QSqlQuery(); closeDatabase(db, name); return ok;
}

bool TaskRepository::recoverInterrupted(QString *error) const
{
    const QString name = connectionName(); QSqlDatabase db;
    if (!openDatabase(m_path, name, &db, error)) { closeDatabase(db, name); return false; }
    QSqlQuery q(db);
    q.prepare(QStringLiteral("UPDATE tasks SET status='INTERRUPTED',message='Interrompue par l’arrêt précédent',updated_at=? WHERE status='RUNNING'"));
    q.addBindValue(dateValue(QDateTime::currentDateTimeUtc()));
    const bool ok = q.exec(); if (!ok && error) *error = q.lastError().text();
    q = QSqlQuery(); closeDatabase(db, name); return ok;
}

QList<TaskRecord> TaskRepository::list(int limit, QString *error) const
{
    QList<TaskRecord> tasks;
    const QString name = connectionName(); QSqlDatabase db;
    if (!openDatabase(m_path, name, &db, error)) { closeDatabase(db, name); return tasks; }
    QSqlQuery q(db);
    q.prepare(QStringLiteral("SELECT id,type,payload_json,priority,status,progress,message,error,result_json,created_at,updated_at FROM tasks ORDER BY created_at DESC LIMIT ?"));
    q.addBindValue(qBound(1, limit, 10000));
    if (q.exec()) {
        while (q.next()) {
            TaskRecord t; t.id=q.value(0).toString(); t.type=q.value(1).toString();
            const auto doc=QJsonDocument::fromJson(q.value(2).toString().toUtf8()); t.payload=doc.object();
            t.priority=q.value(3).toInt(); t.status=taskStatusFromName(q.value(4).toString());
            t.progress=q.value(5).toInt(); t.message=q.value(6).toString(); t.error=q.value(7).toString();
            t.resultJson=q.value(8).toString();
            t.createdAtUtc=QDateTime::fromString(q.value(9).toString(),Qt::ISODateWithMs).toUTC();
            t.updatedAtUtc=QDateTime::fromString(q.value(10).toString(),Qt::ISODateWithMs).toUTC();
            tasks.append(std::move(t));
        }
    } else if (error) *error=q.lastError().text();
    q=QSqlQuery(); closeDatabase(db,name); return tasks;
}

} // namespace Argus
