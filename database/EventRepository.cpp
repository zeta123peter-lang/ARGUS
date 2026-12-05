#include "EventRepository.h"
#include <QStringList>
#include <QDir>
#include <QFileInfo>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QUuid>
#include <QVariant>

namespace {
QString connName() { return QStringLiteral("argus_events_") + QUuid::createUuid().toString(QUuid::WithoutBraces); }
bool openDb(const QString &path, const QString &name, QSqlDatabase *db, QString *error) {
    *db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), name); db->setDatabaseName(path);
    if (db->open()) { QSqlQuery p(*db); p.exec(QStringLiteral("PRAGMA busy_timeout=5000")); return true; }
    if (error) *error = db->lastError().text(); return false;
}
void closeDb(QSqlDatabase &db, const QString &name) { db.close(); db = QSqlDatabase(); QSqlDatabase::removeDatabase(name); }
bool insertEvent(const QString &path, const AuditEvent &e, bool once, QString *error) {
    const QString name=connName(); QSqlDatabase db;
    if (!openDb(path,name,&db,error)) { closeDb(db,name); return false; }
    QSqlQuery q(db);
    q.prepare(once
        ? QStringLiteral("INSERT OR IGNORE INTO audit_events(event_key,event_type,severity,project_id,task_id,target,title,message,created_at) VALUES(?,?,?,?,?,?,?,?,?)")
        : QStringLiteral("INSERT INTO audit_events(event_key,event_type,severity,project_id,task_id,target,title,message,created_at) VALUES(?,?,?,?,?,?,?,?,?)"));
    q.addBindValue(e.eventKey.isEmpty()?QVariant():QVariant(e.eventKey));
    q.addBindValue(e.eventType); q.addBindValue(e.severity); q.addBindValue(e.projectId); q.addBindValue(e.taskId);
    q.addBindValue(e.target); q.addBindValue(e.title); q.addBindValue(e.message);
    q.addBindValue(e.createdAtUtc.isValid()?e.createdAtUtc.toUTC().toString(Qt::ISODateWithMs):QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs));
    const bool ok=q.exec() && (!once || q.numRowsAffected()>=0);
    if (!ok && error) *error=q.lastError().text(); q=QSqlQuery(); closeDb(db,name); return ok;
}
}

EventRepository::EventRepository(QString databasePath):m_path(std::move(databasePath)){}
bool EventRepository::initialize(QString *error) const {
    const QFileInfo info(m_path); if (!QDir().mkpath(info.absolutePath())) { if(error)*error=QStringLiteral("Impossible de créer le dossier SQLite des événements."); return false; }
    const QString name=connName(); QSqlDatabase db; if(!openDb(m_path,name,&db,error)){closeDb(db,name);return false;}
    QSqlQuery q(db); bool ok=q.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS audit_events(id INTEGER PRIMARY KEY AUTOINCREMENT,event_key TEXT UNIQUE,event_type TEXT NOT NULL,severity TEXT NOT NULL,project_id TEXT NOT NULL DEFAULT '',task_id TEXT NOT NULL DEFAULT '',target TEXT NOT NULL DEFAULT '',title TEXT NOT NULL,message TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL)"));
    if(ok) ok=q.exec(QStringLiteral("CREATE INDEX IF NOT EXISTS idx_audit_events_created ON audit_events(created_at DESC)"));
    if(ok) ok=q.exec(QStringLiteral("CREATE INDEX IF NOT EXISTS idx_audit_events_filters ON audit_events(severity,project_id,created_at)"));
    if(!ok&&error)*error=q.lastError().text(); q=QSqlQuery(); closeDb(db,name); return ok;
}
bool EventRepository::append(const AuditEvent &event, QString *error) const { return insertEvent(m_path,event,false,error); }
bool EventRepository::appendOnce(const AuditEvent &event, QString *error) const { return insertEvent(m_path,event,true,error); }

QList<AuditEvent> EventRepository::list(
    const QString &severity,
    const QString &projectId,
    const QDateTime &sinceUtc,
    int limit,
    QString *error) const
{
    if (error)
        error->clear();

    QList<AuditEvent> out;
    const QString name = connName();
    QSqlDatabase db;

    if (!openDb(m_path, name, &db, error)) {
        closeDb(db, name);
        return out;
    }

    QStringList conditions;

    if (!severity.isEmpty())
        conditions << QStringLiteral("severity = ?");

    if (!projectId.isEmpty())
        conditions << QStringLiteral("project_id = ?");

    if (sinceUtc.isValid())
        conditions << QStringLiteral("created_at >= ?");

    QString sql = QStringLiteral(
        "SELECT id,event_key,event_type,severity,project_id,"
        "task_id,target,title,message,created_at "
        "FROM audit_events");

    if (!conditions.isEmpty())
        sql += QStringLiteral(" WHERE ") + conditions.join(
            QStringLiteral(" AND "));

    sql += QStringLiteral(
        " ORDER BY created_at DESC,id DESC LIMIT ?");

    QSqlQuery q(db);

    if (!q.prepare(sql)) {
        if (error)
            *error = q.lastError().text();

        q = QSqlQuery();
        closeDb(db, name);
        return out;
    }

    if (!severity.isEmpty())
        q.addBindValue(severity);

    if (!projectId.isEmpty())
        q.addBindValue(projectId);

    if (sinceUtc.isValid()) {
        q.addBindValue(
            sinceUtc.toUTC().toString(Qt::ISODateWithMs));
    }

    q.addBindValue(qBound(1, limit, 10000));

    if (!q.exec()) {
        if (error)
            *error = q.lastError().text();

        q = QSqlQuery();
        closeDb(db, name);
        return out;
    }

    while (q.next()) {
        AuditEvent e;

        e.id = q.value(0).toLongLong();
        e.eventKey = q.value(1).toString();
        e.eventType = q.value(2).toString();
        e.severity = q.value(3).toString();
        e.projectId = q.value(4).toString();
        e.taskId = q.value(5).toString();
        e.target = q.value(6).toString();
        e.title = q.value(7).toString();
        e.message = q.value(8).toString();
        e.createdAtUtc = QDateTime::fromString(
            q.value(9).toString(), Qt::ISODateWithMs).toUTC();

        out.append(e);
    }

    q = QSqlQuery();
    closeDb(db, name);

    return out;
}
