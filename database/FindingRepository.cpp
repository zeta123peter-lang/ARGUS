#include "FindingRepository.h"
#include <QFileInfo>
#include <QDir>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QVariant>
#include <QUuid>

namespace {
QString connectionName() { return QStringLiteral("argus_repo_") + QUuid::createUuid().toString(QUuid::WithoutBraces); }
}
FindingRepository::FindingRepository(QString path) : m_path(std::move(path)) {
    if (m_path.isEmpty()) m_path = QDir::homePath() + "/.argus-professional/argus.sqlite3";
}
bool FindingRepository::open(QString *error) {
    const QFileInfo info(m_path);
    if (!QDir().mkpath(info.absolutePath())) { if (error) *error = "Impossible de créer le dossier SQLite."; return false; }
    const QString name = connectionName(); bool ok = false;
    {
        auto db = QSqlDatabase::addDatabase("QSQLITE", name); db.setDatabaseName(m_path);
        if (!db.open()) { if (error) *error = db.lastError().text(); }
        else {
            {
                QSqlQuery q(db);
                ok = q.exec("CREATE TABLE IF NOT EXISTS findings (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, target TEXT NOT NULL, category TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL, state TEXT NOT NULL, evidence TEXT, remediation TEXT)")
                    && q.exec("CREATE INDEX IF NOT EXISTS idx_findings_timestamp ON findings(timestamp)");
                if (!ok && error) *error = q.lastError().text();
            }
            db.close();
        }
    }
    QSqlDatabase::removeDatabase(name); return ok;
}
bool FindingRepository::save(const Finding &f, QString *error) {
    const QString name = connectionName(); bool ok = false;
    {
        auto db = QSqlDatabase::addDatabase("QSQLITE", name); db.setDatabaseName(m_path);
        if (!db.open()) { if (error) *error = db.lastError().text(); }
        else { QSqlQuery q(db); q.prepare("INSERT INTO findings(timestamp,target,category,title,severity,state,evidence,remediation) VALUES(?,?,?,?,?,?,?,?)");
            q.addBindValue(f.timestamp); q.addBindValue(f.target); q.addBindValue(f.category); q.addBindValue(f.title); q.addBindValue(f.severity); q.addBindValue(f.state); q.addBindValue(f.evidence); q.addBindValue(f.remediation);
            ok = q.exec(); if (!ok && error) *error = q.lastError().text(); db.close(); }
    }
    QSqlDatabase::removeDatabase(name); return ok;
}
QList<Finding> FindingRepository::latest(int limit, QString *error) const {
    QList<Finding> rows; const QString name = connectionName();
    {
        auto db = QSqlDatabase::addDatabase("QSQLITE", name); db.setDatabaseName(m_path);
        if (!db.open()) { if (error) *error = db.lastError().text(); }
        else { QSqlQuery q(db); q.prepare("SELECT timestamp,target,category,title,severity,state,evidence,remediation FROM findings ORDER BY id DESC LIMIT ?"); q.addBindValue(qBound(1, limit, 10000));
            if (q.exec()) while (q.next()) rows.append({q.value(0).toString(),q.value(1).toString(),q.value(2).toString(),q.value(3).toString(),q.value(4).toString(),q.value(5).toString(),q.value(6).toString(),q.value(7).toString()});
            else if (error) *error = q.lastError().text(); db.close(); }
    }
    QSqlDatabase::removeDatabase(name); return rows;
}
