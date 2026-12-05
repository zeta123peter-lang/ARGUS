#include "FindingCorrelationRepository.h"
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QUuid>

namespace {
QString connectionName() { return QStringLiteral("argus_correlation_") + QUuid::createUuid().toString(QUuid::WithoutBraces); }
}

FindingCorrelationRepository::FindingCorrelationRepository(QString path) : m_path(std::move(path)) {}

bool FindingCorrelationRepository::initialize(QString *error) {
    QDir().mkpath(QFileInfo(m_path).absolutePath());
    const QString name = connectionName(); bool ok = false;
    {
        auto db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), name);
        db.setDatabaseName(m_path);
        if (!db.open()) { if (error) *error = db.lastError().text(); }
        else {
            QSqlQuery q(db);
            ok = q.exec("CREATE TABLE IF NOT EXISTS finding_correlations ("
                        "fingerprint TEXT PRIMARY KEY, group_id TEXT NOT NULL, target TEXT NOT NULL, "
                        "category TEXT NOT NULL, title TEXT NOT NULL, cve TEXT NOT NULL, cwe TEXT NOT NULL, "
                        "first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, occurrences INTEGER NOT NULL DEFAULT 1)");
            if (ok) ok = q.exec("CREATE INDEX IF NOT EXISTS idx_finding_correlations_group ON finding_correlations(group_id)");
            if (!ok && error) *error = q.lastError().text();
            db.close();
        }
    }
    QSqlDatabase::removeDatabase(name);
    return ok;
}

bool FindingCorrelationRepository::observe(const Finding &finding, const QString &cve,
        const QString &cwe, CorrelationResult *result, QString *error) {
    const QString fp = FindingCorrelation::fingerprint(finding);
    const QString group = FindingCorrelation::groupId(finding, cve, cwe);
    const QString now = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    const QString name = connectionName(); bool ok = false; CorrelationResult out;
    {
        auto db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), name);
        db.setDatabaseName(m_path);
        if (!db.open()) { if (error) *error = db.lastError().text(); }
        else {
            db.transaction();
            QSqlQuery existing(db); existing.prepare("SELECT occurrences FROM finding_correlations WHERE fingerprint=?");
            existing.addBindValue(fp);
            const bool queried = existing.exec();
            const bool duplicate = queried && existing.next();
            const int previousOccurrences = duplicate ? existing.value(0).toInt() : 0;
            existing.finish();
            QSqlQuery q(db);
            if (duplicate) {
                q.prepare("UPDATE finding_correlations SET group_id=?, last_seen=?, occurrences=occurrences+1, cve=CASE WHEN ?='' THEN cve ELSE ? END, cwe=CASE WHEN ?='' THEN cwe ELSE ? END WHERE fingerprint=?");
                q.addBindValue(group); q.addBindValue(now); q.addBindValue(cve.trimmed()); q.addBindValue(cve.trimmed());
                q.addBindValue(cwe.trimmed()); q.addBindValue(cwe.trimmed()); q.addBindValue(fp);
            } else {
                q.prepare("INSERT INTO finding_correlations(fingerprint,group_id,target,category,title,cve,cwe,first_seen,last_seen,occurrences) VALUES(?,?,?,?,?,?,?,?,?,1)");
                q.addBindValue(fp); q.addBindValue(group); q.addBindValue(finding.target);
                q.addBindValue(finding.category); q.addBindValue(finding.title);
                q.addBindValue(cve.trimmed()); q.addBindValue(cwe.trimmed()); q.addBindValue(now); q.addBindValue(now);
            }
            ok = queried && q.exec();
            if (ok) ok = db.commit(); else db.rollback();
            if (!ok && error) *error = q.lastError().isValid() ? q.lastError().text() : existing.lastError().text();
            if (ok) {
                QSqlQuery count(db); count.prepare("SELECT COUNT(*) FROM finding_correlations WHERE group_id=?");
                count.addBindValue(group);
                if (count.exec() && count.next()) {
                    out.fingerprint = fp; out.groupId = group; out.relatedFindings = count.value(0).toInt();
                    out.occurrences = duplicate ? previousOccurrences + 1 : 1; out.duplicate = duplicate;
                } else { ok = false; if (error) *error = count.lastError().text(); }
            }
            db.close();
        }
    }
    QSqlDatabase::removeDatabase(name);
    if (ok && result) *result = out;
    return ok;
}

int FindingCorrelationRepository::groupSize(const QString &group, QString *error) const {
    const QString name = connectionName(); int count = 0;
    {
        auto db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), name); db.setDatabaseName(m_path);
        if (!db.open()) { if (error) *error = db.lastError().text(); }
        else { QSqlQuery q(db); q.prepare("SELECT COUNT(*) FROM finding_correlations WHERE group_id=?"); q.addBindValue(group);
            if (q.exec() && q.next()) count = q.value(0).toInt(); else if (error) *error = q.lastError().text(); db.close(); }
    }
    QSqlDatabase::removeDatabase(name); return count;
}

int FindingCorrelationRepository::totalFindings(QString *error) const {
    const QString name = connectionName(); int count = 0;
    {
        auto db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), name); db.setDatabaseName(m_path);
        if (!db.open()) { if (error) *error = db.lastError().text(); }
        else { QSqlQuery q(db); if (q.exec("SELECT COUNT(*) FROM finding_correlations") && q.next()) count = q.value(0).toInt(); else if (error) *error = q.lastError().text(); db.close(); }
    }
    QSqlDatabase::removeDatabase(name); return count;
}
