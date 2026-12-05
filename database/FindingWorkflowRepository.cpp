#include "FindingWorkflowRepository.h"
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QStringList>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QVariant>
#include <QUuid>

namespace {
QString connectionName() { return QStringLiteral("argus_workflow_") + QUuid::createUuid().toString(QUuid::WithoutBraces); }
QString normalized(QString value) { return value.trimmed().toCaseFolded(); }
}
FindingWorkflowRepository::FindingWorkflowRepository(QString path) : m_path(std::move(path)) {}
QString FindingWorkflowRepository::fingerprint(const Finding &f) {
    const QByteArray raw = (normalized(f.target) + QChar(0x1f) + normalized(f.category) + QChar(0x1f)
        + normalized(f.title) + QChar(0x1f) + normalized(f.state) + QChar(0x1f) + normalized(f.evidence)).toUtf8();
    return QString::fromLatin1(QCryptographicHash::hash(raw, QCryptographicHash::Sha256).toHex());
}
bool FindingWorkflowRepository::validStatus(const QString &s) {
    static const QStringList values{"OPEN", "IN_PROGRESS", "ACCEPTED", "RESOLVED", "FALSE_POSITIVE"};
    return values.contains(s);
}
bool FindingWorkflowRepository::validConfidence(const QString &s) {
    static const QStringList values{"UNVERIFIED", "SUSPECTED", "CONFIRMED"};
    return values.contains(s);
}
bool FindingWorkflowRepository::initialize(QString *error) {
    const QFileInfo info(m_path);
    if (!QDir().mkpath(info.absolutePath())) { if(error)*error="Impossible de créer le dossier de la base workflow."; return false; }
    const QString name=connectionName(); bool ok=false;
    {
        auto db=QSqlDatabase::addDatabase("QSQLITE",name); db.setDatabaseName(m_path);
        if(!db.open()){if(error)*error=db.lastError().text();}
        else {
            QSqlQuery q(db);
            ok=q.exec("CREATE TABLE IF NOT EXISTS finding_workflow (fingerprint TEXT PRIMARY KEY, status TEXT NOT NULL DEFAULT 'OPEN', confidence TEXT NOT NULL DEFAULT 'UNVERIFIED', analyst_note TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL)")
                && q.exec("CREATE TABLE IF NOT EXISTS finding_workflow_events (id INTEGER PRIMARY KEY AUTOINCREMENT, fingerprint TEXT NOT NULL, old_status TEXT NOT NULL, new_status TEXT NOT NULL, old_confidence TEXT NOT NULL, new_confidence TEXT NOT NULL, note TEXT NOT NULL, actor TEXT NOT NULL, changed_at TEXT NOT NULL)")
                && q.exec("CREATE INDEX IF NOT EXISTS idx_finding_workflow_events_fp ON finding_workflow_events(fingerprint, id)");
            if(!ok&&error)*error=q.lastError().text(); db.close();
        }
    }
    QSqlDatabase::removeDatabase(name); return ok;
}
FindingWorkflow FindingWorkflowRepository::get(const Finding &f, QString *error) const {
    FindingWorkflow result; result.fingerprint=fingerprint(f); const QString name=connectionName();
    {
        auto db=QSqlDatabase::addDatabase("QSQLITE",name); db.setDatabaseName(m_path);
        if(!db.open()){if(error)*error=db.lastError().text();}
        else {QSqlQuery q(db);q.prepare("SELECT status,confidence,analyst_note,updated_at FROM finding_workflow WHERE fingerprint=?");q.addBindValue(result.fingerprint);
            if(q.exec()&&q.next()){result.status=q.value(0).toString();result.confidence=q.value(1).toString();result.analystNote=q.value(2).toString();result.updatedAt=q.value(3).toString();}
            else if(q.lastError().isValid()&&error)*error=q.lastError().text(); db.close();}
    }
    QSqlDatabase::removeDatabase(name); return result;
}
bool FindingWorkflowRepository::update(const Finding &f,const QString &status,const QString &confidence,const QString &note,const QString &actor,QString *error) {
    if(!validStatus(status)||!validConfidence(confidence)){if(error)*error="Statut ou niveau de confiance invalide.";return false;}
    if(note.size()>8000||actor.trimmed().isEmpty()||actor.size()>128){if(error)*error="Note trop longue ou acteur invalide.";return false;}
    const QString fp=fingerprint(f),now=QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs),name=connectionName(); bool ok=false;
    {
        auto db=QSqlDatabase::addDatabase("QSQLITE",name);db.setDatabaseName(m_path);
        if(!db.open()){if(error)*error=db.lastError().text();}
        else {
            db.transaction(); QString oldStatus="OPEN",oldConfidence="UNVERIFIED";
            QSqlQuery before(db);before.prepare("SELECT status,confidence FROM finding_workflow WHERE fingerprint=?");before.addBindValue(fp);
            if(before.exec()&&before.next()){oldStatus=before.value(0).toString();oldConfidence=before.value(1).toString();}
            QSqlQuery up(db);up.prepare("INSERT INTO finding_workflow(fingerprint,status,confidence,analyst_note,updated_at) VALUES(?,?,?,?,?) ON CONFLICT(fingerprint) DO UPDATE SET status=excluded.status,confidence=excluded.confidence,analyst_note=excluded.analyst_note,updated_at=excluded.updated_at");
            up.addBindValue(fp);up.addBindValue(status);up.addBindValue(confidence);up.addBindValue(note);up.addBindValue(now);
            ok=up.exec();
            if(ok){QSqlQuery event(db);event.prepare("INSERT INTO finding_workflow_events(fingerprint,old_status,new_status,old_confidence,new_confidence,note,actor,changed_at) VALUES(?,?,?,?,?,?,?,?)");
                event.addBindValue(fp);event.addBindValue(oldStatus);event.addBindValue(status);event.addBindValue(oldConfidence);event.addBindValue(confidence);event.addBindValue(note);event.addBindValue(actor);event.addBindValue(now);ok=event.exec();}
            if(ok)ok=db.commit();else db.rollback();
            if(!ok&&error)*error=up.lastError().isValid()?up.lastError().text():db.lastError().text(); db.close();
        }
    }
    QSqlDatabase::removeDatabase(name);return ok;
}
int FindingWorkflowRepository::historyCount(const Finding &f,QString *error) const {
    int count=0;const QString name=connectionName();
    {auto db=QSqlDatabase::addDatabase("QSQLITE",name);db.setDatabaseName(m_path);
        if(!db.open()){if(error)*error=db.lastError().text();}
        else {QSqlQuery q(db);q.prepare("SELECT COUNT(*) FROM finding_workflow_events WHERE fingerprint=?");q.addBindValue(fingerprint(f));if(q.exec()&&q.next())count=q.value(0).toInt();else if(error)*error=q.lastError().text();db.close();}}
    QSqlDatabase::removeDatabase(name);return count;
}
