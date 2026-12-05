#include "FindingEvidenceRepository.h"
#include "FindingWorkflowRepository.h"
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QVariant>
#include <QUuid>
#include <QStringList>

namespace {
QString connectionName() { return QStringLiteral("argus_evidence_") + QUuid::createUuid().toString(QUuid::WithoutBraces); }
}
FindingEvidenceRepository::FindingEvidenceRepository(QString path) : m_path(std::move(path)) {}
bool FindingEvidenceRepository::validType(const QString &type) {
    static const QStringList values{"HTTP_RESPONSE", "TLS_CERTIFICATE", "DNS_RESPONSE", "NETWORK_OBSERVATION", "SCREENSHOT_REFERENCE", "LOG_EXCERPT", "MANUAL", "AUDIT_OBSERVATION"};
    return values.contains(type);
}
bool FindingEvidenceRepository::initialize(QString *error) {
    if (!QDir().mkpath(QFileInfo(m_path).absolutePath())) { if(error)*error="Impossible de créer le dossier de preuves."; return false; }
    const QString name=connectionName(); bool ok=false;
    {
        auto db=QSqlDatabase::addDatabase("QSQLITE",name); db.setDatabaseName(m_path);
        if(!db.open()){if(error)*error=db.lastError().text();}
        else {
            QSqlQuery q(db);
            ok=q.exec("CREATE TABLE IF NOT EXISTS finding_evidence (id INTEGER PRIMARY KEY AUTOINCREMENT, fingerprint TEXT NOT NULL, evidence_type TEXT NOT NULL, summary TEXT NOT NULL, evidence_text TEXT NOT NULL, reproduction_steps TEXT NOT NULL, remediation TEXT NOT NULL, sha256 TEXT NOT NULL, captured_at TEXT NOT NULL, actor TEXT NOT NULL)")
                && q.exec("CREATE INDEX IF NOT EXISTS idx_finding_evidence_fp ON finding_evidence(fingerprint,id)");
            if(!ok&&error)*error=q.lastError().text(); db.close();
        }
    }
    QSqlDatabase::removeDatabase(name); return ok;
}
bool FindingEvidenceRepository::add(const Finding &finding,const QString &type,const QString &summary,const QString &body,const QString &steps,const QString &remediation,const QString &actor,QString *digest,QString *error) {
    if(!validType(type)||summary.trimmed().isEmpty()||summary.size()>512||body.trimmed().isEmpty()||body.size()>32768||steps.size()>12000||remediation.size()>8000||actor.trimmed().isEmpty()||actor.size()>128){if(error)*error="Preuve invalide : vérifiez le type, le résumé et les limites de taille.";return false;}
    const QString fp=FindingWorkflowRepository::fingerprint(finding);
    const QString hash=QString::fromLatin1(QCryptographicHash::hash(body.toUtf8(),QCryptographicHash::Sha256).toHex());
    const QString now=QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs),name=connectionName(); bool ok=false;
    {
        auto db=QSqlDatabase::addDatabase("QSQLITE",name);db.setDatabaseName(m_path);
        if(!db.open()){if(error)*error=db.lastError().text();}
        else {QSqlQuery q(db);q.prepare("INSERT INTO finding_evidence(fingerprint,evidence_type,summary,evidence_text,reproduction_steps,remediation,sha256,captured_at,actor) VALUES(?,?,?,?,?,?,?,?,?)");
            q.addBindValue(fp);q.addBindValue(type);q.addBindValue(summary.trimmed());q.addBindValue(body);q.addBindValue(steps);q.addBindValue(remediation);q.addBindValue(hash);q.addBindValue(now);q.addBindValue(actor);
            ok=q.exec();if(!ok&&error)*error=q.lastError().text();db.close();}
    }
    QSqlDatabase::removeDatabase(name);if(ok&&digest)*digest=hash;return ok;
}
QList<FindingEvidence> FindingEvidenceRepository::list(const Finding &finding,int limit,QString *error) const {
    QList<FindingEvidence> out; if(limit<1||limit>500){if(error)*error="Limite de lecture invalide (1 à 500).";return out;}
    const QString name=connectionName();
    {
        auto db=QSqlDatabase::addDatabase("QSQLITE",name);db.setDatabaseName(m_path);
        if(!db.open()){if(error)*error=db.lastError().text();}
        else {QSqlQuery q(db);q.prepare("SELECT id,fingerprint,evidence_type,summary,evidence_text,reproduction_steps,remediation,sha256,captured_at,actor FROM finding_evidence WHERE fingerprint=? ORDER BY id DESC LIMIT ?");q.addBindValue(FindingWorkflowRepository::fingerprint(finding));q.addBindValue(limit);
            if(q.exec())while(q.next()){FindingEvidence e;e.id=q.value(0).toLongLong();e.fingerprint=q.value(1).toString();e.evidenceType=q.value(2).toString();e.summary=q.value(3).toString();e.evidenceText=q.value(4).toString();e.reproductionSteps=q.value(5).toString();e.remediation=q.value(6).toString();e.sha256=q.value(7).toString();e.capturedAt=q.value(8).toString();e.actor=q.value(9).toString();out.append(e);}else if(error)*error=q.lastError().text();db.close();}
    }
    QSqlDatabase::removeDatabase(name);return out;
}
int FindingEvidenceRepository::count(const Finding &finding,QString *error) const {
    int n=0;const QString name=connectionName();
    {auto db=QSqlDatabase::addDatabase("QSQLITE",name);db.setDatabaseName(m_path);if(!db.open()){if(error)*error=db.lastError().text();}
     else{QSqlQuery q(db);q.prepare("SELECT COUNT(*) FROM finding_evidence WHERE fingerprint=?");q.addBindValue(FindingWorkflowRepository::fingerprint(finding));if(q.exec()&&q.next())n=q.value(0).toInt();else if(error)*error=q.lastError().text();db.close();}}
    QSqlDatabase::removeDatabase(name);return n;
}

bool FindingEvidenceRepository::verifyIntegrity(const FindingEvidence &evidence) const {
    if (evidence.id <= 0 || evidence.sha256.size() != 64) return false;
    const QString actual = QString::fromLatin1(QCryptographicHash::hash(
        evidence.evidenceText.toUtf8(), QCryptographicHash::Sha256).toHex());
    return actual.compare(evidence.sha256, Qt::CaseSensitive) == 0;
}
