#include "ReportHistoryRepository.h"
#include "../modules/AuditReportManifest-5.83.0/include/argus/reports/AuditReportManifest.h"
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QFile>
#include <filesystem>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QCryptographicHash>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QVariant>
#include <QMap>
#include <QUuid>
namespace { QString conn(){return "argus_report_history_"+QUuid::createUuid().toString(QUuid::WithoutBraces);} QJsonObject encode(const Finding&f){QJsonObject o;o["timestamp"]=f.timestamp;o["target"]=f.target;o["category"]=f.category;o["title"]=f.title;o["severity"]=f.severity;o["state"]=f.state;o["evidence"]=f.evidence;o["remediation"]=f.remediation;o["stable_key"]=ReportHistoryRepository::stableKey(f);return o;} Finding decode(const QJsonObject&o){return {o.value("timestamp").toString(),o.value("target").toString(),o.value("category").toString(),o.value("title").toString(),o.value("severity").toString(),o.value("state").toString(),o.value("evidence").toString(),o.value("remediation").toString()};} }
ReportHistoryRepository::ReportHistoryRepository(QString p):m_path(std::move(p)){}
QString ReportHistoryRepository::stableKey(const Finding&f){QByteArray raw=(f.target.trimmed().toLower()+"\n"+f.category.trimmed().toLower()+"\n"+f.title.trimmed().toLower()).toUtf8();return QString::fromLatin1(QCryptographicHash::hash(raw,QCryptographicHash::Sha256).toHex());}
bool ReportHistoryRepository::initialize(QString*e){QDir().mkpath(QFileInfo(m_path).absolutePath());QString n=conn();bool ok=false;{auto db=QSqlDatabase::addDatabase("QSQLITE",n);db.setDatabaseName(m_path);if(!db.open()){if(e)*e=db.lastError().text();}else{QSqlQuery q(db);ok=q.exec("CREATE TABLE IF NOT EXISTS report_runs(id INTEGER PRIMARY KEY AUTOINCREMENT,label TEXT NOT NULL,created_at TEXT NOT NULL,findings_json TEXT NOT NULL,finding_count INTEGER NOT NULL)");if(ok)ok=q.exec("CREATE TABLE IF NOT EXISTS report_artifacts(id INTEGER PRIMARY KEY AUTOINCREMENT,run_id INTEGER NOT NULL REFERENCES report_runs(id) ON DELETE CASCADE,format TEXT NOT NULL,file_path TEXT NOT NULL,manifest_path TEXT NOT NULL,sha256 TEXT NOT NULL,size_bytes INTEGER NOT NULL,created_at TEXT NOT NULL,UNIQUE(run_id,format,file_path))");if(!ok&&e)*e=q.lastError().text();db.close();}}QSqlDatabase::removeDatabase(n);return ok;}
bool ReportHistoryRepository::saveSnapshot(const QString&label,const QList<Finding>&fs,qint64*id,QString*e){QJsonArray a;for(const auto&f:fs)a.append(encode(f));QString n=conn();bool ok=false;{auto db=QSqlDatabase::addDatabase("QSQLITE",n);db.setDatabaseName(m_path);if(db.open()){QSqlQuery q(db);q.prepare("INSERT INTO report_runs(label,created_at,findings_json,finding_count) VALUES(?,?,?,?)");q.addBindValue(label.trimmed().isEmpty()?"Audit ARGUS":label.trimmed().left(160));q.addBindValue(QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs));q.addBindValue(QString::fromUtf8(QJsonDocument(a).toJson(QJsonDocument::Compact)));q.addBindValue(fs.size());ok=q.exec();if(ok&&id)*id=q.lastInsertId().toLongLong();if(!ok&&e)*e=q.lastError().text();db.close();}else if(e)*e=db.lastError().text();}QSqlDatabase::removeDatabase(n);return ok;}
QList<ReportRun> ReportHistoryRepository::runs(int limit,QString*e)const{QList<ReportRun> out;QString n=conn();{auto db=QSqlDatabase::addDatabase("QSQLITE",n);db.setDatabaseName(m_path);if(db.open()){QSqlQuery q(db);q.prepare("SELECT id,label,created_at,finding_count FROM report_runs ORDER BY id DESC LIMIT ?");q.addBindValue(qBound(1,limit,500));if(q.exec())while(q.next())out.append({q.value(0).toLongLong(),q.value(1).toString(),q.value(2).toString(),q.value(3).toInt()});else if(e)*e=q.lastError().text();db.close();}else if(e)*e=db.lastError().text();}QSqlDatabase::removeDatabase(n);return out;}
bool ReportHistoryRepository::compare(qint64 oldId,qint64 newId,ReportDelta*d,QString*e)const{if(!d||oldId==newId){if(e)*e="Deux instantanés distincts sont requis.";return false;}QMap<QString,Finding> oldMap,newMap;QString n=conn();bool ok=false;{auto db=QSqlDatabase::addDatabase("QSQLITE",n);db.setDatabaseName(m_path);if(db.open()){for(qint64 id:{oldId,newId}){QSqlQuery q(db);q.prepare("SELECT findings_json FROM report_runs WHERE id=?");q.addBindValue(id);if(!q.exec()||!q.next()){if(e)*e=q.lastError().isValid()?q.lastError().text():"Instantané introuvable.";ok=false;goto done;}const auto arr=QJsonDocument::fromJson(q.value(0).toString().toUtf8()).array();auto&map=(id==oldId?oldMap:newMap);for(const auto&v:arr){auto o=v.toObject();map.insert(o.value("stable_key").toString(),decode(o));}}ok=true;done:db.close();}else if(e)*e=db.lastError().text();}QSqlDatabase::removeDatabase(n);if(!ok)return false;d->newFindings.clear();d->resolvedFindings.clear();d->persistentFindings.clear();d->severityChanges.clear();
for(auto it=newMap.cbegin();it!=newMap.cend();++it){
 if(oldMap.contains(it.key())){
  d->persistentFindings.append(it.value());
  const Finding &before=oldMap.value(it.key());
  if(before.severity.compare(it.value().severity,Qt::CaseInsensitive)!=0)
   d->severityChanges.append({before,it.value()});
 }else d->newFindings.append(it.value());
}
for(auto it=oldMap.cbegin();it!=oldMap.cend();++it)if(!newMap.contains(it.key()))d->resolvedFindings.append(it.value());
return true;}

bool ReportHistoryRepository::recordArtifact(qint64 runId,const QString&format,const QString&filePath,const QString&manifestPath,QString*e){
 if(runId<=0||format.trimmed().isEmpty()||filePath.trimmed().isEmpty()||manifestPath.trimmed().isEmpty()){if(e)*e="Métadonnées d'artefact incomplètes.";return false;}
 QFileInfo file(filePath),manifest(manifestPath);if(!file.isFile()||!manifest.isFile()){if(e)*e="Le rapport et son manifeste doivent exister.";return false;}
 QFile manifestFile(manifestPath);if(!manifestFile.open(QIODevice::ReadOnly)){if(e)*e=manifestFile.errorString();return false;}const std::string manifestText=manifestFile.readAll().toStdString();const auto root=std::filesystem::path(file.absolutePath().toStdString());const auto verification=argus::reports::verifyAuditReportManifest(root,manifestText);const auto expected=argus::reports::createAuditReportManifest(root,{file.fileName().toStdString()});if(!verification||verification.verified!=1||!expected||expected.serialized!=manifestText){if(e)*e=QString::fromStdString(verification.error.empty()?"Le manifeste ne correspond pas exactement au rapport enregistré.":verification.error);return false;}
 QFile f(filePath);if(!f.open(QIODevice::ReadOnly)){if(e)*e=f.errorString();return false;}QCryptographicHash hash(QCryptographicHash::Sha256);while(!f.atEnd()){const QByteArray chunk=f.read(1024*1024);if(chunk.isEmpty()&&f.error()!=QFileDevice::NoError){if(e)*e=f.errorString();return false;}hash.addData(chunk);}const QString digest=QString::fromLatin1(hash.result().toHex());
 QString n=conn();bool ok=false;{auto db=QSqlDatabase::addDatabase("QSQLITE",n);db.setDatabaseName(m_path);if(db.open()){QSqlQuery q(db);q.prepare("INSERT INTO report_artifacts(run_id,format,file_path,manifest_path,sha256,size_bytes,created_at) VALUES(?,?,?,?,?,?,?) ON CONFLICT(run_id,format,file_path) DO UPDATE SET manifest_path=excluded.manifest_path,sha256=excluded.sha256,size_bytes=excluded.size_bytes,created_at=excluded.created_at");q.addBindValue(runId);q.addBindValue(format.trimmed().toUpper());q.addBindValue(QFileInfo(filePath).absoluteFilePath());q.addBindValue(QFileInfo(manifestPath).absoluteFilePath());q.addBindValue(digest);q.addBindValue(file.size());q.addBindValue(QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs));ok=q.exec();if(!ok&&e)*e=q.lastError().text();db.close();}else if(e)*e=db.lastError().text();}QSqlDatabase::removeDatabase(n);return ok;
}
QList<ReportArtifactRecord> ReportHistoryRepository::artifacts(qint64 runId,QString*e)const{QList<ReportArtifactRecord> out;QString n=conn();{auto db=QSqlDatabase::addDatabase("QSQLITE",n);db.setDatabaseName(m_path);if(db.open()){QSqlQuery q(db);q.prepare("SELECT id,run_id,format,file_path,manifest_path,sha256,size_bytes,created_at FROM report_artifacts WHERE run_id=? ORDER BY id");q.addBindValue(runId);if(q.exec())while(q.next())out.append({q.value(0).toLongLong(),q.value(1).toLongLong(),q.value(2).toString(),q.value(3).toString(),q.value(4).toString(),q.value(5).toString(),q.value(6).toLongLong(),q.value(7).toString()});else if(e)*e=q.lastError().text();db.close();}else if(e)*e=db.lastError().text();}QSqlDatabase::removeDatabase(n);return out;}


ReportArtifactVerification ReportHistoryRepository::verifyArtifact(const ReportArtifactRecord &artifact) const {
 ReportArtifactVerification result; result.artifactId=artifact.id;
 QFileInfo reportInfo(artifact.filePath), manifestInfo(artifact.manifestPath);
 if(artifact.filePath.trimmed().isEmpty() || artifact.manifestPath.trimmed().isEmpty() ||
    reportInfo.isSymLink() || manifestInfo.isSymLink()) {
  result.status=ArtifactIntegrityStatus::UnsafePath; result.detail="Chemin vide ou lien symbolique refusé."; return result;
 }
 if(!reportInfo.exists() || !reportInfo.isFile()) { result.status=ArtifactIntegrityStatus::ReportMissing; result.detail="Rapport absent ou non régulier."; return result; }
 if(!manifestInfo.exists() || !manifestInfo.isFile()) { result.status=ArtifactIntegrityStatus::ManifestMissing; result.detail="Manifeste absent ou non régulier."; return result; }
 if(reportInfo.size()!=artifact.sizeBytes) { result.status=ArtifactIntegrityStatus::SizeMismatch; result.detail="La taille du rapport diffère de celle enregistrée."; return result; }
 QFile report(artifact.filePath);
 if(!report.open(QIODevice::ReadOnly)) { result.status=ArtifactIntegrityStatus::ReadError; result.detail=report.errorString(); return result; }
 QCryptographicHash hash(QCryptographicHash::Sha256);
 while(!report.atEnd()) { const QByteArray chunk=report.read(1024*1024); if(chunk.isEmpty() && report.error()!=QFileDevice::NoError) { result.status=ArtifactIntegrityStatus::ReadError; result.detail=report.errorString(); return result; } hash.addData(chunk); }
 const QString actual=QString::fromLatin1(hash.result().toHex());
 if(actual.compare(artifact.sha256,Qt::CaseInsensitive)!=0) { result.status=ArtifactIntegrityStatus::HashMismatch; result.detail="L'empreinte SHA-256 du rapport a changé."; return result; }
 QFile mf(artifact.manifestPath);
 if(!mf.open(QIODevice::ReadOnly)) { result.status=ArtifactIntegrityStatus::ReadError; result.detail=mf.errorString(); return result; }
 const QByteArray manifestBytes=mf.readAll();
 const auto root=std::filesystem::path(reportInfo.absolutePath().toStdString());
 const auto manifestCheck=argus::reports::verifyAuditReportManifest(root,manifestBytes.toStdString());
 const auto expected=argus::reports::createAuditReportManifest(root,{reportInfo.fileName().toStdString()});
 if(!manifestCheck || manifestCheck.verified!=1 || !expected || expected.serialized!=manifestBytes.toStdString()) {
  result.status=ArtifactIntegrityStatus::ManifestInvalid;
  result.detail=QString::fromStdString(manifestCheck.error.empty()?"Le manifeste ne correspond plus au rapport.":manifestCheck.error); return result;
 }
 result.status=ArtifactIntegrityStatus::Verified; result.detail="Rapport et manifeste intègres."; return result;
}

QList<ReportArtifactVerification> ReportHistoryRepository::verifyArtifacts(qint64 runId,QString *error) const {
 QList<ReportArtifactVerification> results;
 const auto records=artifacts(runId,error);
 for(const auto &record:records) results.append(verifyArtifact(record));
 return results;
}
