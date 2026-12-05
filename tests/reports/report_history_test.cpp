#include "../../database/ReportHistoryRepository.h"
#include "../../modules/AuditReportManifest-5.83.0/include/argus/reports/AuditReportManifest.h"
#include <filesystem>
#include <QCoreApplication>
#include <QTemporaryDir>
#include <QFile>
#include <QTextStream>
#include <iostream>
#define CHECK(x) do{if(!(x)){std::cerr<<"CHECK failed: "#x<<" line "<<__LINE__<<std::endl;return 1;}}while(false)
int main(int argc,char**argv){QCoreApplication app(argc,argv);QTemporaryDir d;CHECK(d.isValid());QString e;ReportHistoryRepository repo(d.filePath("history.sqlite3"));CHECK(repo.initialize(&e));Finding a{"2026-12-03T10:00:00Z","lab.local","WEB","Missing CSP","High","OBSERVED","No CSP","Add CSP"};Finding b{"2026-12-03T10:01:00Z","lab.local","WEB","Weak TLS","Medium","OBSERVED","TLS 1.0","Disable TLS 1.0"};Finding c{"2026-12-03T10:02:00Z","lab.local","WEB","Missing CSP","Critical","OBSERVED","No CSP","Add CSP"};qint64 oldId=0,newId=0;CHECK(repo.saveSnapshot("Avant",{a,b},&oldId,&e));CHECK(repo.saveSnapshot("Après",{c},&newId,&e));ReportDelta delta;CHECK(repo.compare(oldId,newId,&delta,&e));CHECK(delta.newFindings.isEmpty());CHECK(delta.resolvedFindings.size()==1);CHECK(delta.persistentFindings.size()==1);CHECK(delta.severityChanges.size()==1);CHECK(delta.severityChanges[0].previous.severity=="High");CHECK(delta.severityChanges[0].current.severity=="Critical");CHECK(repo.runs(10,&e).size()==2);QString artifact=d.filePath("sample.json"),manifest=d.filePath("sample.json.manifest");{QFile f(artifact);CHECK(f.open(QIODevice::WriteOnly));f.write("{}",2);}auto generated=argus::reports::createAuditReportManifest(std::filesystem::path(d.path().toStdString()),{"sample.json"});CHECK(generated.ok);{QFile f(manifest);CHECK(f.open(QIODevice::WriteOnly));f.write(QByteArray::fromStdString(generated.serialized));}CHECK(repo.recordArtifact(newId,"JSON",artifact,manifest,&e));auto stored=repo.artifacts(newId,&e);CHECK(stored.size()==1);CHECK(stored.first().sha256.size()==64);CHECK(stored.first().sizeBytes==2);auto verified=repo.verifyArtifact(stored.first());CHECK(verified.verified());
 {QFile f(artifact);CHECK(f.open(QIODevice::WriteOnly|QIODevice::Truncate));f.write("tampered",8);}auto tampered=repo.verifyArtifact(stored.first());CHECK(tampered.status==ArtifactIntegrityStatus::SizeMismatch || tampered.status==ArtifactIntegrityStatus::HashMismatch);
 CHECK(repo.verifyArtifacts(newId,&e).size()==1);
 {QFile f(artifact);CHECK(f.remove());}auto missing=repo.verifyArtifact(stored.first());CHECK(missing.status==ArtifactIntegrityStatus::ReportMissing);
 std::cout<<"Report history tests passed"<<std::endl;return 0;}
