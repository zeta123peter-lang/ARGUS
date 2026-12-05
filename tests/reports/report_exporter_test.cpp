#include "../../reports/ReportExporter.h"
#include "../../database/FindingRepository.h"
#include "../../database/FindingWorkflowRepository.h"
#include "../../database/FindingEvidenceRepository.h"
#include "../../database/ReportHistoryRepository.h"
#include <QGuiApplication>
#include <QTemporaryDir>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTextStream>
#include <QFileInfo>
#include <QJsonArray>
#include <iostream>
#define CHECK(x) do { if(!(x)){std::cerr<<"CHECK failed: "#x<<" line "<<__LINE__<<std::endl;return 1;} } while(false)
int main(int argc,char**argv){
 QGuiApplication app(argc,argv); QTemporaryDir dir; CHECK(dir.isValid());
 const QString db=dir.filePath("report.sqlite3"); QString error;
 FindingRepository findings(db); CHECK(findings.open(&error));
 FindingWorkflowRepository workflow(db); CHECK(workflow.initialize(&error));
 FindingEvidenceRepository evidence(db); CHECK(evidence.initialize(&error));
 Finding f{"2026-12-03T10:00:00Z","https://lab.example","WEB","Header missing","Medium","OBSERVED","X-Frame-Options absent","Configure X-Frame-Options or CSP frame-ancestors."};
 CHECK(findings.save(f,&error)); CHECK(workflow.update(f,"IN_PROGRESS","CONFIRMED","Reproduced in local lab","tester",&error));
 QString digest; CHECK(evidence.add(f,"AUDIT_OBSERVATION","HTTP header observation","Header X-Frame-Options absent","1. Request the lab page","Set frame-ancestors policy","tester",&digest,&error)); CHECK(digest.size()==64);
 ReportHistoryRepository history(db); CHECK(history.initialize(&error));
 Finding previous=f; previous.severity="Low"; qint64 previousId=0; CHECK(history.saveSnapshot("Avant",{previous},&previousId,&error));
 qint64 currentId=0; CHECK(history.saveSnapshot("Après",{f},&currentId,&error));
 ReportDelta delta; CHECK(history.compare(previousId,currentId,&delta,&error)); CHECK(delta.severityChanges.size()==1);
 ReportExporter exporter(&workflow,&evidence); exporter.setComparison(&delta);
 const QString jsonPath=dir.filePath("report.json"),htmlPath=dir.filePath("report.html"),pdfPath=dir.filePath("report.pdf");
 Finding duplicate = f; duplicate.title = "  HEADER   MISSING ";
 CHECK(exporter.exportJson({f, duplicate},jsonPath,&error)); CHECK(exporter.exportHtml({f, duplicate},htmlPath,&error)); CHECK(exporter.exportPdf({f, duplicate},pdfPath,&error));
 CHECK(QFileInfo::exists(jsonPath+".manifest")); CHECK(QFileInfo::exists(htmlPath+".manifest")); CHECK(QFileInfo::exists(pdfPath+".manifest"));
 CHECK(history.recordArtifact(currentId,"JSON",jsonPath,jsonPath+".manifest",&error)); CHECK(history.recordArtifact(currentId,"HTML",htmlPath,htmlPath+".manifest",&error)); CHECK(history.recordArtifact(currentId,"PDF",pdfPath,pdfPath+".manifest",&error)); CHECK(history.artifacts(currentId,&error).size()==3);
 QFile jf(jsonPath); CHECK(jf.open(QIODevice::ReadOnly)); const auto root=QJsonDocument::fromJson(jf.readAll()).object();
 CHECK(root.value("schema").toString()=="argus.report.v1"); CHECK(root.value("summary").toObject().value("total").toInt()==2);
 const auto correlation = root.value("correlation").toObject();
 CHECK(correlation.value("input_findings").toInt()==2);
 CHECK(correlation.value("unique_fingerprints").toInt()==1);
 CHECK(correlation.value("duplicate_groups").toInt()==1);
 CHECK(correlation.value("duplicate_records_beyond_first").toInt()==1);
 CHECK(correlation.value("original_findings_preserved").toBool());
 CHECK(root.value("findings").toArray().size()==2);
 CHECK(root.value("audit_comparison").toObject().value("summary").toObject().value("severity_escalations").toInt()==1);
 const auto item=root.value("findings").toArray().first().toObject(); CHECK(item.value("workflow_status").toString()=="IN_PROGRESS");
 CHECK(item.value("analyst_confidence").toString()=="CONFIRMED"); CHECK(item.value("evidence_records").toArray().size()==1);
 CHECK(item.value("evidence_records").toArray().first().toObject().value("integrity_verified").toBool());
 QFile hf(htmlPath); CHECK(hf.open(QIODevice::ReadOnly)); const QByteArray html=hf.readAll(); CHECK(html.contains("Synthèse exécutive")); CHECK(html.contains("Corrélation et déduplication")); CHECK(html.contains("Comparaison avec le précédent instantané")); CHECK(html.contains("ESCALATED")); CHECK(html.contains(digest.toUtf8()));
 CHECK(QFileInfo(pdfPath).size()>0);
 std::cout<<"Report export tests passed"<<std::endl; return 0;
}
