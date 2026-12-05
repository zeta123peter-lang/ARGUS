#include "ReportExporter.h"
#include "../database/FindingWorkflowRepository.h"
#include "../database/FindingEvidenceRepository.h"
#include "../database/ReportHistoryRepository.h"
#include "../core/correlation/FindingCorrelation.h"
#include <QHash>
#include "../modules/AuditReportManifest-5.83.0/include/argus/reports/AuditReportManifest.h"
#include <QSaveFile>
#include <filesystem>
#include <QDateTime>
#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPdfWriter>
#include <QTextDocument>
#include <QPageLayout>
#include <QPageSize>
#ifndef ARGUS_VERSION
#define ARGUS_VERSION "5.82.0"
#endif

namespace {
QString safe(const QString &value) { return value.toHtmlEscaped(); }
QJsonObject findingObject(const Finding &f, const FindingWorkflowRepository *workflow,
                          const FindingEvidenceRepository *evidence, QString *error) {
    QJsonObject o;
    o.insert("timestamp_utc", f.timestamp); o.insert("target", f.target);
    o.insert("category", f.category); o.insert("title", f.title);
    o.insert("severity", f.severity); o.insert("engine_state", f.state);
    o.insert("technical_observation", f.evidence); o.insert("remediation", f.remediation);
    if (workflow) {
        const auto w = workflow->get(f, error);
        o.insert("workflow_status", w.status); o.insert("analyst_confidence", w.confidence);
        o.insert("analyst_note", w.analystNote); o.insert("workflow_updated_at", w.updatedAt);
        o.insert("workflow_event_count", workflow->historyCount(f, error));
    }
    QJsonArray proofArray;
    if (evidence) {
        const auto proofs = evidence->list(f, 500, error);
        for (const auto &p : proofs) {
            QJsonObject proof; proof.insert("id", static_cast<qint64>(p.id));
            proof.insert("type", p.evidenceType); proof.insert("summary", p.summary);
            proof.insert("content", p.evidenceText); proof.insert("reproduction_steps", p.reproductionSteps);
            proof.insert("remediation", p.remediation); proof.insert("sha256", p.sha256);
            proof.insert("integrity_verified", evidence->verifyIntegrity(p));
            proof.insert("captured_at_utc", p.capturedAt); proof.insert("actor", p.actor);
            proofArray.append(proof);
        }
    }
    o.insert("evidence_records", proofArray);
    return o;
}
int severityRank(const QString &severity) {
    const QString s=severity.trimmed().toUpper();
    if(s=="CRITICAL") return 5;
    if(s=="HIGH") return 4;
    if(s=="MEDIUM") return 3;
    if(s=="LOW") return 2;
    return 1;
}
QJsonObject comparisonObject(const ReportDelta &delta) {
    QJsonObject root;
    QJsonObject summary;
    summary.insert("new",delta.newFindings.size());
    summary.insert("resolved",delta.resolvedFindings.size());
    summary.insert("persistent",delta.persistentFindings.size());
    summary.insert("severity_changes",delta.severityChanges.size());
    int escalations=0, reductions=0;
    QJsonArray changes;
    for(const auto &change:delta.severityChanges) {
        const bool escalated=severityRank(change.current.severity)>severityRank(change.previous.severity);
        if(escalated) ++escalations; else if(severityRank(change.current.severity)<severityRank(change.previous.severity)) ++reductions;
        QJsonObject item;
        item.insert("target",change.current.target);
        item.insert("title",change.current.title);
        item.insert("previous_severity",change.previous.severity);
        item.insert("current_severity",change.current.severity);
        item.insert("direction",escalated?"ESCALATED":(severityRank(change.current.severity)<severityRank(change.previous.severity)?"REDUCED":"CHANGED"));
        changes.append(item);
    }
    summary.insert("severity_escalations",escalations);
    summary.insert("severity_reductions",reductions);
    root.insert("summary",summary);
    auto encodeFindings=[](const QList<Finding> &findings) {
        QJsonArray array;
        for(const auto &f:findings) {
            QJsonObject item;
            item.insert("target",f.target); item.insert("category",f.category);
            item.insert("title",f.title); item.insert("severity",f.severity);
            item.insert("timestamp_utc",f.timestamp);
            array.append(item);
        }
        return array;
    };
    root.insert("new_findings",encodeFindings(delta.newFindings));
    root.insert("resolved_findings",encodeFindings(delta.resolvedFindings));
    root.insert("persistent_findings",encodeFindings(delta.persistentFindings));
    root.insert("severity_changes",changes);
    root.insert("interpretation","La comparaison repose sur deux instantanés locaux. Une absence dans le second instantané ne prouve pas à elle seule la correction du problème.");
    return root;
}
QJsonObject reportObject(const QList<Finding> &findings,
                         const FindingWorkflowRepository *workflow,
                         const FindingEvidenceRepository *evidence, const ReportDelta *comparison, QString *error) {
    QJsonArray items; int high=0, medium=0, low=0, critical=0, verified=0;
    for (const auto &f : findings) {
        items.append(findingObject(f, workflow, evidence, error));
        const QString s=f.severity.toUpper();
        if(s=="CRITICAL")++critical; else if(s=="HIGH")++high; else if(s=="MEDIUM")++medium; else if(s=="LOW"||s=="INFO")++low;
        if(items.last().toObject().value("analyst_confidence").toString()=="CONFIRMED")++verified;
    }
    QJsonObject summary; summary.insert("total",findings.size()); summary.insert("critical",critical);
    summary.insert("high",high); summary.insert("medium",medium); summary.insert("low_or_info",low);
    summary.insert("analyst_confirmed",verified);
    QJsonObject root; root.insert("schema", "argus.report.v1"); root.insert("application", "ARGUS Professional");
    root.insert("version", ARGUS_VERSION); root.insert("generated_at_utc",QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs));
    root.insert("summary",summary); root.insert("findings",items);

    // Exact duplicates are reported transparently; original findings are never removed.
    QHash<QString, int> fingerprintCounts;
    QHash<QString, Finding> fingerprintExamples;
    for (const auto &finding : findings) {
        const QString fingerprint = FindingCorrelation::fingerprint(finding);
        fingerprintCounts[fingerprint] += 1;
        if (!fingerprintExamples.contains(fingerprint)) fingerprintExamples.insert(fingerprint, finding);
    }
    QJsonArray duplicateGroups;
    int duplicateRecords = 0;
    for (auto it = fingerprintCounts.cbegin(); it != fingerprintCounts.cend(); ++it) {
        if (it.value() < 2) continue;
        duplicateRecords += it.value() - 1;
        const Finding example = fingerprintExamples.value(it.key());
        QJsonObject group;
        group.insert("fingerprint_sha256", it.key());
        group.insert("target", example.target);
        group.insert("category", example.category);
        group.insert("title", example.title);
        group.insert("occurrences_in_report", it.value());
        duplicateGroups.append(group);
    }
    QJsonObject correlation;
    correlation.insert("method", "SHA-256(target|category|title), normalized case and whitespace");
    correlation.insert("input_findings", findings.size());
    correlation.insert("unique_fingerprints", fingerprintCounts.size());
    correlation.insert("duplicate_groups", duplicateGroups.size());
    correlation.insert("duplicate_records_beyond_first", duplicateRecords);
    correlation.insert("original_findings_preserved", true);
    correlation.insert("groups", duplicateGroups);
    correlation.insert("interpretation", "Seuls les doublons stricts selon la cible, la catégorie et le titre normalisés sont regroupés. Les constats restent tous présents; une similarité ne prouve pas une cause commune.");
    root.insert("correlation", correlation);

    if(comparison) root.insert("audit_comparison",comparisonObject(*comparison));
    root.insert("limitations", "A recorded observation is not automatically a confirmed vulnerability. Evidence hashes verify stored-text integrity, not source authenticity.");
    return root;
}
QString htmlDocument(const QJsonObject &root) {
    const auto summary=root.value("summary").toObject();
    QString html=QStringLiteral("<!doctype html><html lang='fr'><head><meta charset='utf-8'><title>ARGUS - Rapport</title><style>body{font-family:Arial,sans-serif;color:#182235;margin:36px;line-height:1.45}h1{color:#12365a}h2{border-bottom:1px solid #ccd5df;padding-bottom:6px;margin-top:30px}.meta{color:#596579}.kpis{display:flex;gap:12px;flex-wrap:wrap}.kpi{border:1px solid #ccd5df;border-radius:8px;padding:12px;min-width:100px}.finding{border:1px solid #ccd5df;border-radius:8px;padding:16px;margin:16px 0;page-break-inside:avoid}.label{font-weight:bold;color:#526174}.proof{background:#f3f6f9;padding:10px;white-space:pre-wrap;overflow-wrap:anywhere}.severity{font-weight:bold}small{color:#667}</style></head><body>");
    html+=QStringLiteral("<h1>ARGUS Professional — Rapport d'audit</h1><p class='meta'>Version %1 · Généré le %2</p>").arg(safe(root.value("version").toString()),safe(root.value("generated_at_utc").toString()));
    html+="<h2>Synthèse exécutive</h2><div class='kpis'>";
    const QList<QPair<QString,QString>> metrics={{"Constats", "total"},{"Critiques","critical"},{"Élevés","high"},{"Moyens","medium"},{"Faibles / info","low_or_info"},{"Confirmés par analyste","analyst_confirmed"}};
    for(const auto &m:metrics)html+=QString("<div class='kpi'><div class='label'>%1</div><strong>%2</strong></div>").arg(m.first).arg(summary.value(m.second).toInt());
    html+="</div><p>La sévérité décrit l'évaluation technique du constat. La confirmation et le niveau de confiance relèvent du triage de l'analyste.</p>";
    if (root.contains("correlation")) {
        const auto correlation = root.value("correlation").toObject();
        html += "<h2>Corrélation et déduplication</h2><div class='kpis'>";
        const QList<QPair<QString, QString>> correlationMetrics = {
            {"Empreintes uniques", "unique_fingerprints"},
            {"Groupes de doublons", "duplicate_groups"},
            {"Occurrences supplémentaires", "duplicate_records_beyond_first"}
        };
        for (const auto &metric : correlationMetrics)
            html += QString("<div class='kpi'><div class='label'>%1</div><strong>%2</strong></div>")
                .arg(metric.first).arg(correlation.value(metric.second).toInt());
        html += "</div><p class='meta'>" + safe(correlation.value("interpretation").toString()) + "</p>";
        const auto groups = correlation.value("groups").toArray();
        if (!groups.isEmpty()) {
            html += "<table><thead><tr><th>Constat</th><th>Cible</th><th>Catégorie</th><th>Occurrences</th></tr></thead><tbody>";
            for (const auto value : groups) {
                const auto group = value.toObject();
                html += QString("<tr><td>%1</td><td>%2</td><td>%3</td><td>%4</td></tr>")
                    .arg(safe(group.value("title").toString()), safe(group.value("target").toString()),
                         safe(group.value("category").toString()))
                    .arg(group.value("occurrences_in_report").toInt());
            }
            html += "</tbody></table>";
        }
    }
    if(root.contains("audit_comparison")) {
        const auto comparison=root.value("audit_comparison").toObject();
        const auto cs=comparison.value("summary").toObject();
        html+="<h2>Comparaison avec le précédent instantané</h2><div class='kpis'>";
        const QList<QPair<QString,QString>> comparisonMetrics={{"Nouveaux","new"},{"Résolus / absents","resolved"},{"Persistants","persistent"},{"Gravités modifiées","severity_changes"},{"Aggravations","severity_escalations"},{"Réductions","severity_reductions"}};
        for(const auto &m:comparisonMetrics) html+=QString("<div class='kpi'><div class='label'>%1</div><strong>%2</strong></div>").arg(m.first).arg(cs.value(m.second).toInt());
        html+="</div><table><thead><tr><th>Constat</th><th>Cible</th><th>Avant</th><th>Après</th><th>Direction</th></tr></thead><tbody>";
        for(const auto value:comparison.value("severity_changes").toArray()) { const auto c=value.toObject(); html+=QString("<tr><td>%1</td><td>%2</td><td>%3</td><td>%4</td><td>%5</td></tr>").arg(safe(c.value("title").toString()),safe(c.value("target").toString()),safe(c.value("previous_severity").toString()),safe(c.value("current_severity").toString()),safe(c.value("direction").toString())); }
        html+="</tbody></table><p class='meta'>"+safe(comparison.value("interpretation").toString())+"</p>";
    }
    html+="<h2>Détails techniques</h2>";
    const auto findings=root.value("findings").toArray();
    for(const auto value:findings){const auto f=value.toObject();
        html+=QString("<section class='finding'><h3>%1</h3><p><b>%2</b> · %3</p><p><span class='label'>Cible :</span> %4<br><span class='label'>Catégorie :</span> %5<br><span class='label'>Date UTC :</span> %6<br><span class='label'>État moteur :</span> %7<br><span class='label'>Workflow :</span> %8<br><span class='label'>Confiance :</span> %9</p><p><span class='label'>Observation :</span><br>%10</p><p><span class='label'>Correction recommandée :</span><br>%11</p>")
          .arg(safe(f.value("title").toString()),safe(f.value("severity").toString()),safe(f.value("category").toString()),safe(f.value("target").toString()),safe(f.value("category").toString()),safe(f.value("timestamp_utc").toString()),safe(f.value("engine_state").toString()),safe(f.value("workflow_status").toString()),safe(f.value("analyst_confidence").toString()),safe(f.value("technical_observation").toString()).replace("\n","<br>"),safe(f.value("remediation").toString()).replace("\n","<br>"));
        const auto proofs=f.value("evidence_records").toArray();
        if(!proofs.isEmpty()){html+="<h4>Preuves enregistrées</h4>";for(const auto pv:proofs){const auto p=pv.toObject();html+=QString("<div class='proof'><b>%1 — %2</b><br>%3<br><b>SHA-256 :</b> %4<br><b>Intégrité :</b> %5<br><b>Étapes :</b><br>%6</div>").arg(safe(p.value("type").toString()),safe(p.value("summary").toString()),safe(p.value("content").toString()),safe(p.value("sha256").toString()),p.value("integrity_verified").toBool()?"Vérifiée":"Échec",safe(p.value("reproduction_steps").toString()));}}
        html+="</section>";
    }
    html+=QString("<h2>Limites et interprétation</h2><p>%1</p><small>Rapport généré localement par ARGUS Professional.</small></body></html>").arg(safe(root.value("limitations").toString()));
    return html;
}
bool writeFile(const QString &path,const QByteArray &data,QString *error){QFileInfo info(path);if(!QDir().mkpath(info.absolutePath())){if(error)*error="Impossible de créer le dossier de destination.";return false;}QFile file(path);if(!file.open(QIODevice::WriteOnly|QIODevice::Truncate)){if(error)*error=file.errorString();return false;}if(file.write(data)!=data.size()){if(error)*error=file.errorString();return false;}return true;}
bool writeIntegritySidecar(const QString &reportPath, QString *error) {
    const QFileInfo info(reportPath);
    const auto root = std::filesystem::path(info.absolutePath().toStdString());
    const auto filename = info.fileName().toStdString();
    const auto manifest = argus::reports::createAuditReportManifest(root, {filename});
    if (!manifest) { if (error) *error = QString::fromStdString(manifest.error); return false; }
    QSaveFile sidecar(reportPath + QStringLiteral(".manifest"));
    if (!sidecar.open(QIODevice::WriteOnly)) { if (error) *error = sidecar.errorString(); return false; }
    const QByteArray bytes = QByteArray::fromStdString(manifest.serialized);
    if (sidecar.write(bytes) != bytes.size() || !sidecar.commit()) {
        if (error) *error = sidecar.errorString();
        return false;
    }
    return true;
}
}
ReportExporter::ReportExporter(const FindingWorkflowRepository *w,const FindingEvidenceRepository *e):m_workflow(w),m_evidence(e){}
void ReportExporter::setComparison(const ReportDelta *comparison){m_comparison=comparison;}
bool ReportExporter::exportJson(const QList<Finding>&fs,const QString&p,QString*err)const{if(err)err->clear();const auto root=reportObject(fs,m_workflow,m_evidence,m_comparison,err);if(err&&!err->isEmpty())return false;if(!writeFile(p,QJsonDocument(root).toJson(QJsonDocument::Indented),err))return false;return writeIntegritySidecar(p,err);}
bool ReportExporter::exportHtml(const QList<Finding>&fs,const QString&p,QString*err)const{if(err)err->clear();const auto root=reportObject(fs,m_workflow,m_evidence,m_comparison,err);if(err&&!err->isEmpty())return false;if(!writeFile(p,htmlDocument(root).toUtf8(),err))return false;return writeIntegritySidecar(p,err);}
bool ReportExporter::exportPdf(const QList<Finding>&fs,const QString&p,QString*err)const{if(err)err->clear();const auto root=reportObject(fs,m_workflow,m_evidence,m_comparison,err);if(err&&!err->isEmpty())return false;QFileInfo info(p);if(!QDir().mkpath(info.absolutePath())){if(err)*err="Impossible de créer le dossier de destination.";return false;}QPdfWriter writer(p);writer.setTitle("ARGUS Professional - Rapport d'audit");writer.setCreator("ARGUS Professional");writer.setPageSize(QPageSize(QPageSize::A4));writer.setPageMargins(QMarginsF(15,15,15,15),QPageLayout::Millimeter);QTextDocument doc;doc.setHtml(htmlDocument(root));doc.setPageSize(QSizeF(writer.width(),writer.height()));doc.print(&writer);const bool written=QFileInfo::exists(p)&&QFileInfo(p).size()>0;if(!written){if(err)*err="Le PDF n'a pas pu être écrit.";return false;}return writeIntegritySidecar(p,err);}
