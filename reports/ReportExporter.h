#pragma once
#include "../core/Finding.h"
#include <QString>
#include <QList>

class FindingWorkflowRepository;
class FindingEvidenceRepository;
struct ReportDelta;

class ReportExporter final {
public:
    ReportExporter(const FindingWorkflowRepository *workflow,
                   const FindingEvidenceRepository *evidence);
    bool exportJson(const QList<Finding> &findings, const QString &path,
                    QString *error = nullptr) const;
    bool exportHtml(const QList<Finding> &findings, const QString &path,
                    QString *error = nullptr) const;
    bool exportPdf(const QList<Finding> &findings, const QString &path,
                   QString *error = nullptr) const;
    void setComparison(const ReportDelta *comparison);
private:
    const FindingWorkflowRepository *m_workflow;
    const FindingEvidenceRepository *m_evidence;
    const ReportDelta *m_comparison=nullptr;
};
