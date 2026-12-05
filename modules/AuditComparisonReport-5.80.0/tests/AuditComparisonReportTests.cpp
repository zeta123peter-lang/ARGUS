#include <argus/reports/AuditComparisonReport.h>
#include <cassert>
#include <iostream>
using namespace argus;
int main() {
    comparison::ComparisonSummary s;
    s.ok = true; s.previousRunId = 20; s.currentRunId = 21;
    s.newCount = 1; s.persistentCount = 2; s.resolvedCount = 3; s.reappearedCount = 4;
    s.severityEscalationCount = 1; s.severityReductionCount = 1;
    s.severityChanges.push_back({"key<unsafe>", core::Severity::Low, core::Severity::Critical, true});
    s.newFindings.push_back({"key\"quoted", correlation::Lifecycle::New, "id-1"});
    auto report = reports::AuditComparisonReport::render(s);
    assert(report.ok && report.error.empty());
    assert(report.json.find("argus.audit-comparison.v1") != std::string::npos);
    assert(report.json.find("severity_escalations\":1") != std::string::npos);
    assert(report.json.find("key\\\"quoted") != std::string::npos);
    assert(report.html.find("key&lt;unsafe&gt;") != std::string::npos);
    assert(report.html.find("Aggravation") != std::string::npos);
    auto invalid = s; invalid.ok = false;
    auto rejected = reports::AuditComparisonReport::render(invalid);
    assert(!rejected.ok && !rejected.error.empty() && rejected.json.empty());
    std::cout << "AuditComparisonReportTests: OK\n";
}
