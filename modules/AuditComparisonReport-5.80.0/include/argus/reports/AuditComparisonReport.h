#pragma once
#include <argus/comparison/AuditComparisonService.h>
#include <string>

namespace argus::reports {
struct ComparisonReport {
    bool ok{false};
    std::string json;
    std::string html;
    std::string error;
};

// Renders a validated comparison summary for inclusion in ARGUS reports.
// The renderer does not upgrade scanner observations into confirmed findings.
class AuditComparisonReport {
public:
    static ComparisonReport render(const comparison::ComparisonSummary& summary);
};
} // namespace argus::reports
