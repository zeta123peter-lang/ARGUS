#pragma once
#include <argus/snapshots/AuditSnapshotRepository.h>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace argus::comparison {
struct SeverityDelta {
    std::string correlationKey;
    core::Severity previous{core::Severity::Info};
    core::Severity current{core::Severity::Info};
    bool escalated{false};
};
struct ComparisonSummary {
    bool ok{false};
    std::int64_t previousRunId{0};
    std::int64_t currentRunId{0};
    std::size_t newCount{0};
    std::size_t persistentCount{0};
    std::size_t resolvedCount{0};
    std::size_t reappearedCount{0};
    std::size_t severityEscalationCount{0};
    std::size_t severityReductionCount{0};
    std::vector<SeverityDelta> severityChanges;
    std::vector<correlation::LifecycleChange> newFindings;
    std::vector<correlation::LifecycleChange> persistentFindings;
    std::vector<correlation::LifecycleChange> resolvedFindings;
    std::vector<correlation::LifecycleChange> reappearedFindings;
    std::string error;
};

// Compares two consecutive persisted snapshots. The snapshots are expected
// newest-first from AuditSnapshotRepository::recentRuns().
class AuditComparisonService {
public:
    static ComparisonSummary compare(const snapshots::SnapshotResult& previous,
                                     const snapshots::SnapshotResult& current);
};
} // namespace argus::comparison
