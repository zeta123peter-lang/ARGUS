#pragma once
#include <argus/core/Finding.h>
#include <argus/correlation/FindingCorrelation.h>
#include <cstdint>
#include <string>
#include <vector>

namespace argus::snapshots {
struct SnapshotResult {
    bool ok{false};
    std::int64_t runId{0};
    std::vector<correlation::LifecycleChange> changes;
    std::string error;
    explicit operator bool() const noexcept { return ok; }
};

// Persists one complete audit snapshot and its lifecycle transitions.
// Findings must already be normalized/correlated by the caller.
class AuditSnapshotRepository {
public:
    explicit AuditSnapshotRepository(std::string databasePath);
    ~AuditSnapshotRepository();
    AuditSnapshotRepository(const AuditSnapshotRepository&) = delete;
    AuditSnapshotRepository& operator=(const AuditSnapshotRepository&) = delete;
    SnapshotResult initialize();
    SnapshotResult recordRun(const std::string& projectId,
                             const std::vector<core::Finding>& findings);
    std::size_t runCount(const std::string& projectId, std::string* error = nullptr) const;
    // Returns persisted runs newest-first, including their lifecycle transitions.
    std::vector<SnapshotResult> recentRuns(const std::string& projectId,
                                            std::size_t limit = 20,
                                            std::string* error = nullptr) const;
private:
    std::string path_;
    struct Db;
    Db* db_{};
};
}
