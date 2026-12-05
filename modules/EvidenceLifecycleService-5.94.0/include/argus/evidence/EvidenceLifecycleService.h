#pragma once
#include <argus/evidence/EvidenceAccessJournal.h>
#include <argus/evidence/EvidenceArtifactStore.h>
#include <string>

namespace argus::evidence {
struct LifecycleResult {
    bool ok{false};
    ArtifactResult artifact;
    JournalResult journal;
    std::string error;
    explicit operator bool() const noexcept { return ok; }
};

// Application-facing orchestration boundary for evidence capture and lifecycle
// events. Call recordAccess only after the caller has authenticated/authorized
// the actor; this service does not replace application RBAC.
class EvidenceLifecycleService {
public:
    EvidenceLifecycleService(EvidenceArtifactStore store, EvidenceAccessJournal journal);
    LifecycleResult captureText(argus::persistence::UnifiedFindingRepository& repository,
                                const std::string& actor, const std::string& findingId,
                                std::string_view content, std::string kind, std::string summary) const;
    LifecycleResult capture(argus::persistence::UnifiedFindingRepository& repository,
                             const std::string& actor, const std::string& findingId,
                             const std::string& sourcePath, std::string kind, std::string summary) const;
    LifecycleResult recordAccess(const std::string& actor, const std::string& action,
                                 const std::string& artifactPath,
                                 const std::string& expectedSha256) const;
    // Record a completed report export by hashing the exported file itself.
    LifecycleResult recordReportExport(const std::string& actor, const std::string& reportPath) const;
    // Call only after the caller has completed a separately authorized deletion.
    JournalResult recordCompletedDeletion(const std::string& actor, const std::string& artifactSha256) const;
    JournalHistoryResult journalHistory(std::size_t limit = 500) const;
    JournalResult verifyJournal() const;
private:
    EvidenceArtifactStore store_;
    EvidenceAccessJournal journal_;
};
}
