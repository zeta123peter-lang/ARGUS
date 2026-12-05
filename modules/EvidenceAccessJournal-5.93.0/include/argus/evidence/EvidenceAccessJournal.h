#pragma once
#include <cstddef>
#include <string>
#include <vector>

namespace argus::evidence {
struct EvidenceJournalEvent {
    std::string timestampUtc;
    std::string actor;
    std::string action;
    std::string artifactSha256;
    std::string previousHash;
    std::string recordHash;
};
struct JournalHistoryResult {
    bool ok{false};
    std::vector<EvidenceJournalEvent> events;
    std::string error;
    explicit operator bool() const noexcept { return ok; }
};
struct JournalResult {
    bool ok{false};
    std::size_t verifiedRecords{0};
    std::string headHash;
    std::string error;
    explicit operator bool() const noexcept { return ok; }
};

// Append-only, hash-chained audit trail for evidence access and lifecycle events.
// This detects edits/deletions/reordering; it is not a substitute for OS-level
// write protection or an externally anchored checkpoint.
class EvidenceAccessJournal {
public:
    explicit EvidenceAccessJournal(std::string journalPath);
    JournalResult append(const std::string& actor, const std::string& action,
                         const std::string& artifactSha256) const;
    JournalResult verify() const;
    JournalHistoryResult history(std::size_t limit = 500) const;
private:
    std::string path_;
};
}
