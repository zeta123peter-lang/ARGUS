#pragma once
#include <argus/core/Finding.h>
#include <optional>
#include <cstdint>
#include <string>
#include <vector>

namespace argus::persistence {

struct EvidenceHistoryEntry {
    std::int64_t sequence{0};
    std::string findingId;
    std::string recordedAt;
    core::Evidence evidence;
};

struct RepositoryResult {
    bool ok{false};
    std::string error;
    explicit operator bool() const noexcept { return ok; }
};

class UnifiedFindingRepository {
public:
    explicit UnifiedFindingRepository(std::string databasePath);
    ~UnifiedFindingRepository();
    UnifiedFindingRepository(const UnifiedFindingRepository&) = delete;
    UnifiedFindingRepository& operator=(const UnifiedFindingRepository&) = delete;
    UnifiedFindingRepository(UnifiedFindingRepository&&) = delete;
    UnifiedFindingRepository& operator=(UnifiedFindingRepository&&) = delete;

    RepositoryResult initialize();
    RepositoryResult save(const core::Finding& finding);
    std::optional<core::Finding> findById(const std::string& id, std::string* error = nullptr) const;
    std::vector<core::Finding> listAll(std::string* error = nullptr) const;
    RepositoryResult erase(const std::string& id);
    std::optional<std::size_t> count(std::string* error = nullptr) const;
    std::vector<EvidenceHistoryEntry> evidenceHistory(const std::string& findingId, std::string* error = nullptr) const;

private:
    std::string databasePath_;
    struct Database;
    Database* db_{nullptr};
};

} // namespace argus::persistence
