#pragma once
#include <argus/evidence/EvidenceIntegrity.h>
#include <argus/persistence/UnifiedFindingRepository.h>
#include <cstdint>
#include <string>
#include <string_view>

namespace argus::evidence {
struct ArtifactResult {
    bool ok{false};
    std::string storedPath;
    std::string sha256;
    std::uint64_t sizeBytes{0};
    std::string error;
    explicit operator bool() const noexcept { return ok; }
};

// Copies an authorized scanner-produced artifact into a controlled evidence
// directory, verifies the copy, and attaches it to the finding transactionally.
class EvidenceArtifactStore {
public:
    explicit EvidenceArtifactStore(std::string evidenceRoot,
                                   std::uint64_t maxBytes = 100ULL * 1024ULL * 1024ULL);
    ArtifactResult captureText(argus::persistence::UnifiedFindingRepository& repository,
                               const std::string& findingId,
                               std::string_view content,
                               std::string kind,
                               std::string summary) const;
    ArtifactResult capture(argus::persistence::UnifiedFindingRepository& repository,
                           const std::string& findingId,
                           const std::string& sourcePath,
                           std::string kind,
                           std::string summary) const;
    HashResult verify(const std::string& storedPath, const std::string& expectedSha256) const;
private:
    std::string root_;
    std::uint64_t maxBytes_;
};
}
