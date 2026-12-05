#pragma once
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace argus::reports {
struct ManifestEntry {
    std::string relativePath;
    std::uintmax_t sizeBytes{0};
    std::string sha256;
};
struct ManifestResult {
    bool ok{false};
    std::vector<ManifestEntry> entries;
    std::string serialized;
    std::string error;
    explicit operator bool() const noexcept { return ok; }
};
struct ManifestVerification {
    bool ok{false};
    std::size_t verified{0};
    std::vector<std::string> mismatches;
    std::string error;
    explicit operator bool() const noexcept { return ok; }
};

// Creates a deterministic, tab-separated SHA-256 manifest for regular files
// located beneath root. Absolute paths, traversal, symlinks and duplicate
// relative paths are rejected.
ManifestResult createAuditReportManifest(const std::filesystem::path& root,
                                         const std::vector<std::filesystem::path>& files);
ManifestVerification verifyAuditReportManifest(const std::filesystem::path& root,
                                                const std::string& serialized);
}
