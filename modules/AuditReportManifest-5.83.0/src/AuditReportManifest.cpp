#include "argus/reports/AuditReportManifest.h"
#include "argus/evidence/EvidenceIntegrity.h"
#include <algorithm>
#include <cctype>
#include <fstream>
#include <set>
#include <sstream>

namespace argus::reports {
namespace {
bool resolveRegularFile(const std::filesystem::path& root, const std::filesystem::path& relative,
                        std::filesystem::path& resolved, std::string& error) {
    if (relative.empty() || relative.is_absolute()) { error = "Manifest paths must be non-empty and relative."; return false; }
    const auto normalized = relative.lexically_normal();
    for (const auto& part : normalized) if (part == "..") { error = "Path traversal is not allowed."; return false; }
    const auto rootCanonical = std::filesystem::canonical(root);
    const auto candidate = rootCanonical / normalized;
    auto current = rootCanonical;
    for (const auto& part : normalized) {
        current /= part;
        const auto status = std::filesystem::symlink_status(current);
        if (std::filesystem::is_symlink(status)) { error = "Symbolic links are not allowed in report manifests."; return false; }
    }
    const auto status = std::filesystem::status(candidate);
    if (!std::filesystem::is_regular_file(status)) { error = "Manifest entries must reference regular files."; return false; }
    resolved = std::filesystem::canonical(candidate);
    auto rel = resolved.lexically_relative(rootCanonical);
    if (rel.empty() || rel.is_absolute()) { error = "Resolved file is outside the manifest root."; return false; }
    for (const auto& part : rel) if (part == "..") { error = "Resolved file is outside the manifest root."; return false; }
    return true;
}
bool parseLine(const std::string& line, ManifestEntry& entry) {
    const auto a = line.find('\t'); if (a == std::string::npos) return false;
    const auto b = line.find('\t', a + 1); if (b == std::string::npos || line.find('\t', b + 1) != std::string::npos) return false;
    entry.relativePath = line.substr(0, a);
    try { entry.sizeBytes = std::stoull(line.substr(a + 1, b - a - 1)); } catch (...) { return false; }
    entry.sha256 = line.substr(b + 1);
    return !entry.relativePath.empty() && entry.sha256.size() == 64 &&
           std::all_of(entry.sha256.begin(), entry.sha256.end(), [](unsigned char c) { return std::isxdigit(c) != 0; });
}
}
ManifestResult createAuditReportManifest(const std::filesystem::path& root, const std::vector<std::filesystem::path>& files) {
    ManifestResult result;
    try {
        if (!std::filesystem::is_directory(root)) { result.error = "Manifest root must be an existing directory."; return result; }
        std::set<std::string> seen;
        for (const auto& relative : files) {
            std::filesystem::path resolved; std::string error;
            if (!resolveRegularFile(root, relative, resolved, error)) { result.error = error; return result; }
            const auto key = relative.lexically_normal().generic_string();
            if (key.find('\t') != std::string::npos || key.find('\n') != std::string::npos || key.find('\r') != std::string::npos) { result.error = "Manifest path contains a forbidden control character."; return result; }
            if (!seen.insert(key).second) { result.error = "Duplicate manifest path."; return result; }
            const auto hash = argus::evidence::sha256File(resolved.string());
            if (!hash) { result.error = hash.error; return result; }
            result.entries.push_back({key, std::filesystem::file_size(resolved), hash.sha256});
        }
        std::sort(result.entries.begin(), result.entries.end(), [](const auto& x, const auto& y) { return x.relativePath < y.relativePath; });
        std::ostringstream out; out << "ARGUS-REPORT-MANIFEST\t1\n";
        for (const auto& e : result.entries) out << e.relativePath << '\t' << e.sizeBytes << '\t' << e.sha256 << '\n';
        result.serialized = out.str(); result.ok = true; return result;
    } catch (const std::exception& ex) { result.error = ex.what(); return result; }
}
ManifestVerification verifyAuditReportManifest(const std::filesystem::path& root, const std::string& serialized) {
    ManifestVerification result;
    try {
        std::istringstream in(serialized); std::string line;
        if (!std::getline(in, line) || line != "ARGUS-REPORT-MANIFEST\t1") { result.error = "Unsupported or malformed report manifest header."; return result; }
        std::set<std::string> seen;
        while (std::getline(in, line)) {
            if (line.empty()) continue;
            ManifestEntry entry;
            if (!parseLine(line, entry)) { result.error = "Malformed report manifest entry."; return result; }
            if (!seen.insert(entry.relativePath).second) { result.error = "Duplicate report manifest entry."; return result; }
            std::filesystem::path resolved; std::string error;
            if (!resolveRegularFile(root, entry.relativePath, resolved, error)) { result.mismatches.push_back(entry.relativePath + ": " + error); continue; }
            const auto size = std::filesystem::file_size(resolved);
            const auto hash = argus::evidence::sha256File(resolved.string());
            if (!hash || size != entry.sizeBytes || hash.sha256 != entry.sha256) result.mismatches.push_back(entry.relativePath);
            else ++result.verified;
        }
        result.ok = result.mismatches.empty();
        if (!result.ok) result.error = "One or more report artifacts failed integrity verification.";
        return result;
    } catch (const std::exception& ex) { result.error = ex.what(); return result; }
}
}
