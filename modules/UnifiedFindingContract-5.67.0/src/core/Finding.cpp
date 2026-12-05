#include "argus/core/Finding.h"
#include <algorithm>
#include <cctype>
#include <cmath>
#include <iomanip>
#include <sstream>
#include <string_view>

namespace argus::core {
namespace {
std::string trim(std::string value) {
    const auto first = std::find_if_not(value.begin(), value.end(), [](unsigned char c){ return std::isspace(c); });
    const auto last = std::find_if_not(value.rbegin(), value.rend(), [](unsigned char c){ return std::isspace(c); }).base();
    if (first >= last) return {};
    return std::string(first, last);
}
void cap(std::string& value, std::size_t max) { if (value.size() > max) value.resize(max); }
void addIssue(std::vector<ValidationIssue>& issues, std::string field, std::string message) {
    issues.push_back({std::move(field), std::move(message)});
}
}

const char* toString(Severity v) noexcept {
    switch(v){case Severity::Info:return "INFO";case Severity::Low:return "LOW";case Severity::Medium:return "MEDIUM";case Severity::High:return "HIGH";case Severity::Critical:return "CRITICAL";} return "INFO";
}
const char* toString(Confidence v) noexcept {
    switch(v){case Confidence::Low:return "LOW";case Confidence::Medium:return "MEDIUM";case Confidence::High:return "HIGH";case Confidence::Confirmed:return "CONFIRMED";} return "LOW";
}
const char* toString(Verification v) noexcept {
    switch(v){case Verification::Informational:return "INFORMATIONAL";case Verification::Suspected:return "SUSPECTED";case Verification::Reproduced:return "REPRODUCED";case Verification::Validated:return "VALIDATED";} return "INFORMATIONAL";
}

std::string stableFindingId(const Finding& f) {
    // FNV-1a 64-bit: deterministic correlation key, not a cryptographic hash.
    std::uint64_t h = 14695981039346656037ull;
    const std::string material = f.sourceModule + "\n" + f.asset + "\n" + f.endpoint + "\n" + f.title + "\n" + f.cwe;
    for (unsigned char c : material) { h ^= c; h *= 1099511628211ull; }
    std::ostringstream out; out << "ARG-" << std::uppercase << std::hex << std::setw(16) << std::setfill('0') << h;
    return out.str();
}

NormalizeResult normalizeFinding(Finding f) {
    NormalizeResult result;
    f.title = trim(std::move(f.title)); f.asset = trim(std::move(f.asset));
    f.endpoint = trim(std::move(f.endpoint)); f.sourceModule = trim(std::move(f.sourceModule));
    f.description = trim(std::move(f.description)); f.cwe = trim(std::move(f.cwe)); f.cve = trim(std::move(f.cve));
    cap(f.title, 240); cap(f.description, 12000); cap(f.asset, 2048); cap(f.endpoint, 4096);
    cap(f.sourceModule, 80); cap(f.cwe, 32); cap(f.cve, 32);
    if (f.title.empty()) addIssue(result.issues, "title", "Le titre est obligatoire.");
    if (f.asset.empty()) addIssue(result.issues, "asset", "L'actif cible est obligatoire.");
    if (f.sourceModule.empty()) addIssue(result.issues, "sourceModule", "Le module source est obligatoire.");
    if (f.cvss && (!std::isfinite(*f.cvss) || *f.cvss < 0.0 || *f.cvss > 10.0)) {
        addIssue(result.issues, "cvss", "Le score CVSS doit être compris entre 0 et 10."); f.cvss.reset();
    }
    if (f.cwe.size() && f.cwe.rfind("CWE-", 0) != 0) addIssue(result.issues, "cwe", "Identifiant CWE non canonique; valeur conservée pour examen.");
    if (f.cve.size() && f.cve.rfind("CVE-", 0) != 0) addIssue(result.issues, "cve", "Identifiant CVE non canonique; valeur conservée pour examen.");
    if (f.evidence.size() > 100) { f.evidence.resize(100); addIssue(result.issues, "evidence", "Limite de 100 éléments de preuve appliquée."); }
    for (auto& e : f.evidence) { cap(e.kind, 64); cap(e.summary, 2000); cap(e.artifactPath, 1024); cap(e.sha256, 128); }
    if (f.references.size() > 50) { f.references.resize(50); addIssue(result.issues, "references", "Limite de 50 références appliquée."); }
    for (auto& r : f.references) cap(r, 2048);
    result.accepted = result.issues.empty() || (result.issues.size() == 1 && result.issues.front().field == "cwe") ||
        (result.issues.size() == 1 && result.issues.front().field == "cve");
    // Non-blocking identifier-format warnings do not reject a record.
    result.accepted = std::none_of(result.issues.begin(), result.issues.end(), [](const ValidationIssue& i){ return i.field == "title" || i.field == "asset" || i.field == "sourceModule" || i.field == "cvss"; });
    if (f.id.empty()) f.id = stableFindingId(f); else cap(f.id, 80);
    result.finding = std::move(f);
    return result;
}
} // namespace argus::core
