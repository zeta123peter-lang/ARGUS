#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace argus::core {

enum class Severity { Info, Low, Medium, High, Critical };
enum class Confidence { Low, Medium, High, Confirmed };
enum class Verification { Informational, Suspected, Reproduced, Validated };

struct Evidence {
    std::string kind;
    std::string summary;
    std::string artifactPath;
    std::string sha256;
};

struct Finding {
    std::string id;
    std::string title;
    std::string description;
    std::string asset;
    std::string endpoint;
    std::string sourceModule;
    std::string cwe;
    std::string cve;
    Severity severity{Severity::Info};
    Confidence confidence{Confidence::Low};
    Verification verification{Verification::Informational};
    std::optional<double> cvss;
    std::vector<std::string> references;
    std::vector<Evidence> evidence;
};

struct ValidationIssue {
    std::string field;
    std::string message;
};

struct NormalizeResult {
    Finding finding;
    std::vector<ValidationIssue> issues;
    bool accepted{false};
};

// Normalizes scanner output into a common, bounded record. It does not assert
// that a scanner's claim is true; verification remains explicit metadata.
NormalizeResult normalizeFinding(Finding input);
std::string stableFindingId(const Finding& finding);
const char* toString(Severity value) noexcept;
const char* toString(Confidence value) noexcept;
const char* toString(Verification value) noexcept;

} // namespace argus::core
