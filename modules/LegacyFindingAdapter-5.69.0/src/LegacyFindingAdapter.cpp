#include "argus/integration/LegacyFindingAdapter.h"
#include <algorithm>
#include <cctype>

namespace argus::integration {
namespace {
std::string upper(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c){ return static_cast<char>(std::toupper(c)); });
    return s;
}
core::Severity severityOf(const std::string& value) {
    const auto s = upper(value);
    if (s == "CRITICAL") return core::Severity::Critical;
    if (s == "HIGH") return core::Severity::High;
    if (s == "MEDIUM" || s == "MODERATE") return core::Severity::Medium;
    if (s == "LOW") return core::Severity::Low;
    return core::Severity::Info;
}
core::Verification verificationOf(const std::string& value) {
    const auto s = upper(value);
    if (s == "VALIDATED" || s == "CONFIRMED") return core::Verification::Validated;
    if (s == "REPRODUCED" || s == "VERIFIED") return core::Verification::Reproduced;
    if (s == "SUSPECTED" || s == "POTENTIAL" || s == "CANDIDATE") return core::Verification::Suspected;
    return core::Verification::Informational;
}
}
AdaptationResult adaptLegacyFinding(const LegacyFindingRecord& old, const std::string& module) {
    core::Finding f;
    f.title = old.title;
    f.description = old.category;
    f.asset = old.target;
    f.endpoint = old.target;
    f.sourceModule = module.empty() ? "legacy-argus" : module;
    f.severity = severityOf(old.severity);
    f.verification = verificationOf(old.state);
    f.confidence = f.verification == core::Verification::Validated ? core::Confidence::Confirmed :
                   f.verification == core::Verification::Reproduced ? core::Confidence::High :
                   f.verification == core::Verification::Suspected ? core::Confidence::Medium : core::Confidence::Low;
    if (!old.evidence.empty()) f.evidence.push_back({"legacy-text", old.evidence, {}, {}});
    if (!old.remediation.empty()) f.references.push_back("Remediation: " + old.remediation);
    auto normalized = core::normalizeFinding(std::move(f));
    return {std::move(normalized), true};
}
} // namespace argus::integration
