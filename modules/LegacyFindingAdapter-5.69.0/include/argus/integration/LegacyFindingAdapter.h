#pragma once
#include "argus/core/Finding.h"
#include <string>
#include <vector>

namespace argus::integration {
// Transport-neutral representation of the historical Qt Finding record.
// The Qt boundary converts QString fields to UTF-8 std::string before calling this adapter.
struct LegacyFindingRecord {
    std::string timestamp, target, category, title, severity, state, evidence, remediation;
};
struct AdaptationResult {
    core::NormalizeResult normalized;
    bool sourceWasLegacy{true};
};
AdaptationResult adaptLegacyFinding(const LegacyFindingRecord& legacy,
                                    const std::string& sourceModule = "legacy-argus");
} // namespace argus::integration
