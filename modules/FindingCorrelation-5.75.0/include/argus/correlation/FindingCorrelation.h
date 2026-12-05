#pragma once
#include <argus/core/Finding.h>
#include <string>
#include <vector>

namespace argus::correlation {

enum class Lifecycle { New, Persistent, Resolved, Reappeared };
struct CorrelatedFinding {
    core::Finding finding;
    std::vector<std::string> sourceModules;
    std::size_t mergedCount{1};
};
struct LifecycleChange {
    std::string correlationKey;
    Lifecycle state{Lifecycle::New};
    std::string findingId;
    core::Severity severity{core::Severity::Info};
    std::optional<core::Severity> previousSeverity;
};
struct CorrelationResult {
    std::vector<CorrelatedFinding> findings;
    std::vector<LifecycleChange> lifecycle;
};

// Groups only exact asset + endpoint + vulnerability-identity matches.
// Scanner origin is retained as provenance, not used to prevent correlation.
class FindingCorrelation {
public:
    CorrelationResult correlate(const std::vector<core::Finding>& current,
                                const std::vector<core::Finding>& previous = {},
                                const std::vector<core::Finding>& beforePrevious = {}) const;
    static std::string correlationKey(const core::Finding& finding);
    static const char* toString(Lifecycle state) noexcept;
};

} // namespace argus::correlation
