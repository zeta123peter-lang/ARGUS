#include "argus/integration/LegacyFindingAdapter.h"
#include <cstdlib>
#include <iostream>
#include <string>
#define CHECK(x) do { if (!(x)) { std::cerr << "FAIL: " #x " at " << __LINE__ << '\n'; return 1; } ++passed; } while(0)
int main() {
    int passed = 0;
    using namespace argus::integration;
    LegacyFindingRecord old{"2026-12-04T00:00:00Z", "https://lab.example", "Web", "Reflected input", "HIGH", "REPRODUCED", "marker reflected", "Encode output"};
    auto r = adaptLegacyFinding(old, "web-input");
    CHECK(r.normalized.accepted);
    CHECK(r.normalized.finding.asset == "https://lab.example");
    CHECK(r.normalized.finding.sourceModule == "web-input");
    CHECK(r.normalized.finding.severity == argus::core::Severity::High);
    CHECK(r.normalized.finding.verification == argus::core::Verification::Reproduced);
    CHECK(r.normalized.finding.evidence.size() == 1);
    CHECK(!r.normalized.finding.id.empty());
    CHECK(r.normalized.finding.references.size() == 1);
    LegacyFindingRecord incomplete{};
    auto rejected = adaptLegacyFinding(incomplete);
    CHECK(!rejected.normalized.accepted);
    std::cout << passed << " assertions passed\n";
    return 0;
}
