#include "argus/reports/AuditReportManifest.h"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
namespace fs = std::filesystem;
static int failures = 0;
#define CHECK(x) do { if (!(x)) { std::cerr << "FAIL: " #x " at " << __LINE__ << '\n'; ++failures; } } while (false)
int main() {
    const auto root = fs::temp_directory_path() / "argus_manifest_583_test";
    fs::remove_all(root); fs::create_directories(root / "reports");
    { std::ofstream f(root / "reports" / "audit.html"); f << "<h1>ARGUS</h1>"; }
    { std::ofstream f(root / "summary.json"); f << "{\"ok\":true}"; }
    auto created = argus::reports::createAuditReportManifest(root, {"summary.json", "reports/audit.html"});
    CHECK(created.ok); CHECK(created.entries.size() == 2);
    auto verified = argus::reports::verifyAuditReportManifest(root, created.serialized);
    CHECK(verified.ok); CHECK(verified.verified == 2);
    { std::ofstream f(root / "summary.json", std::ios::trunc); f << "{\"ok\":false}"; }
    auto tampered = argus::reports::verifyAuditReportManifest(root, created.serialized);
    CHECK(!tampered.ok); CHECK(tampered.mismatches.size() == 1);
    auto traversal = argus::reports::createAuditReportManifest(root, {"../outside"});
    CHECK(!traversal.ok);
    auto duplicate = argus::reports::createAuditReportManifest(root, {"summary.json", "./summary.json"});
    CHECK(!duplicate.ok);
    auto malformed = argus::reports::verifyAuditReportManifest(root, "bad-header\n");
    CHECK(!malformed.ok);
    fs::remove_all(root);
    if (failures) return 1;
    std::cout << "AuditReportManifestTests: all checks passed\n";
    return 0;
}
