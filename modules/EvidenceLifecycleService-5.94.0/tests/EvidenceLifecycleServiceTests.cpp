#include <argus/evidence/EvidenceLifecycleService.h>
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>

namespace fs = std::filesystem;
int main() {
    const auto base = fs::temp_directory_path() / "argus-evidence-lifecycle-594";
    std::error_code ec; fs::remove_all(base, ec); fs::create_directories(base);
    argus::persistence::UnifiedFindingRepository repo((base / "findings.sqlite").string());
    assert(repo.initialize());
    argus::core::Finding finding; finding.id = "finding-594"; finding.title = "Evidence lifecycle";
    finding.description = "Test finding"; finding.asset = "127.0.0.1"; finding.sourceModule = "unit-test";
    assert(argus::core::normalizeFinding(finding).accepted); assert(repo.save(finding));
    argus::evidence::EvidenceLifecycleService service(
        argus::evidence::EvidenceArtifactStore((base / "vault").string(), 4096),
        argus::evidence::EvidenceAccessJournal((base / "journal" / "access.log").string()));
    const auto captured = service.captureText(repo, "analyst", finding.id, "HTTP/1.1 200 OK\n", "http", "Response sample");
    assert(captured && captured.journal.verifiedRecords == 1);
    assert(service.recordAccess("analyst", "VIEW", captured.artifact.storedPath, captured.artifact.sha256));
    assert(service.recordAccess("analyst", "VERIFY", captured.artifact.storedPath, captured.artifact.sha256));
    assert(!service.recordAccess("analyst", "DELETE", captured.artifact.storedPath, captured.artifact.sha256));
    assert(!service.recordAccess("analyst", "VIEW", (base / "outside.txt").string(), captured.artifact.sha256));
    { std::ofstream out(base / "outside.txt"); out << "not in vault"; }
    assert(!service.recordAccess("analyst", "VIEW", (base / "outside.txt").string(), captured.artifact.sha256));
    const auto reportPath = (base / "report.html").string();
    { std::ofstream report(reportPath); report << "<html>audit report</html>"; }
    assert(service.recordReportExport("analyst", reportPath));
    assert(service.recordCompletedDeletion("analyst", captured.artifact.sha256));
    const auto entries = service.journalHistory(20);
    assert(entries && entries.events.size() == 5);
    assert(entries.events[3].action == "REPORT_EXPORT");
    assert(entries.events[4].action == "DELETE_COMPLETED");
    assert(!service.journalHistory(0));
    const auto history = service.verifyJournal(); assert(history && history.verifiedRecords == 5);
    const auto loaded = repo.findById(finding.id); assert(loaded && loaded->evidence.size() == 1);
    fs::remove_all(base, ec);
    std::cout << "EvidenceLifecycleServiceTests: lifecycle, export and history checks passed\n";
}
