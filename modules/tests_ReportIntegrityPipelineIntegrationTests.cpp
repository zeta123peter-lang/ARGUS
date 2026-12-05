#include <argus/core/Finding.h>
#include <argus/evidence/EvidenceArtifactStore.h>
#include <argus/persistence/UnifiedFindingRepository.h>
#include <argus/reports/AuditReportManifest.h>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <unistd.h>

namespace fs = std::filesystem;
namespace {
void require(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(1);
    }
}
void writeFile(const fs::path& path, const std::string& content) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    require(static_cast<bool>(out), "open generated report");
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    out.flush();
    require(static_cast<bool>(out), "write generated report");
}
}

int main() {
    const fs::path base = fs::temp_directory_path() /
        ("argus-report-pipeline-588-" + std::to_string(::getpid()));
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(base / "reports");
    fs::create_directories(base / "scanner");

    const auto dbPath = (base / "argus.sqlite").string();
    argus::persistence::UnifiedFindingRepository repository(dbPath);
    require(repository.initialize().ok, "initialize SQLite finding repository");

    argus::core::Finding finding;
    finding.id = "ARGUS-PIPELINE-001";
    finding.title = "Synthetic security observation";
    finding.description = "Integration fixture; not a real vulnerability claim";
    finding.asset = "127.0.0.1";
    finding.endpoint = "/health";
    finding.sourceModule = "integration-test";
    finding.severity = argus::core::Severity::Low;
    finding.confidence = argus::core::Confidence::Low;
    finding.verification = argus::core::Verification::Informational;
    require(argus::core::normalizeFinding(finding).accepted, "normalize synthetic finding");
    require(repository.save(finding).ok, "persist finding in SQLite");

    const auto scannerOutput = base / "scanner" / "response.txt";
    writeFile(scannerOutput, "HTTP/1.1 200 OK\nX-Test: argus-fixture\n");
    argus::evidence::EvidenceArtifactStore evidenceStore((base / "evidence-vault").string(), 4096);
    const auto captured = evidenceStore.capture(repository, finding.id, scannerOutput.string(),
                                                 "http-response", "Synthetic loopback response");
    require(captured.ok, "capture scanner evidence into controlled evidence vault");
    require(captured.sha256.size() == 64, "evidence SHA-256 generated");

    const auto persisted = repository.findById(finding.id);
    require(persisted.has_value(), "reload finding from SQLite");
    require(persisted->evidence.size() == 1, "evidence reference persisted in SQLite");
    require(persisted->evidence.front().sha256 == captured.sha256, "persisted evidence hash matches captured artifact");
    require(evidenceStore.verify(captured.storedPath, captured.sha256).ok, "verify archived evidence");

    // This is a small deterministic JSON export fixture. The Qt PDF/HTML/JSON
    // exporter is tested separately in the parent application target.
    std::ostringstream report;
    report << "{\"schema\":\"argus.integration.report.v1\","
           << "\"finding_id\":\"" << persisted->id << "\","
           << "\"title\":\"" << persisted->title << "\","
           << "\"evidence_sha256\":\"" << persisted->evidence.front().sha256 << "\"}";
    const auto reportPath = base / "reports" / "audit.json";
    writeFile(reportPath, report.str());

    const auto manifest = argus::reports::createAuditReportManifest(base / "reports", {"audit.json"});
    require(manifest.ok && manifest.entries.size() == 1, "create report manifest");
    const auto manifestPath = base / "reports" / "audit.json.manifest";
    writeFile(manifestPath, manifest.serialized);

    const auto verification = argus::reports::verifyAuditReportManifest(base / "reports", manifest.serialized);
    require(verification.ok && verification.verified == 1, "verify report against manifest");
    require(evidenceStore.verify(captured.storedPath, captured.sha256).ok,
            "evidence remains independently verifiable after report export");

    // Tampering must be detected by the manifest, and evidence tampering by
    // the content-addressed evidence store.
    writeFile(reportPath, report.str() + " ");
    const auto alteredReport = argus::reports::verifyAuditReportManifest(base / "reports", manifest.serialized);
    require(!alteredReport.ok && !alteredReport.mismatches.empty(), "detect modified report after export");

    writeFile(reportPath, report.str());
    writeFile(captured.storedPath, "tampered evidence\n");
    require(!evidenceStore.verify(captured.storedPath, captured.sha256).ok,
            "detect modified evidence artifact");

    // Path traversal and symlink-based report substitution are rejected.
    const auto traversal = argus::reports::createAuditReportManifest(base / "reports", {"../argus.sqlite"});
    require(!traversal.ok, "reject report manifest path traversal");
    const auto linkPath = base / "reports" / "external-link.json";
    fs::create_symlink(dbPath, linkPath, ec);
    if (!ec) {
        const auto symlinkManifest = argus::reports::createAuditReportManifest(base / "reports", {"external-link.json"});
        require(!symlinkManifest.ok, "reject symlink in report manifest");
    }

    fs::remove_all(base, ec);
    std::cout << "ReportIntegrityPipelineIntegrationTests: all checks passed\n";
    return 0;
}
