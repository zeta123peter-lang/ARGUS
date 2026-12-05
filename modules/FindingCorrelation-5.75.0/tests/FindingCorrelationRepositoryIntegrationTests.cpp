#include <argus/correlation/FindingCorrelation.h>
#include <argus/persistence/UnifiedFindingRepository.h>
#include <cassert>
#include <filesystem>
#include <iostream>
using namespace argus;
static core::Finding make(const std::string& module, core::Severity severity) {
    core::Finding f; f.title="Exposition de données"; f.asset="api.example.test";
    f.endpoint="/v1/profile"; f.sourceModule=module; f.cwe="CWE-200";
    f.severity=severity; f.confidence=core::Confidence::High;
    f.evidence.push_back({"http-observation", "Réponse observée", "", ""});
    return f;
}
int main() {
    const auto db = (std::filesystem::temp_directory_path() / "argus-correlation-5.75.sqlite").string();
    std::error_code ec; std::filesystem::remove(db, ec);
    persistence::UnifiedFindingRepository repository(db);
    assert(repository.initialize());
    correlation::FindingCorrelation engine;
    const auto grouped = engine.correlate({make("web-audit", core::Severity::Medium), make("openapi-audit", core::Severity::High)});
    assert(grouped.findings.size() == 1);
    auto finding = grouped.findings.front().finding;
    finding.sourceModule = "multi-scanner";
    for (const auto& source : grouped.findings.front().sourceModules)
        finding.references.push_back("urn:argus:scanner-source:" + source);
    assert(repository.save(finding));
    const auto loaded = repository.findById(finding.id);
    assert(loaded.has_value());
    assert(loaded->references.size() == 2);
    assert(loaded->severity == core::Severity::High);
    assert(loaded->evidence.size() == 1);
    const auto count = repository.count();
    assert(count && *count == 1);
    std::filesystem::remove(db, ec);
    std::filesystem::remove(db + "-wal", ec);
    std::filesystem::remove(db + "-shm", ec);
    std::cout << "FindingCorrelationRepositoryIntegrationTests: OK\n";
}
