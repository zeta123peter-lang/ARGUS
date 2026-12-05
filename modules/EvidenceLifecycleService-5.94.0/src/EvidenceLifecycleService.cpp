#include <argus/evidence/EvidenceLifecycleService.h>
#include <argus/evidence/EvidenceIntegrity.h>
#include <utility>

namespace argus::evidence {
EvidenceLifecycleService::EvidenceLifecycleService(EvidenceArtifactStore store, EvidenceAccessJournal journal)
    : store_(std::move(store)), journal_(std::move(journal)) {}

LifecycleResult EvidenceLifecycleService::captureText(
    argus::persistence::UnifiedFindingRepository& repository, const std::string& actor,
    const std::string& findingId, std::string_view content, std::string kind, std::string summary) const {
    auto artifact = store_.captureText(repository, findingId, content, std::move(kind), std::move(summary));
    if (!artifact) return {false, std::move(artifact), {}, "Capture de preuve impossible"};
    auto journal = journal_.append(actor, "CAPTURE", artifact.sha256);
    if (!journal) return {false, std::move(artifact), std::move(journal),
                          "Preuve archivée et liée au constat, mais journalisation CAPTURE impossible"};
    return {true, std::move(artifact), std::move(journal), {}};
}

LifecycleResult EvidenceLifecycleService::capture(
    argus::persistence::UnifiedFindingRepository& repository, const std::string& actor,
    const std::string& findingId, const std::string& sourcePath, std::string kind, std::string summary) const {
    auto artifact = store_.capture(repository, findingId, sourcePath, std::move(kind), std::move(summary));
    if (!artifact) return {false, std::move(artifact), {}, "Capture de preuve impossible"};
    auto journal = journal_.append(actor, "CAPTURE", artifact.sha256);
    if (!journal) return {false, std::move(artifact), std::move(journal),
                          "Preuve archivée et liée au constat, mais journalisation CAPTURE impossible"};
    return {true, std::move(artifact), std::move(journal), {}};
}

LifecycleResult EvidenceLifecycleService::recordAccess(const std::string& actor, const std::string& action,
                                                         const std::string& artifactPath,
                                                         const std::string& expectedSha256) const {
    if (action != "VIEW" && action != "VERIFY" && action != "EXPORT")
        return {false, {}, {}, "Action de cycle de vie non autorisée"};
    const auto integrity = store_.verify(artifactPath, expectedSha256);
    if (!integrity) return {false, {}, {}, "Preuve absente du coffre ou empreinte invalide: " + integrity.error};
    auto journal = journal_.append(actor, action, expectedSha256);
    if (!journal) return {false, {}, std::move(journal), "Journalisation de l'accès impossible"};
    return {true, {}, std::move(journal), {}};
}

LifecycleResult EvidenceLifecycleService::recordReportExport(const std::string& actor, const std::string& reportPath) const {
    const auto hash = sha256File(reportPath);
    if (!hash) return {false, {}, {}, "Export introuvable ou non régulier: " + hash.error};
    auto journal = journal_.append(actor, "REPORT_EXPORT", hash.sha256);
    if (!journal) return {false, {}, std::move(journal), "Export réalisé, mais journalisation impossible"};
    return {true, {}, std::move(journal), {}};
}

JournalResult EvidenceLifecycleService::recordCompletedDeletion(const std::string& actor, const std::string& artifactSha256) const {
    // The caller must delete only after its own authorization and only then call this method.
    return journal_.append(actor, "DELETE_COMPLETED", artifactSha256);
}

JournalHistoryResult EvidenceLifecycleService::journalHistory(std::size_t limit) const { return journal_.history(limit); }
JournalResult EvidenceLifecycleService::verifyJournal() const { return journal_.verify(); }
}
