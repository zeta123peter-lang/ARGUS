#include <argus/comparison/AuditComparisonService.h>
#include <unordered_set>

namespace argus::comparison {
ComparisonSummary AuditComparisonService::compare(const snapshots::SnapshotResult& previous,
                                                   const snapshots::SnapshotResult& current) {
    ComparisonSummary out;
    if (!previous.ok || !current.ok) {
        out.error = "Les deux snapshots doivent être valides";
        return out;
    }
    if (previous.runId <= 0 || current.runId <= 0 || previous.runId >= current.runId) {
        out.error = "Ordre des audits invalide : le précédent doit avoir un identifiant inférieur";
        return out;
    }
    std::unordered_set<std::string> keys;
    for (const auto& change : previous.changes) {
        if (change.correlationKey.empty() || !keys.insert(change.correlationKey).second) {
            out.error = "Snapshot précédent invalide : clé de corrélation vide ou dupliquée";
            return out;
        }
    }
    keys.clear();
    for (const auto& change : current.changes) {
        if (change.correlationKey.empty() || !keys.insert(change.correlationKey).second) {
            out.error = "Snapshot courant invalide : clé de corrélation vide ou dupliquée";
            return out;
        }
        switch (change.state) {
        case correlation::Lifecycle::New:
            out.newFindings.push_back(change);
            break;
        case correlation::Lifecycle::Persistent:
            out.persistentFindings.push_back(change);
            break;
        case correlation::Lifecycle::Resolved:
            out.resolvedFindings.push_back(change);
            break;
        case correlation::Lifecycle::Reappeared:
            out.reappearedFindings.push_back(change);
            break;
        }
    }
    out.previousRunId = previous.runId;
    out.currentRunId = current.runId;
    out.newCount = out.newFindings.size();
    out.persistentCount = out.persistentFindings.size();
    out.resolvedCount = out.resolvedFindings.size();
    out.reappearedCount = out.reappearedFindings.size();
    auto rank = [](core::Severity severity) { return static_cast<int>(severity); };
    for (const auto& change : current.changes) {
        if (!change.previousSeverity || *change.previousSeverity == change.severity) continue;
        const bool escalated = rank(change.severity) > rank(*change.previousSeverity);
        out.severityChanges.push_back({change.correlationKey, *change.previousSeverity,
                                       change.severity, escalated});
        if (escalated) ++out.severityEscalationCount;
        else ++out.severityReductionCount;
    }
    out.ok = true;
    return out;
}
} // namespace argus::comparison
