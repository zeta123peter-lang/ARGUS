#include "NetworkRangeScanEngine.h"
#include "../../core/NetworkAuditOrchestrator.h"

#include <QSet>

namespace {
bool validPorts(const QList<int> &ports)
{
    if (ports.size() > 1024) return false;
    QSet<int> seen;
    for (const int port : ports) {
        if (port < 1 || port > 65535 || seen.contains(port)) return false;
        seen.insert(port);
    }
    return true;
}
}

NetworkRangeScanResult NetworkRangeScanEngine::scanRange(
    const QString &cidr, const AuthorizeTarget &authorize,
    const ScopeGuardFactory &scopeGuardFor, const QList<int> &tcpPorts,
    const QList<int> &udpPorts, int timeoutMs, int delayMs, int maxHosts,
    const CancellationTokenPtr &cancel) const
{
    NetworkRangeScanResult result;
    if (cancel && cancel->isCancelled()) {
        result.error = QStringLiteral("Analyse annulée avant la planification.");
        return result;
    }
    if (!authorize || !scopeGuardFor) {
        result.error = QStringLiteral("Autorisation préalable et contrôle de périmètre en direct obligatoires.");
        return result;
    }
    if (!validPorts(tcpPorts) || !validPorts(udpPorts)) {
        result.error = QStringLiteral("Liste de ports invalide : ports uniques de 1 à 65535, 1024 maximum par protocole.");
        return result;
    }
    if (timeoutMs < 100 || timeoutMs > 10000 || delayMs < 0 || delayMs > 2000) {
        result.error = QStringLiteral("Paramètres réseau hors limites : délai 100–10000 ms, pause 0–2000 ms.");
        return result;
    }

    result.targets = NetworkTargetPlanner::plan(cidr, authorize, maxHosts, &result.error);
    if (result.targets.isEmpty()) return result;
    result.planned = true;

    NetworkAuditOrchestrator orchestrator;
    for (const QHostAddress &target : result.targets) {
        if (cancel && cancel->isCancelled()) {
            result.findings.append(makeFinding(target.toString(), QStringLiteral("SCAN"),
                QStringLiteral("Analyse de plage annulée"), QStringLiteral("Info"),
                QStringLiteral("CANCELLED"),
                QStringLiteral("Les cibles restantes n'ont pas été sondées.")));
            break;
        }
        const ScopeGuard liveGuard = scopeGuardFor(target);
        if (!liveGuard) {
            result.error = QStringLiteral("Le contrôle de périmètre en direct est indisponible pour %1.")
                               .arg(target.toString());
            result.planned = false;
            result.findings.clear();
            return result;
        }
        const auto findings = orchestrator.scanTarget(target, tcpPorts, udpPorts,
                                                       timeoutMs, delayMs, cancel, liveGuard);
        result.findings.append(findings);
        if (cancel && cancel->isCancelled()) break;
    }
    return result;
}
