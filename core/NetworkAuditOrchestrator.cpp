#include "NetworkAuditOrchestrator.h"
#include "../engines/network/NetworkScanEngine.h"
#include "../engines/protocols/ProtocolAuditor.h"
#include <QSet>
#include <QRegularExpression>
#include <algorithm>

QList<Finding> NetworkAuditOrchestrator::scanTarget(const QHostAddress &host,
        const QList<int> &tcpPorts, const QList<int> &udpPorts, int timeoutMs, int delayMs,
        const CancellationTokenPtr &cancel, const ScopeGuard &scopeGuard) const
{
    NetworkScanEngine network;
    QList<Finding> results = network.scan(host,tcpPorts,udpPorts,timeoutMs,delayMs,cancel,scopeGuard);
    if (cancel && cancel->isCancelled()) return results;
    QSet<int> openPorts;
    for (const Finding &finding : results) {
        if (finding.category=="TCP" && finding.state=="OPEN") {
            const auto match = QRegularExpression("Port ([0-9]+)").match(finding.title);
            if (match.hasMatch()) openPorts.insert(match.captured(1).toInt());
        }
    }
    QList<int> ordered = openPorts.values();
    std::sort(ordered.begin(),ordered.end());
    const auto protocolResults = ProtocolAuditor().audit(host,ordered,timeoutMs,cancel,scopeGuard);
    results.append(protocolResults);
    return results;
}


QList<Finding> NetworkAuditOrchestrator::scanSubnet(const QString &cidr,
        const QList<int> &tcpPorts, const QList<int> &udpPorts,
        int timeoutMs, int delayMs,
        const NetworkTargetPlanner::AuthorizeTarget &authorize,
        int maxHosts, const CancellationTokenPtr &cancel) const
{
    QString planningError;
    const QList<QHostAddress> targets = NetworkTargetPlanner::plan(
        cidr, authorize, maxHosts, &planningError);
    if (targets.isEmpty()) {
        return { makeFinding(cidr, "SCOPE", "Plage réseau refusée", "High",
                             "RANGE_REJECTED", planningError,
                             "Corriger le CIDR et vérifier les autorisations de chaque actif.") };
    }

    QList<Finding> results;
    for (const QHostAddress &target : targets) {
        if (cancel && cancel->isCancelled()) break;
        // Re-check authorization during execution, not only during planning.
        const auto reauthorize = [authorize, target](QString *reason) {
            return authorize && authorize(target, reason);
        };
        results.append(scanTarget(target, tcpPorts, udpPorts, timeoutMs,
                                  delayMs, cancel, reauthorize));
        if (cancel && cancel->isCancelled()) break;
    }
    if (cancel && cancel->isCancelled()) {
        results.append(makeFinding(cidr, "SCAN", "Analyse de plage annulée",
                                   "Info", "CANCELLED",
                                   "L'analyse de la plage a été interrompue."));
    }
    return results;
}
