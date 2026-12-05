#pragma once
#include "CancellationToken.h"
#include "Finding.h"
#include "../engines/network/NetworkTargetPlanner.h"
#include <QHostAddress>
#include <QList>

class NetworkAuditOrchestrator final {
public:
    QList<Finding> scanTarget(const QHostAddress &host, const QList<int> &tcpPorts,
                              const QList<int> &udpPorts, int timeoutMs, int delayMs,
                              const CancellationTokenPtr &cancel = {},
                              const ScopeGuard &scopeGuard = {}) const;

    QList<Finding> scanSubnet(const QString &cidr, const QList<int> &tcpPorts,
                              const QList<int> &udpPorts, int timeoutMs, int delayMs,
                              const NetworkTargetPlanner::AuthorizeTarget &authorize,
                              int maxHosts = 256,
                              const CancellationTokenPtr &cancel = {}) const;
};
