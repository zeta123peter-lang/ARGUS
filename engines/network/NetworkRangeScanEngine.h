#pragma once

#include "NetworkTargetPlanner.h"
#include "../../core/CancellationToken.h"
#include "../../core/Finding.h"
#include <QList>
#include <QString>
#include <functional>

struct NetworkRangeScanResult {
    QList<QHostAddress> targets;
    QList<Finding> findings;
    QString error;
    bool planned = false;
};

// Sequential CIDR scan coordinator. Every address is authorized before the
// first probe, then authorization is rechecked by the per-target ScopeGuard
// immediately before each probe in NetworkScanEngine.
class NetworkRangeScanEngine final {
public:
    using AuthorizeTarget = NetworkTargetPlanner::AuthorizeTarget;
    using ScopeGuardFactory = std::function<ScopeGuard(const QHostAddress &)>;

    NetworkRangeScanResult scanRange(const QString &cidr,
                                     const AuthorizeTarget &authorize,
                                     const ScopeGuardFactory &scopeGuardFor,
                                     const QList<int> &tcpPorts,
                                     const QList<int> &udpPorts,
                                     int timeoutMs = 1200,
                                     int delayMs = 40,
                                     int maxHosts = 256,
                                     const CancellationTokenPtr &cancel = {}) const;
};
