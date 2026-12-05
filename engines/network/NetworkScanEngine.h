#pragma once
#include "../../core/CancellationToken.h"
#include "../../core/Finding.h"
#include <QHostAddress>
#include <QList>

class NetworkScanEngine final {
public:
    QList<Finding> scan(const QHostAddress &host, const QList<int> &tcpPorts,
                        const QList<int> &udpPorts, int timeoutMs, int delayMs,
                        const CancellationTokenPtr &cancel = {},
                        const ScopeGuard &scopeGuard = {}) const;
private:
    static QString serviceName(int port);
    static QString tlsProtocolName(int protocol);
};
