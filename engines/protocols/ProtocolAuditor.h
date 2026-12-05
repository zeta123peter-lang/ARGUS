#pragma once
#include "../../core/CancellationToken.h"
#include "../../core/Finding.h"
#include <QHostAddress>
#include <QList>

class ProtocolAuditor final {
public:
    QList<Finding> audit(const QHostAddress &host, const QList<int> &openPorts,
                         int timeoutMs, const CancellationTokenPtr &cancel = {},
                         const ScopeGuard &scopeGuard = {}) const;
    static QString classifySshBanner(const QByteArray &banner);
    static QString classifyServiceBanner(int port, const QByteArray &banner);
    static QString summarizeServiceFingerprint(int port, const QByteArray &banner);
    static QString assessTransportConfiguration(int port);
    static QString classifyHttpServer(const QByteArray &headers);
    static QString classifySmb2Negotiate(const QByteArray &response);
    static QString summarizeSmb2Security(const QByteArray &response);
    static QString classifyRdpX224(const QByteArray &response);
    static QString summarizeRdpSecurity(const QByteArray &response);
    static QString summarizeLdapRootDse(const QByteArray &response);
    static QString validateSmb2Frame(const QByteArray &response);
    static QString validateRdpFrame(const QByteArray &response);
    static QString validateLdapBerFrame(const QByteArray &response);
    static QString tlsServiceName(int port);
    static Finding probeTlsEndpoint(const QHostAddress &host, quint16 port, int timeoutMs);
    static Finding probeSmb2Endpoint(const QHostAddress &host, quint16 port, int timeoutMs);
    static Finding probeRdpEndpoint(const QHostAddress &host, quint16 port, int timeoutMs);
private:
    static Finding auditReadOnlyProbe(const QHostAddress &host, int port, int timeoutMs,
                                      const CancellationTokenPtr &cancel);
};
