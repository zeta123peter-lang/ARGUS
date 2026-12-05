#include "NetworkScanWorker.h"
#include "../NetworkAuditOrchestrator.h"
NetworkScanWorker::NetworkScanWorker(QHostAddress target, QList<int> tcp, QList<int> udp, int timeout, int delay, CancellationTokenPtr token, ScopeGuard scopeGuard, QObject *parent)
    : QThread(parent), m_target(std::move(target)), m_tcp(std::move(tcp)), m_udp(std::move(udp)), m_timeout(timeout), m_delay(delay), m_token(std::move(token)), m_scopeGuard(std::move(scopeGuard)) {}
void NetworkScanWorker::run() {
    const auto result = NetworkAuditOrchestrator().scanTarget(m_target,m_tcp,m_udp,m_timeout,m_delay,m_token,m_scopeGuard);
    emit findingsReady(result);
    const bool cancelled = m_token && m_token->isCancelled();
    emit scanFinished(cancelled, cancelled ? QStringLiteral("Analyse annulée") : QStringLiteral("Analyse terminée"));
}
