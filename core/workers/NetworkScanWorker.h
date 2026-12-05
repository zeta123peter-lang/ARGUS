#pragma once
#include "../CancellationToken.h"
#include "../Finding.h"
#include <QHostAddress>
#include <QList>
#include <QThread>
#include <functional>

class NetworkScanWorker final : public QThread {
    Q_OBJECT
public:
    NetworkScanWorker(QHostAddress target, QList<int> tcp, QList<int> udp, int timeoutMs, int delayMs, CancellationTokenPtr token, ScopeGuard scopeGuard = {}, QObject *parent=nullptr);
signals:
    void findingsReady(const QList<Finding> &findings);
    void scanFinished(bool cancelled, const QString &message);
protected:
    void run() override;
private:
    QHostAddress m_target; QList<int> m_tcp, m_udp; int m_timeout, m_delay; CancellationTokenPtr m_token; ScopeGuard m_scopeGuard;
};
