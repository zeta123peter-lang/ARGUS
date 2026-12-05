#pragma once

#include "TaskScheduler.h"
#include <QUrl>
#include <QList>
#include "../../database/ProjectAssetRepository.h"
#include "../scope/ScopedTaskGateway.h"

namespace Argus {

// Single execution boundary for all user-triggered security audits.
// Network, Web and OpenAPI work is submitted only through ScopedTaskGateway.
class AuditTaskService final {
public:
    static const QString NetworkAudit;
    static const QString WebAudit;
    static const QString OpenApiAudit;

    explicit AuditTaskService(QString databasePath, int maxConcurrentTasks = 2);
    bool initialize(QString *error = nullptr);
    QString submitNetwork(const QString &projectId, const QString &ip,
                          const QList<int> &tcpPorts, const QList<int> &udpPorts,
                          int timeoutMs, int delayMs, QString *error = nullptr);
    QString submitWeb(const QString &projectId, const QUrl &url, int timeoutMs = 5000,
                      QString *error = nullptr);
    QString submitOpenApi(const QString &projectId, const QUrl &url, int timeoutMs = 6000,
                          QString *error = nullptr);
    bool cancel(const QString &taskId, QString *error = nullptr);
    TaskScheduler *scheduler() { return &m_scheduler; }

private:
    bool registerHandlers(QString *error);
    ProjectAssetRepository m_projects;
    TaskScheduler m_scheduler;
    ScopedTaskGateway m_gateway;
};

} // namespace Argus
