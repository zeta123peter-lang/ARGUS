#pragma once

#include "../tasks/TaskScheduler.h"
#include "../../database/ProjectAssetRepository.h"

namespace Argus {

// Mandatory boundary between UI/API requests and security-sensitive task handlers.
// Both submission and execution are checked; execution-time checking closes the
// window in which an administrator could revoke scope after a task was queued.
class ScopedTaskGateway final {
public:
    ScopedTaskGateway(TaskScheduler &scheduler, const ProjectAssetRepository &projects);

    bool initialize(QString *error = nullptr);
    bool registerHandler(const QString &type, TaskScheduler::TaskHandler handler,
                         QString *error = nullptr);
    QString submit(const QString &type, const QString &projectId, const QString &target,
                   QJsonObject parameters = {}, int priority = 0, QString *error = nullptr);

    // Re-check a destination immediately before a network request, including every redirect.
    bool authorizeRedirect(const QString &projectId, const QString &destination,
                           QString *error = nullptr) const;

private:
    bool validateTargetSyntax(const QString &target, QString *error) const;
    bool authorize(const QString &projectId, const QString &target, QString *error) const;

    TaskScheduler &m_scheduler;
    const ProjectAssetRepository &m_projects;
};

} // namespace Argus
