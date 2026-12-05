#include "ScopedTaskGateway.h"

#include <utility>
#include <QUrl>

namespace Argus {

ScopedTaskGateway::ScopedTaskGateway(TaskScheduler &scheduler,
                                     const ProjectAssetRepository &projects)
    : m_scheduler(scheduler), m_projects(projects) {}

bool ScopedTaskGateway::initialize(QString *error)
{
    if (error) error->clear();
    if (!m_projects.initialize(error)) return false;
    return m_scheduler.initialize(error);
}

bool ScopedTaskGateway::validateTargetSyntax(const QString &target, QString *error) const
{
    if (error) error->clear();
    const QString value = target.trimmed();
    if (value.isEmpty() || value.contains(QChar::Null) || value.contains(QChar('\n')) ||
        value.contains(QChar('\r')) || value.contains(QChar('\t')) || value.contains(QChar(' '))) {
        if (error) *error = QStringLiteral("Cible vide ou contenant des caractères interdits.");
        return false;
    }
    if (!value.contains(QStringLiteral("://"))) return true; // IP, hostname or CIDR handled by scope repository.
    const QUrl url(value, QUrl::StrictMode);
    const QString scheme = url.scheme().toLower();
    if (!url.isValid() || (scheme != QStringLiteral("http") && scheme != QStringLiteral("https")) ||
        url.host().isEmpty() || !url.userInfo().isEmpty() || !url.fragment().isEmpty()) {
        if (error) *error = QStringLiteral("URL cible invalide : seuls HTTP/HTTPS sans identifiants ni fragment sont acceptés.");
        return false;
    }
    return true;
}

bool ScopedTaskGateway::authorize(const QString &projectId, const QString &target,
                                  QString *error) const
{
    if (error) error->clear();
    if (projectId.trimmed().isEmpty() || target.trimmed().isEmpty()) {
        if (error) *error = QStringLiteral("Un projet et une cible sont obligatoires.");
        return false;
    }
    if (!validateTargetSyntax(target, error)) return false;

    QString repositoryError;
    const auto projects = m_projects.projects(10000, &repositoryError);
    if (!repositoryError.isEmpty()) {
        if (error) *error = repositoryError;
        return false;
    }
    bool activeProject = false;
    for (const Project &project : projects) {
        if (project.id == projectId && project.status.compare(QStringLiteral("ACTIVE"), Qt::CaseInsensitive) == 0) {
            activeProject = true;
            break;
        }
    }
    if (!activeProject) {
        if (error) *error = QStringLiteral("Projet absent ou inactif : tâche refusée.");
        return false;
    }

    QString reason;
    const ScopeDecision decision = m_projects.authorizeTarget(projectId, target, &reason, &repositoryError);
    if (decision != ScopeDecision::Allowed) {
        if (error) {
            *error = !repositoryError.isEmpty() ? repositoryError
                : (reason.isEmpty() ? QStringLiteral("Cible non explicitement autorisée : tâche refusée.") : reason);
        }
        return false;
    }
    return true;
}

bool ScopedTaskGateway::registerHandler(const QString &type, TaskScheduler::TaskHandler handler,
                                        QString *error)
{
    if (!handler) {
        if (error) *error = QStringLiteral("Gestionnaire de tâche vide.");
        return false;
    }
    return m_scheduler.registerHandler(type,
        [this, handler = std::move(handler)](const TaskRecord &task,
                const CancellationTokenPtr &token, const TaskScheduler::ProgressCallback &progress) {
            const QString projectId = task.payload.value(QStringLiteral("projectId")).toString();
            const QString target = task.payload.value(QStringLiteral("target")).toString();
            QString scopeError;
            if (!authorize(projectId, target, &scopeError)) {
                return TaskExecutionResult{false, QStringLiteral("Refusée par le contrôle de périmètre"), scopeError};
            }
            if (token && token->isCancelled())
                return TaskExecutionResult{false, QStringLiteral("Tâche annulée"), QStringLiteral("Annulation demandée")};
            return handler(task, token, progress);
        }, error);
}

bool ScopedTaskGateway::authorizeRedirect(const QString &projectId, const QString &destination,
                                          QString *error) const
{
    // Redirects are never implicitly trusted: the final URL must independently
    // match an active project's explicit scope entry.
    return authorize(projectId, destination, error);
}

QString ScopedTaskGateway::submit(const QString &type, const QString &projectId,
                                  const QString &target, QJsonObject parameters,
                                  int priority, QString *error)
{
    if (!authorize(projectId, target, error)) return {};
    parameters.insert(QStringLiteral("projectId"), projectId);
    parameters.insert(QStringLiteral("target"), target.trimmed());
    return m_scheduler.submit(type, parameters, priority, error);
}

} // namespace Argus
