#include "AuditTaskService.h"
#include <argus/integration/LegacyFindingAdapter.h>
#include <argus/persistence/UnifiedFindingRepository.h>
#include <argus/evidence/EvidenceArtifactStore.h>
#include <argus/correlation/FindingCorrelation.h>
#include <map>
#include <utility>
#include <QByteArray>
#include <string>
#include "../NetworkAuditOrchestrator.h"
#include "../../engines/web/WebAuditEngine.h"
#include "../../engines/api/OpenApiAuditEngine.h"
#include <QJsonArray>
#include <QJsonDocument>
#include <QHostAddress>
#include <QUrl>
#include <QSet>

namespace Argus {
const QString AuditTaskService::NetworkAudit = QStringLiteral("audit.network.v1");
const QString AuditTaskService::WebAudit = QStringLiteral("audit.web.v1");
const QString AuditTaskService::OpenApiAudit = QStringLiteral("audit.openapi.v1");

namespace {
bool validPorts(const QList<int> &ports, QString *error, const QString &kind)
{
    if (ports.size() > 256) { if (error) *error = kind + QStringLiteral(" : 256 ports maximum."); return false; }
    QSet<int> seen;
    for (int port : ports) {
        if (port < 1 || port > 65535) { if (error) *error = kind + QStringLiteral(" : port hors plage (1–65535)."); return false; }
        if (seen.contains(port)) { if (error) *error = kind + QStringLiteral(" : port dupliqué."); return false; }
        seen.insert(port);
    }
    return true;
}
bool validTimeout(int timeout, int minimum, int maximum, QString *error)
{
    if (timeout < minimum || timeout > maximum) {
        if (error) *error = QStringLiteral("Timeout hors limites (%1–%2 ms).").arg(minimum).arg(maximum);
        return false;
    }
    return true;
}
bool validAuditUrl(const QUrl &url, QString *error)
{
    const auto scheme = url.scheme().toLower();
    if (!url.isValid() || url.host().isEmpty() || (scheme != QStringLiteral("http") && scheme != QStringLiteral("https"))
        || !url.userInfo().isEmpty() || !url.fragment().isEmpty() || url.port(-1) == 0 || url.port(-1) > 65535) {
        if (error) *error = QStringLiteral("URL invalide : HTTP/HTTPS requis, hôte obligatoire, sans identifiants ni fragment.");
        return false;
    }
    return true;
}
QJsonArray encodeFindings(const QList<Finding> &findings)
{
    QJsonArray array;
    for (const Finding &f : findings) {
        QJsonObject o;
        o.insert("timestamp", f.timestamp); o.insert("target", f.target);
        o.insert("category", f.category); o.insert("title", f.title);
        o.insert("severity", f.severity); o.insert("state", f.state);
        o.insert("evidence", f.evidence); o.insert("remediation", f.remediation);
        array.append(o);
    }
    return array;
}
std::string utf8(const QString &value)
{
    const QByteArray bytes = value.toUtf8();
    return std::string(bytes.constData(), static_cast<std::size_t>(bytes.size()));
}

bool persistUnifiedFindings(const QString &databasePath, const QList<Finding> &findings,
                            const std::string &sourceModule, QString *error)
{
    argus::persistence::UnifiedFindingRepository repository(utf8(databasePath));
    const auto initialized = repository.initialize();
    if (!initialized) {
        if (error) *error = QStringLiteral("Initialisation du stockage unifié impossible : %1")
                                .arg(QString::fromUtf8(initialized.error.c_str()));
        return false;
    }

    argus::evidence::EvidenceArtifactStore evidenceStore(utf8(databasePath) + ".evidence");
    argus::correlation::FindingCorrelation correlation;
    std::vector<argus::core::Finding> normalizedFindings;
    std::map<std::string, std::vector<std::pair<std::string, std::string>>> observations;
    normalizedFindings.reserve(static_cast<std::size_t>(findings.size()));

    for (const Finding &finding : findings) {
        argus::integration::LegacyFindingRecord legacy{
            utf8(finding.timestamp), utf8(finding.target), utf8(finding.category),
            utf8(finding.title), utf8(finding.severity), utf8(finding.state),
            utf8(finding.evidence), utf8(finding.remediation)
        };
        const auto adapted = argus::integration::adaptLegacyFinding(legacy, sourceModule);
        if (!adapted.normalized.accepted) {
            if (error) *error = QStringLiteral("Un constat a été refusé par le contrat central : %1")
                                    .arg(QString::fromUtf8(finding.title.toUtf8()));
            return false;
        }
        auto normalized = adapted.normalized.finding;
        const auto key = argus::correlation::FindingCorrelation::correlationKey(normalized);
        if (!normalized.evidence.empty()) {
            const auto &summary = normalized.evidence.front().summary;
            if (!summary.empty()) observations[key].emplace_back(sourceModule, summary);
        }
        normalized.evidence.clear();
        normalizedFindings.push_back(std::move(normalized));
    }

    const auto correlated = correlation.correlate(normalizedFindings);
    for (const auto &item : correlated.findings) {
        auto normalized = item.finding;
        normalized.sourceModule = "multi-scanner";
        for (const auto &module : item.sourceModules)
            normalized.references.push_back("urn:argus:scanner-source:" + module);
        const auto saved = repository.save(normalized);
        if (!saved) {
            if (error) *error = QStringLiteral("Échec de persistance du constat '%1' : %2")
                                    .arg(QString::fromUtf8(normalized.title.c_str()),
                                         QString::fromUtf8(saved.error.c_str()));
            return false;
        }

        const auto key = argus::correlation::FindingCorrelation::correlationKey(item.finding);
        const auto evidenceIt = observations.find(key);
        if (evidenceIt != observations.end()) {
            for (const auto &observation : evidenceIt->second) {
                const auto artifact = evidenceStore.captureText(repository, normalized.id,
                    observation.second, observation.first + "-observation",
                    "Observation textuelle capturée par le scanner " + observation.first);
                if (!artifact) {
                    if (error) *error = QStringLiteral("Constat enregistré, mais archivage de sa preuve impossible : %1")
                                            .arg(QString::fromUtf8(artifact.error.c_str()));
                    return false;
                }
            }
        }
    }
    return true;
}

TaskExecutionResult resultFor(const QList<Finding> &findings, const CancellationTokenPtr &token,
                              const QString &databasePath, const std::string &sourceModule)
{
    QString persistenceError;
    if (!persistUnifiedFindings(databasePath, findings, sourceModule, &persistenceError))
        return {false, QStringLiteral("Résultats produits mais stockage central incomplet"), persistenceError};

    const QByteArray json = QJsonDocument(encodeFindings(findings)).toJson(QJsonDocument::Compact);
    const QString summary = token && token->isCancelled()
        ? QStringLiteral("Annulée — %1 constat(s) partiel(s) conservé(s) dans SQLite").arg(findings.size())
        : QStringLiteral("Audit terminé — %1 constat(s) enregistrés dans SQLite").arg(findings.size());
    return {true, summary, {}, QString::fromUtf8(json)};
}
ScopeGuard makeLiveScope(const QString &databasePath, const QString &projectId, const QString &target)
{
    return [databasePath, projectId, target](QString *reason) {
        ProjectAssetRepository repo(databasePath);
        QString error;
        if (!repo.initialize(&error)) { if (reason) *reason = error; return false; }
        bool active = false;
        for (const Project &p : repo.projects(10000, &error))
            if (p.id == projectId && p.status.compare(QStringLiteral("ACTIVE"), Qt::CaseInsensitive) == 0) { active = true; break; }
        if (!error.isEmpty() || !active) {
            if (reason) *reason = error.isEmpty() ? QStringLiteral("Projet inactif ou supprimé.") : error;
            return false;
        }
        QString detail;
        const auto decision = repo.authorizeTarget(projectId, target, &detail, &error);
        if (decision != ScopeDecision::Allowed || !error.isEmpty()) {
            if (reason) *reason = !error.isEmpty() ? error : (detail.isEmpty() ? QStringLiteral("Autorisation retirée.") : detail);
            return false;
        }
        return true;
    };
}
}

AuditTaskService::AuditTaskService(QString databasePath, int maxConcurrentTasks)
    : m_projects(databasePath), m_scheduler(std::move(databasePath), maxConcurrentTasks),
      m_gateway(m_scheduler, m_projects) {}

bool AuditTaskService::initialize(QString *error)
{
    if (!registerHandlers(error)) return false;
    return m_gateway.initialize(error);
}

bool AuditTaskService::registerHandlers(QString *error)
{
    const QString db = m_projects.path();
    if (!m_gateway.registerHandler(NetworkAudit,
        [db](const TaskRecord &task, const CancellationTokenPtr &token, const TaskScheduler::ProgressCallback &progress) {
            if (token->isCancelled()) return TaskExecutionResult{false, QStringLiteral("Annulée"), {}};
            progress(5, QStringLiteral("Validation de la cible réseau"));
            const QString target = task.payload.value("target").toString();
            QHostAddress ip(target);
            if (ip.isNull()) return TaskExecutionResult{false, QStringLiteral("IP invalide"), QStringLiteral("La cible doit être une adresse IP unique.")};
            const auto tcpJson = task.payload.value("tcpPorts").toArray();
            const auto udpJson = task.payload.value("udpPorts").toArray();
            QList<int> tcp, udp;
            for (const auto &v : tcpJson) tcp.append(v.toInt());
            for (const auto &v : udpJson) udp.append(v.toInt());
            const auto scope = makeLiveScope(db, task.payload.value("projectId").toString(), target);
            progress(10, QStringLiteral("Audit réseau et protocoles"));
            NetworkAuditOrchestrator engine;
            const auto findings = engine.scanTarget(ip, tcp, udp,
                task.payload.value("timeoutMs").toInt(1200), task.payload.value("delayMs").toInt(40), token, scope);
            progress(95, QStringLiteral("Enregistrement des constats"));
            return resultFor(findings, token, db, "network-audit");
        }, error)) return false;

    if (!m_gateway.registerHandler(WebAudit,
        [db](const TaskRecord &task, const CancellationTokenPtr &token, const TaskScheduler::ProgressCallback &progress) {
            const QUrl url(task.payload.value("url").toString(), QUrl::StrictMode);
            const QString project = task.payload.value("projectId").toString();
            const QString host = url.host();
            if (!url.isValid() || host.isEmpty() || (url.scheme() != "http" && url.scheme() != "https") || !url.userInfo().isEmpty())
                return TaskExecutionResult{false, QStringLiteral("URL invalide"), QStringLiteral("URL HTTP/HTTPS invalide.")};
            progress(10, QStringLiteral("Audit HTTP non destructif"));
            WebAuditEngine engine; WebAuditEngine::Options options;
            options.timeoutMs = task.payload.value("timeoutMs").toInt(5000);
            const auto findings = engine.audit(url, makeLiveScope(db, project, host), options, token);
            progress(95, QStringLiteral("Enregistrement des constats Web"));
            return resultFor(findings, token, db, "web-audit");
        }, error)) return false;

    return m_gateway.registerHandler(OpenApiAudit,
        [db](const TaskRecord &task, const CancellationTokenPtr &token, const TaskScheduler::ProgressCallback &progress) {
            const QUrl url(task.payload.value("url").toString(), QUrl::StrictMode);
            const QString project = task.payload.value("projectId").toString();
            const QString host = url.host();
            if (!url.isValid() || host.isEmpty() || (url.scheme() != "http" && url.scheme() != "https") || !url.userInfo().isEmpty())
                return TaskExecutionResult{false, QStringLiteral("URL invalide"), QStringLiteral("URL OpenAPI HTTP/HTTPS invalide.")};
            progress(10, QStringLiteral("Lecture de la spécification OpenAPI JSON"));
            OpenApiAuditEngine engine; OpenApiAuditEngine::Options options;
            options.timeoutMs = task.payload.value("timeoutMs").toInt(6000);
            const auto findings = engine.audit(url, makeLiveScope(db, project, host), options, token);
            progress(95, QStringLiteral("Enregistrement des constats OpenAPI"));
            return resultFor(findings, token, db, "openapi-audit");
        }, error);
}

QString AuditTaskService::submitNetwork(const QString &projectId, const QString &ip,
        const QList<int> &tcpPorts, const QList<int> &udpPorts, int timeoutMs, int delayMs, QString *error)
{
    if (!validPorts(tcpPorts, error, QStringLiteral("TCP")) ||
        !validPorts(udpPorts, error, QStringLiteral("UDP")) ||
        !validTimeout(timeoutMs, 100, 10000, error) || delayMs < 0 || delayMs > 2000) {
        if (error && error->isEmpty()) *error = QStringLiteral("Délai entre sondes hors limites (0–2000 ms).");
        return {};
    }
    QJsonArray tcp, udp;
    for (int p : tcpPorts) tcp.append(p);
    for (int p : udpPorts) udp.append(p);
    QJsonObject payload{{"tcpPorts", tcp}, {"udpPorts", udp}, {"timeoutMs", timeoutMs}, {"delayMs", delayMs}};
    return m_gateway.submit(NetworkAudit, projectId, ip, payload, 0, error);
}
QString AuditTaskService::submitWeb(const QString &projectId, const QUrl &url, int timeoutMs, QString *error)
{
    if (!validAuditUrl(url, error) || !validTimeout(timeoutMs, 100, 30000, error)) return {};
    return m_gateway.submit(WebAudit, projectId, url.host(), QJsonObject{{"url", url.toString()}, {"timeoutMs", timeoutMs}}, 0, error);
}
QString AuditTaskService::submitOpenApi(const QString &projectId, const QUrl &url, int timeoutMs, QString *error)
{
    if (!validAuditUrl(url, error) || !validTimeout(timeoutMs, 100, 30000, error)) return {};
    return m_gateway.submit(OpenApiAudit, projectId, url.host(), QJsonObject{{"url", url.toString()}, {"timeoutMs", timeoutMs}}, 0, error);
}
bool AuditTaskService::cancel(const QString &taskId, QString *error) { return m_scheduler.cancel(taskId, error); }
} // namespace Argus
