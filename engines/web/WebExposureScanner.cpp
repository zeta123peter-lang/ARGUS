#include "WebExposureScanner.h"
#include <QEventLoop>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QRegularExpression>
#include <QTimer>

namespace {
struct Probe { const char *path; const char *title; const char *state; const char *remediation; };
const Probe probes[] = {
    {"/.git/HEAD", "Dépôt Git exposé", "GIT_METADATA_EXPOSED", "Retirer les métadonnées .git de la racine Web et bloquer leur accès côté serveur."},
    {"/.env", "Fichier d'environnement exposé", "ENV_FILE_EXPOSED", "Bloquer l'accès Web aux fichiers .env et renouveler les secrets potentiellement exposés."},
    {"/config.php.bak", "Sauvegarde de configuration exposée", "CONFIG_BACKUP_EXPOSED", "Retirer les sauvegardes de la racine Web et stocker les configurations hors du document root."},
    {"/backup.zip", "Archive de sauvegarde exposée", "BACKUP_ARCHIVE_EXPOSED", "Déplacer les sauvegardes vers un stockage privé et appliquer un contrôle d'accès."},
    {"/swagger.json", "Spécification Swagger publiquement accessible", "API_SPEC_EXPOSED", "Vérifier que la publication de la spécification est intentionnelle et ne révèle pas de routes internes."},
    {"/openapi.json", "Spécification OpenAPI publiquement accessible", "API_SPEC_EXPOSED", "Vérifier que la publication de la spécification est intentionnelle et ne révèle pas de routes internes."},
    {"/server-status", "Page de statut serveur accessible", "SERVER_STATUS_EXPOSED", "Restreindre la page de statut aux administrateurs ou à un réseau de supervision."}
};
bool signatureMatches(const QString &path, const QByteArray &body) {
    if (path == QStringLiteral("/.git/HEAD")) return body.trimmed().startsWith("ref: refs/");
    if (path == QStringLiteral("/.env")) return QRegularExpression("(?m)^[A-Z][A-Z0-9_]{1,63}=").match(QString::fromUtf8(body)).hasMatch();
    if (path == QStringLiteral("/config.php.bak")) return body.contains("<?php") || body.contains("DB_PASSWORD") || body.contains("database_password");
    if (path == QStringLiteral("/backup.zip")) return body.startsWith(QByteArray::fromHex("504b0304"));
    if (path == QStringLiteral("/swagger.json") || path == QStringLiteral("/openapi.json")) {
        const QByteArray lower = body.toLower(); return lower.contains("\"openapi\"") || lower.contains("\"swagger\"");
    }
    if (path == QStringLiteral("/server-status")) return body.contains("Apache Server Status") || body.contains("Total accesses:");
    return false;
}
}

QList<Finding> WebExposureScanner::scan(const QUrl &baseUrl, const ScopeGuard &scopeGuard,
        const Options &options, const CancellationTokenPtr &cancel) const {
    QList<Finding> findings;
    if (!scopeGuard) { findings << makeFinding(baseUrl.host(), "WEB", "Contrôle de périmètre absent", "High", "SCOPE_REQUIRED", "Aucune requête d'exposition n'a été envoyée."); return findings; }
    const int timeout = qBound(300, options.timeoutMs, 10000);
    const int maxBytes = qBound(512, options.maxBodyBytes, 32768);
    QNetworkAccessManager manager;
    for (const Probe &probe : probes) {
        if (cancel && cancel->isCancelled()) break;
        QString reason;
        if (!scopeGuard(&reason)) { findings << makeFinding(baseUrl.host(), "SCOPE", "Autorisation révoquée", "High", "SCOPE_REVOKED", reason); break; }
        const QString path = QString::fromLatin1(probe.path);
        QUrl url(baseUrl);
        url.setQuery(QString());
        url.setFragment(QString());
        url.setPath(path);
        QNetworkRequest request(url);
        request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
        request.setRawHeader("User-Agent", "ARGUS-Professional/5.31.0");
        request.setRawHeader("Accept", "application/json,text/plain,*/*");
        QNetworkReply *reply = manager.get(request);
        QByteArray body;
        QEventLoop loop; QTimer timer; timer.setSingleShot(true); QTimer cancelPoll; cancelPoll.setInterval(40);
        bool timedOut = false, oversized = false;
        QObject::connect(reply, &QNetworkReply::readyRead, &loop, [&] {
            body += reply->read(qMax(1, maxBytes + 1 - body.size()));
            if (body.size() > maxBytes) { oversized = true; reply->abort(); loop.quit(); }
        });
        QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
        QObject::connect(&timer, &QTimer::timeout, &loop, [&] { timedOut = true; reply->abort(); loop.quit(); });
        QObject::connect(&cancelPoll, &QTimer::timeout, &loop, [&] { if (cancel && cancel->isCancelled()) { reply->abort(); loop.quit(); } });
        timer.start(timeout); cancelPoll.start(); loop.exec(); timer.stop(); cancelPoll.stop();
        body += reply->read(qMax(1, maxBytes + 1 - body.size()));
        const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        reply->deleteLater();
        reason.clear();
        if (!scopeGuard(&reason)) { findings << makeFinding(baseUrl.host(), "SCOPE", "Autorisation retirée pendant le contrôle", "High", "SCOPE_REVOKED", reason); break; }
        if (cancel && cancel->isCancelled()) break;
        if (timedOut || oversized || status == 0) continue;
        if (status >= 200 && status < 300 && signatureMatches(path, body)) {
            findings << makeFinding(url.toString(), "WEB_EXPOSURE", QString::fromLatin1(probe.title), "High", QString::fromLatin1(probe.state),
                QString("Ressource reconnue sur HTTP %1; corps limité à %2 octets et non conservé.").arg(status).arg(maxBytes), QString::fromLatin1(probe.remediation));
        }
    }
    return findings;
}
