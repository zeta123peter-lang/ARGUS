#include "WebAuditEngine.h"
#include "WebExposureScanner.h"
#include "WebInputScanner.h"
#include "WebResponseAnalyzer.h"
#include <map>

#include <QDateTime>
#include <QEventLoop>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QSslCertificate>
#include <QSslConfiguration>
#include <QTimer>

namespace {
Finding webFinding(const QString &target, const QString &title,
                   const QString &severity, const QString &state,
                   const QString &evidence, const QString &remediation = {})
{
    return makeFinding(target, QStringLiteral("WEB"), title, severity, state,
                       evidence, remediation);
}

bool validWebUrl(const QUrl &url)
{
    return url.isValid() && !url.host().trimmed().isEmpty()
        && (url.scheme().compare(QStringLiteral("http"), Qt::CaseInsensitive) == 0
            || url.scheme().compare(QStringLiteral("https"), Qt::CaseInsensitive) == 0)
        && url.userInfo().isEmpty();
}
}

QList<Finding> WebAuditEngine::audit(const QUrl &inputUrl, const ScopeGuard &scopeGuard,
                                     const Options &options,
                                     const CancellationTokenPtr &cancel) const
{
    QList<Finding> findings;
    const QUrl url = inputUrl.adjusted(QUrl::NormalizePathSegments);
    const QString target = url.toString(QUrl::RemoveUserInfo | QUrl::StripTrailingSlash);
    if (!validWebUrl(url)) {
        findings << webFinding(target, QStringLiteral("URL invalide"), QStringLiteral("Info"),
                               QStringLiteral("INVALID_TARGET"),
                               QStringLiteral("Seules les URL HTTP/HTTPS valides sans identifiants intégrés sont acceptées."));
        return findings;
    }
    if (!scopeGuard) {
        findings << webFinding(url.host(), QStringLiteral("Contrôle de périmètre absent"),
                               QStringLiteral("High"), QStringLiteral("SCOPE_REQUIRED"),
                               QStringLiteral("Aucun contrôle d'autorisation n'a été fourni; aucune requête n'a été envoyée."));
        return findings;
    }
    QString scopeError;
    if (!scopeGuard(&scopeError)) {
        findings << webFinding(url.host(), QStringLiteral("Cible Web hors périmètre"),
                               QStringLiteral("High"), QStringLiteral("SCOPE_DENIED"),
                               scopeError.isEmpty() ? QStringLiteral("Autorisation explicite requise.") : scopeError);
        return findings;
    }
    if (cancel && cancel->isCancelled()) {
        findings << webFinding(target, QStringLiteral("Audit Web annulé"), QStringLiteral("Info"),
                               QStringLiteral("CANCELLED"), QStringLiteral("Annulé avant l'envoi de la requête."));
        return findings;
    }

    QNetworkAccessManager manager;
    QNetworkRequest request(url);
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
                         QNetworkRequest::ManualRedirectPolicy);
    request.setRawHeader("User-Agent", "ARGUS-Professional/5.14.0");
    request.setRawHeader("Accept", "*/*");
    request.setRawHeader("Connection", "close");

    QNetworkReply *reply = manager.head(request);
    QEventLoop loop;
    QTimer timer;
    timer.setSingleShot(true);
    QTimer cancellationPoll;
    cancellationPoll.setInterval(40);
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    bool timedOut = false;
    QObject::connect(&timer, &QTimer::timeout, &loop, [&] {
        timedOut = true;
        reply->abort();
        loop.quit();
    });
    QObject::connect(&cancellationPoll, &QTimer::timeout, &loop, [&] {
        if (cancel && cancel->isCancelled()) { reply->abort(); loop.quit(); }
    });
    timer.start(qBound(250, options.timeoutMs, 30000));
    cancellationPoll.start();
    loop.exec();
    timer.stop();
    cancellationPoll.stop();

    // Never report data obtained after authorization was revoked.
    scopeError.clear();
    if (!scopeGuard(&scopeError)) {
        findings << webFinding(url.host(), QStringLiteral("Autorisation retirée pendant l'audit"),
                               QStringLiteral("High"), QStringLiteral("SCOPE_REVOKED"),
                               scopeError.isEmpty() ? QStringLiteral("Les résultats de la requête sont ignorés.") : scopeError);
        reply->deleteLater();
        return findings;
    }
    if (cancel && cancel->isCancelled()) {
        findings << webFinding(target, QStringLiteral("Audit Web annulé"), QStringLiteral("Info"),
                               QStringLiteral("CANCELLED"), QStringLiteral("Annulation demandée; résultats ignorés."));
        reply->deleteLater();
        return findings;
    }
    const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    if (timedOut || (status == 0 && reply->error() != QNetworkReply::NoError)) {
        const QString reason = reply->errorString();
        findings << webFinding(target, QStringLiteral("Requête HTTP HEAD"), QStringLiteral("Info"),
                               QStringLiteral("REQUEST_ERROR"), reason,
                               QStringLiteral("Vérifier la disponibilité et la configuration du service."));
        reply->deleteLater();
        return findings;
    }

    findings << webFinding(target, QStringLiteral("Réponse HTTP"), QStringLiteral("Info"),
                           QStringLiteral("HTTP_RESPONSE"),
                           QStringLiteral("Méthode HEAD; statut HTTP %1; redirections non suivies.").arg(status));

    if (reply->attribute(QNetworkRequest::RedirectionTargetAttribute).isValid()) {
        findings << webFinding(target, QStringLiteral("Redirection HTTP"), QStringLiteral("Info"),
                               QStringLiteral("REDIRECT_NOT_FOLLOWED"),
                               QStringLiteral("Le serveur propose une redirection vers %1; ARGUS ne la suit pas automatiquement.")
                                   .arg(reply->attribute(QNetworkRequest::RedirectionTargetAttribute).toUrl().toString()),
                               QStringLiteral("Vérifier manuellement la destination et l'ajouter explicitement au périmètre si nécessaire."));
    }

    if (options.inspectSecurityHeaders) {
        argus::web::WebResponseAnalyzer::Headers headers;
        for (const QByteArray &name : reply->rawHeaderList())
            headers[name.toStdString()] = reply->rawHeader(name).toStdString();
        const auto headerFindings = argus::web::WebResponseAnalyzer::analyze(
            headers, url.scheme().compare(QStringLiteral("https"), Qt::CaseInsensitive) == 0);
        for (const auto &item : headerFindings) {
            findings << webFinding(target, QString::fromStdString(item.code),
                QString::fromStdString(item.severity), QString::fromStdString(item.code),
                QString::fromStdString(item.evidence), QString::fromStdString(item.remediation));
        }
    }

    if (options.inspectCertificate && url.scheme() == QStringLiteral("https")) {
        const QSslConfiguration ssl = reply->sslConfiguration();
        const QSslCertificate cert = ssl.peerCertificate();
        if (cert.isNull()) {
            findings << webFinding(target, QStringLiteral("Certificat TLS non disponible"), QStringLiteral("Medium"),
                                   QStringLiteral("CERTIFICATE_UNAVAILABLE"),
                                   QStringLiteral("Aucun certificat pair exploitable n'a été fourni par la connexion."));
        } else {
            const QDateTime now = QDateTime::currentDateTimeUtc();
            if (cert.expiryDate().toUTC() < now) {
                findings << webFinding(target, QStringLiteral("Certificat TLS expiré"), QStringLiteral("High"),
                                       QStringLiteral("CERTIFICATE_EXPIRED"),
                                       QStringLiteral("Expiration UTC : %1").arg(cert.expiryDate().toUTC().toString(Qt::ISODate)),
                                       QStringLiteral("Renouveler le certificat et vérifier le déploiement sur tous les points d'entrée."));
            } else if (cert.effectiveDate().toUTC() > now) {
                findings << webFinding(target, QStringLiteral("Certificat TLS pas encore valide"), QStringLiteral("High"),
                                       QStringLiteral("CERTIFICATE_NOT_YET_VALID"),
                                       QStringLiteral("Début de validité UTC : %1").arg(cert.effectiveDate().toUTC().toString(Qt::ISODate)));
            } else {
                findings << webFinding(target, QStringLiteral("Certificat TLS observé"), QStringLiteral("Info"),
                                       QStringLiteral("CERTIFICATE_VALIDITY_WINDOW"),
                                       QStringLiteral("Sujet : %1; émetteur : %2; expiration UTC : %3")
                                           .arg(cert.subjectDisplayName(), cert.issuerDisplayName(),
                                                cert.expiryDate().toUTC().toString(Qt::ISODate)));
            }
        }
    }

    reply->deleteLater();
    if (options.inspectInputParameters && !(cancel && cancel->isCancelled())) {
        WebInputScanner::Options inputOptions;
        inputOptions.timeoutMs = qBound(300, options.timeoutMs, 10000);
        const auto inputFindings = WebInputScanner().scan(url, scopeGuard, inputOptions, cancel);
        findings.append(inputFindings);
    }
    if (options.inspectCommonExposurePaths && !(cancel && cancel->isCancelled())) {
        WebExposureScanner::Options exposureOptions;
        exposureOptions.timeoutMs = qBound(300, options.timeoutMs, 10000);
        const auto exposureFindings = WebExposureScanner().scan(url, scopeGuard, exposureOptions, cancel);
        findings.append(exposureFindings);
    }
    return findings;
}
