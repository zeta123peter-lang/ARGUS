#include "WebInputScanner.h"
#include <QEventLoop>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QTimer>
#include <QUrlQuery>

namespace {
struct Response { int status = 0; QByteArray body; QByteArray contentType; bool timedOut = false; bool oversized = false; };
Response getBounded(QNetworkAccessManager &manager, const QUrl &url, int timeout, int limit,
                    const CancellationTokenPtr &cancel) {
    Response out;
    QNetworkRequest request(url);
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    request.setRawHeader("User-Agent", "ARGUS-Professional/5.32.0");
    request.setRawHeader("Accept", "text/html,application/xhtml+xml,text/plain,application/json;q=0.8,*/*;q=0.5");
    request.setRawHeader("Connection", "close");
    QNetworkReply *reply = manager.get(request);
    QEventLoop loop; QTimer timer; timer.setSingleShot(true); QTimer poll; poll.setInterval(40);
    QObject::connect(reply, &QNetworkReply::readyRead, &loop, [&] {
        out.body += reply->read(qMax(1, limit + 1 - out.body.size()));
        if (out.body.size() > limit) { out.oversized = true; reply->abort(); loop.quit(); }
    });
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    QObject::connect(&timer, &QTimer::timeout, &loop, [&] { out.timedOut = true; reply->abort(); loop.quit(); });
    QObject::connect(&poll, &QTimer::timeout, &loop, [&] { if (cancel && cancel->isCancelled()) { reply->abort(); loop.quit(); } });
    timer.start(timeout); poll.start(); loop.exec(); timer.stop(); poll.stop();
    if (!out.oversized) out.body += reply->read(qMax(1, limit + 1 - out.body.size()));
    out.status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    out.contentType = reply->rawHeader("Content-Type").toLower();
    reply->deleteLater();
    return out;
}
bool sqlErrorSignature(const QByteArray &body) {
    const QString text = QString::fromUtf8(body).toLower();
    static const QStringList signatures = {
        QStringLiteral("sql syntax"), QStringLiteral("mysql_fetch"), QStringLiteral("mysqli_") ,
        QStringLiteral("sqlite error"), QStringLiteral("sqlite_exception"),
        QStringLiteral("postgresql error"), QStringLiteral("pg_query()"),
        QStringLiteral("ora-00933"), QStringLiteral("ora-01756"),
        QStringLiteral("odbc sql"), QStringLiteral("unclosed quotation mark after the character string")
    };
    for (const QString &s : signatures) if (text.contains(s)) return true;
    return false;
}
Finding candidate(const QString &target, const QString &title, const QString &severity,
                  const QString &state, const QString &evidence, const QString &remediation) {
    return makeFinding(target, QStringLiteral("WEB_INPUT"), title, severity, state, evidence, remediation);
}
}

QList<Finding> WebInputScanner::scan(const QUrl &input, const ScopeGuard &scopeGuard,
        const Options &options, const CancellationTokenPtr &cancel) const {
    QList<Finding> findings;
    const QUrl url = input.adjusted(QUrl::NormalizePathSegments);
    if (!url.isValid() || url.host().isEmpty() || (url.scheme() != "http" && url.scheme() != "https") || !url.userInfo().isEmpty()) {
        findings << candidate(input.toString(), QStringLiteral("URL invalide"), QStringLiteral("Info"),
                              QStringLiteral("INVALID_TARGET"), QStringLiteral("URL HTTP/HTTPS requise."), {});
        return findings;
    }
    if (!scopeGuard) {
        findings << candidate(url.host(), QStringLiteral("Contrôle de périmètre absent"), QStringLiteral("High"),
                              QStringLiteral("SCOPE_REQUIRED"), QStringLiteral("Aucune sonde envoyée."), {});
        return findings;
    }
    const int timeout = qBound(300, options.timeoutMs, 10000);
    const int limit = qBound(1024, options.maxBodyBytes, 32768);
    const int maxParams = qBound(1, options.maxParameters, 10);
    QUrlQuery original(url);
    const auto items = original.queryItems(QUrl::FullyDecoded);
    if (items.isEmpty()) return findings;
    QNetworkAccessManager manager;
    QString baselineScopeError;
    if (!scopeGuard(&baselineScopeError)) {
        findings << candidate(url.host(), QStringLiteral("Autorisation refusée avant le contrôle des paramètres"), QStringLiteral("High"),
                              QStringLiteral("SCOPE_DENIED"), baselineScopeError, {});
        return findings;
    }
    const Response baseline = getBounded(manager, url, timeout, limit, cancel);
    baselineScopeError.clear();
    if (!scopeGuard(&baselineScopeError)) {
        findings << candidate(url.host(), QStringLiteral("Autorisation retirée après la réponse de référence"), QStringLiteral("High"),
                              QStringLiteral("SCOPE_REVOKED"), baselineScopeError, {});
        return findings;
    }
    const bool baselineHasSqlError = !baseline.timedOut && !baseline.oversized && sqlErrorSignature(baseline.body);
    int tested = 0;
    for (int i = 0; i < items.size() && tested < maxParams; ++i, ++tested) {
        if (cancel && cancel->isCancelled()) break;
        QString scopeError;
        if (!scopeGuard(&scopeError)) {
            findings << candidate(url.host(), QStringLiteral("Autorisation retirée"), QStringLiteral("High"),
                                  QStringLiteral("SCOPE_REVOKED"), scopeError, {});
            break;
        }
        // A harmless quote perturbation can expose verbose database parser errors.
        QUrl quoteUrl(url); QUrlQuery quoteQuery(url);
        quoteQuery.removeAllQueryItems(items.at(i).first);
        quoteQuery.addQueryItem(items.at(i).first, items.at(i).second + QLatin1Char('\''));
        for (int j = 0; j < items.size(); ++j) if (j != i) quoteQuery.addQueryItem(items.at(j).first, items.at(j).second);
        quoteUrl.setQuery(quoteQuery);
        const Response quote = getBounded(manager, quoteUrl, timeout, limit, cancel);
        scopeError.clear();
        if (!scopeGuard(&scopeError)) {
            findings << candidate(url.host(), QStringLiteral("Autorisation retirée pendant la sonde"), QStringLiteral("High"),
                                  QStringLiteral("SCOPE_REVOKED"), scopeError, {});
            break;
        }
        if (cancel && cancel->isCancelled()) break;
        if (!baselineHasSqlError && !quote.timedOut && !quote.oversized && quote.status >= 200 && quote.status < 500 && sqlErrorSignature(quote.body)) {
            findings << candidate(quoteUrl.toString(QUrl::RemoveQuery), QStringLiteral("Erreur SQL détaillée potentiellement exposée"),
                QStringLiteral("Medium"), QStringLiteral("SQL_ERROR_SIGNATURE"),
                QStringLiteral("Une signature d'erreur SQL est apparue après une perturbation par apostrophe du paramètre '%1' (HTTP %2). Réponse limitée à %3 octets; corps non conservé. Détection indicative, non confirmée.")
                    .arg(items.at(i).first).arg(quote.status).arg(limit),
                QStringLiteral("Désactiver les erreurs détaillées en production, utiliser des requêtes paramétrées et vérifier le paramètre avec un test contrôlé."));
        }

        if (cancel && cancel->isCancelled()) break;
        scopeError.clear();
        if (!scopeGuard(&scopeError)) {
            findings << candidate(url.host(), QStringLiteral("Autorisation retirée avant le test de réflexion"), QStringLiteral("High"),
                                  QStringLiteral("SCOPE_REVOKED"), scopeError, {});
            break;
        }
        const QString marker = QStringLiteral("ARGUSREFLECT%1").arg(QRandomGenerator::global()->generate(), 8, 16, QLatin1Char('0'));
        QUrl reflectUrl(url); QUrlQuery reflectQuery(url);
        reflectQuery.removeAllQueryItems(items.at(i).first);
        reflectQuery.addQueryItem(items.at(i).first, marker);
        for (int j = 0; j < items.size(); ++j) if (j != i) reflectQuery.addQueryItem(items.at(j).first, items.at(j).second);
        reflectUrl.setQuery(reflectQuery);
        const Response reflected = getBounded(manager, reflectUrl, timeout, limit, cancel);
        scopeError.clear();
        if (!scopeGuard(&scopeError)) {
            findings << candidate(url.host(), QStringLiteral("Autorisation retirée après le test de réflexion"), QStringLiteral("High"),
                                  QStringLiteral("SCOPE_REVOKED"), scopeError, {});
            break;
        }
        if (cancel && cancel->isCancelled()) break;
        const bool html = reflected.contentType.contains("text/html") || reflected.contentType.contains("application/xhtml");
        if (!reflected.timedOut && !reflected.oversized && reflected.status >= 200 && reflected.status < 400
            && html && reflected.body.contains(marker.toUtf8())) {
            findings << candidate(reflectUrl.toString(QUrl::RemoveQuery), QStringLiteral("Entrée utilisateur réfléchie dans une réponse HTML"),
                QStringLiteral("Low"), QStringLiteral("REFLECTED_INPUT_HTML"),
                QStringLiteral("Le marqueur inoffensif du paramètre '%1' apparaît sans encodage apparent dans une réponse HTML (HTTP %2). Cela ne prouve pas une XSS; le contexte DOM doit être vérifié manuellement.")
                    .arg(items.at(i).first).arg(reflected.status),
                QStringLiteral("Encoder les données selon leur contexte HTML/attribut/JavaScript et appliquer une politique CSP adaptée."));
        }
    }
    return findings;
}
