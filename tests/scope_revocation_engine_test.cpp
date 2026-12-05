#include "../engines/network/NetworkScanEngine.h"
#include <QCoreApplication>
#include <QDebug>

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    auto token = std::make_shared<CancellationToken>();
    int checks = 0;
    ScopeGuard guard = [&checks](QString *reason) {
        ++checks;
        if (checks == 1) return true;
        if (reason) *reason = QStringLiteral("Autorisation retirée pendant le scan (test).");
        return false;
    };
    const auto findings = NetworkScanEngine().scan(QHostAddress(QStringLiteral("192.0.2.1")),
        {65000, 65001}, {}, 50, 0, token, guard);
    bool revoked = false;
    for (const auto &finding : findings) if (finding.state == QStringLiteral("SCOPE_REVOKED")) revoked = true;
    if (!revoked || !token->isCancelled() || checks != 2) {
        qCritical() << "Échec: la révocation n'a pas interrompu les sondes" << checks << revoked;
        return 1;
    }
    qInfo() << "OK: la révocation du périmètre interrompt les sondes suivantes.";
    return 0;
}
