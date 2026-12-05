#pragma once

#include <QHostAddress>
#include <QList>
#include <QString>
#include <functional>

// Expands a deliberately small CIDR scope into individual targets. Every
// resulting address must pass the caller's project-scope authorization check.
class NetworkTargetPlanner final {
public:
    using AuthorizeTarget = std::function<bool(const QHostAddress &, QString *)>;

    // maxHosts is hard-capped at 256 to prevent accidental broad scans.
    // IPv4 networks omit network/broadcast addresses for prefixes <= /30.
    // IPv6 expansion is limited to /120 or narrower prefixes.
    static QList<QHostAddress> plan(const QString &cidr,
                                    const AuthorizeTarget &authorize,
                                    int maxHosts = 256,
                                    QString *error = nullptr);
};
