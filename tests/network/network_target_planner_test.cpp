#include "../../engines/network/NetworkTargetPlanner.h"

#include <QCoreApplication>
#include <QDebug>

namespace {
int failures = 0;
void check(bool condition, const char *message) {
    if (!condition) { qCritical() << "FAIL:" << message; ++failures; }
    else qInfo() << "PASS:" << message;
}
}

int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    QString error;
    auto allowAll = [](const QHostAddress &, QString *) { return true; };

    const auto v4 = NetworkTargetPlanner::plan(QStringLiteral("192.0.2.0/30"), allowAll, 256, &error);
    check(v4.size() == 2 && v4.first().toString() == QStringLiteral("192.0.2.1")
          && v4.last().toString() == QStringLiteral("192.0.2.2"), "IPv4 /30 excludes network and broadcast");

    const auto v6 = NetworkTargetPlanner::plan(QStringLiteral("2001:db8::/126"), allowAll, 256, &error);
    check(v6.size() == 4 && v6.first().toString() == QStringLiteral("2001:db8::")
          && v6.last().toString() == QStringLiteral("2001:db8::3"), "IPv6 /126 expansion");

    const auto tooWide = NetworkTargetPlanner::plan(QStringLiteral("10.0.0.0/8"), allowAll, 256, &error);
    check(tooWide.isEmpty() && !error.isEmpty(), "large IPv4 range rejected");

    const auto edgeHost = NetworkTargetPlanner::plan(QStringLiteral("255.255.255.255/32"), allowAll, 1, &error);
    check(edgeHost.size() == 1 && edgeHost.first().toString() == QStringLiteral("255.255.255.255"),
          "IPv4 maximum address /32 does not overflow");

    const auto broadV6 = NetworkTargetPlanner::plan(QStringLiteral("2001:db8::/64"), allowAll, 256, &error);
    check(broadV6.isEmpty() && !error.isEmpty(), "large IPv6 range rejected");

    const auto noAuth = NetworkTargetPlanner::plan(QStringLiteral("192.0.2.0/30"), {}, 256, &error);
    check(noAuth.isEmpty(), "missing authorization callback rejected");

    int calls = 0;
    auto denySecond = [&calls](const QHostAddress &, QString *reason) {
        ++calls;
        if (calls == 2) { if (reason) *reason = QStringLiteral("asset hors périmètre"); return false; }
        return true;
    };
    const auto partial = NetworkTargetPlanner::plan(QStringLiteral("192.0.2.0/29"), denySecond, 256, &error);
    check(partial.isEmpty() && calls == 2 && error.contains(QStringLiteral("hors périmètre")),
          "range denied atomically when one target is unauthorized");

    const auto badLimit = NetworkTargetPlanner::plan(QStringLiteral("192.0.2.1/32"), allowAll, 257, &error);
    check(badLimit.isEmpty(), "host limit cannot exceed hard cap");

    qInfo() << (failures == 0 ? "All planner tests passed" : "Planner test failures:") << failures;
    return failures == 0 ? 0 : 1;
}
