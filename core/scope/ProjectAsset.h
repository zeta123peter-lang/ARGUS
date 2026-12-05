#pragma once

#include <QDateTime>
#include <QString>

namespace Argus {

struct Project {
    QString id;
    QString name;
    QString description = QStringLiteral("");
    QString owner = QStringLiteral("");
    QString status = QStringLiteral("ACTIVE");
    QDateTime createdAtUtc;
    QDateTime updatedAtUtc;
};

struct Asset {
    QString id;
    QString projectId;
    QString name;
    QString target;
    QString assetType = QStringLiteral("HOST");
    QString environment = QStringLiteral("");
    QString notes = QStringLiteral("");
    QDateTime createdAtUtc;
    QDateTime updatedAtUtc;
};

struct ScopeEntry { QString target; bool allowed = false; QString reason; };

enum class ScopeDecision { Allowed, Denied, NotConfigured, InvalidTarget };

} // namespace Argus
