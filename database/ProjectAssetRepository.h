#pragma once

#include "../core/scope/ProjectAsset.h"
#include <QList>
#include <QString>

class ProjectAssetRepository final {
public:
    explicit ProjectAssetRepository(QString databasePath = {});

    bool initialize(QString *error = nullptr) const;
    bool createProject(const Argus::Project &project, QString *error = nullptr) const;
    bool updateProject(const Argus::Project &project, QString *error = nullptr) const;
    QList<Argus::Project> projects(int limit = 500, QString *error = nullptr) const;

    bool addAsset(const Argus::Asset &asset, QString *error = nullptr) const;
    bool removeAsset(const QString &projectId, const QString &assetId, QString *error = nullptr) const;
    QList<Argus::Asset> assets(const QString &projectId, int limit = 2000, QString *error = nullptr) const;

    // Exact host/IP allow/deny entries only in this milestone; no implicit wildcard or CIDR expansion.
    bool setScopeEntry(const QString &projectId, const QString &target, bool allowed,
                       const QString &reason = {}, QString *error = nullptr) const;
    QList<Argus::ScopeEntry> scopeEntries(const QString &projectId, int limit = 2000, QString *error = nullptr) const;
    Argus::ScopeDecision authorizeTarget(const QString &projectId, const QString &target,
                                         QString *reason = nullptr, QString *error = nullptr) const;
    QString path() const { return m_path; }

private:
    QString m_path;
};
