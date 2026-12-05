#pragma once
#include "../core/Finding.h"
#include <QString>

struct FindingWorkflow {
    QString fingerprint;
    QString status = QStringLiteral("OPEN");
    QString confidence = QStringLiteral("UNVERIFIED");
    QString analystNote;
    QString updatedAt;
};

class FindingWorkflowRepository final {
public:
    explicit FindingWorkflowRepository(QString databasePath);
    bool initialize(QString *error = nullptr);
    FindingWorkflow get(const Finding &finding, QString *error = nullptr) const;
    bool update(const Finding &finding, const QString &status,
                const QString &confidence, const QString &note,
                const QString &actor = QStringLiteral("local-user"),
                QString *error = nullptr);
    int historyCount(const Finding &finding, QString *error = nullptr) const;
    static QString fingerprint(const Finding &finding);
    static bool validStatus(const QString &status);
    static bool validConfidence(const QString &confidence);
private:
    QString m_path;
};
