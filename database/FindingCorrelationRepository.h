#pragma once
#include "../core/Finding.h"
#include "../core/correlation/FindingCorrelation.h"
#include <QString>

class FindingCorrelationRepository final {
public:
    explicit FindingCorrelationRepository(QString databasePath);
    bool initialize(QString *error = nullptr);
    bool observe(const Finding &finding, const QString &cve = {},
                 const QString &cwe = {}, CorrelationResult *result = nullptr,
                 QString *error = nullptr);
    int groupSize(const QString &groupId, QString *error = nullptr) const;
    int totalFindings(QString *error = nullptr) const;
private:
    QString m_path;
};
