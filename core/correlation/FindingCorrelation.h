#pragma once
#include "../Finding.h"
#include <QString>

struct CorrelationResult {
    QString fingerprint;
    QString groupId;
    int relatedFindings = 0;
    int occurrences = 0;
    bool duplicate = false;
};

class FindingCorrelation final {
public:
    // Exact duplicate detection is fingerprint-based. CVE/CWE grouping only
    // relates findings on the same target and category; it never deletes data.
    static QString fingerprint(const Finding &finding);
    static QString groupId(const Finding &finding, const QString &cve = {},
                           const QString &cwe = {});
    static QString normalize(const QString &value);
};
