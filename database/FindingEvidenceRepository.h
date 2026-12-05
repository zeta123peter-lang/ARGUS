#pragma once
#include "../core/Finding.h"
#include <QString>
#include <QList>

struct FindingEvidence {
    qint64 id = 0;
    QString fingerprint;
    QString evidenceType;
    QString summary;
    QString evidenceText;
    QString reproductionSteps;
    QString remediation;
    QString sha256;
    QString capturedAt;
    QString actor;
};

class FindingEvidenceRepository final {
public:
    explicit FindingEvidenceRepository(QString databasePath);
    bool initialize(QString *error = nullptr);
    bool add(const Finding &finding, const QString &type, const QString &summary,
             const QString &evidenceText, const QString &reproductionSteps,
             const QString &remediation, const QString &actor = QStringLiteral("local-user"),
             QString *sha256 = nullptr, QString *error = nullptr);
    QList<FindingEvidence> list(const Finding &finding, int limit = 100, QString *error = nullptr) const;
    int count(const Finding &finding, QString *error = nullptr) const;
    bool verifyIntegrity(const FindingEvidence &evidence) const;
    static bool validType(const QString &type);
private:
    QString m_path;
};
