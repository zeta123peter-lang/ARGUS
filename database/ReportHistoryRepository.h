#pragma once
#include "../core/Finding.h"
#include <QList>
#include <QString>
#include <QJsonObject>

struct ReportRun { qint64 id=0; QString label; QString createdAt; int findingCount=0; };
struct ReportArtifactRecord { qint64 id=0; qint64 runId=0; QString format; QString filePath; QString manifestPath; QString sha256; qint64 sizeBytes=0; QString createdAt; };
enum class ArtifactIntegrityStatus { Verified, ReportMissing, ManifestMissing, UnsafePath, SizeMismatch, HashMismatch, ManifestInvalid, ReadError };
struct ReportArtifactVerification { qint64 artifactId=0; ArtifactIntegrityStatus status=ArtifactIntegrityStatus::ReadError; QString detail; bool verified() const noexcept { return status==ArtifactIntegrityStatus::Verified; } };
struct SeverityChange { Finding previous; Finding current; };
struct ReportDelta {
 QList<Finding> newFindings;
 QList<Finding> resolvedFindings;
 QList<Finding> persistentFindings;
 QList<SeverityChange> severityChanges;
};
class ReportHistoryRepository final {
public:
 explicit ReportHistoryRepository(QString databasePath);
 bool initialize(QString *error=nullptr);
 bool saveSnapshot(const QString &label,const QList<Finding> &findings,qint64 *runId=nullptr,QString *error=nullptr);
 QList<ReportRun> runs(int limit=100,QString *error=nullptr) const;
 bool compare(qint64 olderRunId,qint64 newerRunId,ReportDelta *delta,QString *error=nullptr) const;
 bool recordArtifact(qint64 runId,const QString &format,const QString &filePath,const QString &manifestPath,QString *error=nullptr);
 QList<ReportArtifactRecord> artifacts(qint64 runId,QString *error=nullptr) const;
 ReportArtifactVerification verifyArtifact(const ReportArtifactRecord &artifact) const;
 QList<ReportArtifactVerification> verifyArtifacts(qint64 runId,QString *error=nullptr) const;
 static QString stableKey(const Finding &finding);
private: QString m_path;
};
