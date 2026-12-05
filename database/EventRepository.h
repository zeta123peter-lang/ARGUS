#pragma once
#include <QDateTime>
#include <QJsonObject>
#include <QList>
#include <QString>

struct AuditEvent {
    qint64 id = 0;
    QString eventKey, eventType, severity, projectId, taskId, target, title, message;
    QDateTime createdAtUtc;
};

class EventRepository final {
public:
    explicit EventRepository(QString databasePath);
    bool initialize(QString *error = nullptr) const;
    bool append(const AuditEvent &event, QString *error = nullptr) const;
    bool appendOnce(const AuditEvent &event, QString *error = nullptr) const;
    QList<AuditEvent> list(const QString &severity = QString(), const QString &projectId = QString(),
                           const QDateTime &sinceUtc = {}, int limit = 2000, QString *error = nullptr) const;
    QString path() const { return m_path; }
private:
    QString m_path;
};
