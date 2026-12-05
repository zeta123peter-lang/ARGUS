#pragma once

#include "TaskRecord.h"
#include <QList>
#include <QString>

namespace Argus {

// Every method creates and destroys its own SQLite connection in the calling thread.
class TaskRepository final {
public:
    explicit TaskRepository(QString databasePath);
    bool initialize(QString *error = nullptr) const;
    bool insert(const TaskRecord &task, QString *error = nullptr) const;
    bool update(const TaskRecord &task, QString *error = nullptr) const;
    bool updateStatus(const QString &id, TaskStatus status, const QString &message,
                      const QString &errorText = {}, QString *error = nullptr) const;
    bool recoverInterrupted(QString *error = nullptr) const;
    QList<TaskRecord> list(int limit = 500, QString *error = nullptr) const;
    QString path() const { return m_path; }

private:
    QString m_path;
};

} // namespace Argus
