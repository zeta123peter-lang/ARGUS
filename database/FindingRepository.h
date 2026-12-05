#pragma once
#include "../core/Finding.h"
#include <QList>
#include <QString>

class FindingRepository final {
public:
    explicit FindingRepository(QString databasePath = {});
    bool open(QString *error = nullptr);
    bool save(const Finding &finding, QString *error = nullptr);
    QList<Finding> latest(int limit = 500, QString *error = nullptr) const;
    QString path() const { return m_path; }
private:
    QString m_path;
};
