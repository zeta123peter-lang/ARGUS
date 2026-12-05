#pragma once
#include <QDateTime>
#include <QString>
#include <QMetaType>

struct Finding {
    QString timestamp, target, category, title, severity, state, evidence, remediation;
};
inline Finding makeFinding(const QString &target, const QString &category,
                           const QString &title, const QString &severity,
                           const QString &state, const QString &evidence,
                           const QString &remediation = {}) {
    return {QDateTime::currentDateTimeUtc().toString(Qt::ISODate), target,
            category, title, severity, state, evidence, remediation};
}

Q_DECLARE_METATYPE(Finding)
Q_DECLARE_METATYPE(QList<Finding>)
