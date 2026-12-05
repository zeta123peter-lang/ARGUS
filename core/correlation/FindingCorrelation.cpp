#include "FindingCorrelation.h"
#include <QCryptographicHash>

QString FindingCorrelation::normalize(const QString &value) {
    return value.trimmed().toCaseFolded().simplified();
}

static QString digest(const QString &value) {
    return QString::fromLatin1(QCryptographicHash::hash(value.toUtf8(),
        QCryptographicHash::Sha256).toHex());
}

QString FindingCorrelation::fingerprint(const Finding &f) {
    const QString material = normalize(f.target) + QLatin1Char('|') +
        normalize(f.category) + QLatin1Char('|') + normalize(f.title);
    return digest(material);
}

QString FindingCorrelation::groupId(const Finding &f, const QString &cve,
                                    const QString &cwe) {
    const QString reference = !cve.trimmed().isEmpty()
        ? normalize(cve) : (!cwe.trimmed().isEmpty() ? normalize(cwe) : fingerprint(f));
    const QString material = normalize(f.target) + QLatin1Char('|') +
        normalize(f.category) + QLatin1Char('|') + reference;
    return digest(material).left(24);
}
