#include "NetworkTargetPlanner.h"
#include <QAbstractSocket>

#include <QtGlobal>
#include <limits>

namespace {
void setError(QString *out, const QString &message) {
    if (out) *out = message;
}

quint32 ipv4Mask(int prefix) {
    if (prefix == 0) return 0;
    return 0xffffffffu << (32 - prefix);
}

bool incrementIpv6(Q_IPV6ADDR &address) {
    for (int i = 15; i >= 0; --i) {
        if (++address[i] != 0) return true;
    }
    return false;
}

Q_IPV6ADDR ipv6Network(const Q_IPV6ADDR &input, int prefix) {
    Q_IPV6ADDR result = input;
    for (int bit = prefix; bit < 128; ++bit) {
        const int byte = bit / 8;
        const int offset = 7 - (bit % 8);
        result[byte] = static_cast<quint8>(result[byte] & ~(1u << offset));
    }
    return result;
}
} // namespace

QList<QHostAddress> NetworkTargetPlanner::plan(const QString &cidr,
                                                const AuthorizeTarget &authorize,
                                                int maxHosts,
                                                QString *error) {
    if (error) error->clear();
    if (!authorize) {
        setError(error, QStringLiteral("Une autorisation de périmètre est obligatoire."));
        return {};
    }
    if (maxHosts < 1 || maxHosts > 256) {
        setError(error, QStringLiteral("La limite doit être comprise entre 1 et 256 hôtes."));
        return {};
    }

    const auto subnet = QHostAddress::parseSubnet(cidr.trimmed());
    const QHostAddress base = subnet.first;
    const int prefix = subnet.second;
    if (base.isNull() || prefix < 0) {
        setError(error, QStringLiteral("CIDR invalide."));
        return {};
    }

    QList<QHostAddress> candidates;
    if (base.protocol() == QAbstractSocket::IPv4Protocol) {
        if (prefix < 24) {
            setError(error, QStringLiteral("Réseau IPv4 trop large : préfixe /24 minimum."));
            return {};
        }
        const quint32 mask = ipv4Mask(prefix);
        const quint32 network = base.toIPv4Address() & mask;
        const quint32 count = quint32(1) << (32 - prefix);
        quint32 first = network;
        quint32 last = network + count - 1;
        if (prefix <= 30) { ++first; --last; }
        if (last < first || (last - first + 1) > quint32(maxHosts)) {
            setError(error, QStringLiteral("Le nombre d'hôtes dépasse la limite autorisée."));
            return {};
        }
        quint32 value = first;
        while (true) {
            candidates.append(QHostAddress(value));
            if (value == last) break; // also safe for 255.255.255.255/32
            ++value;
        }
    } else if (base.protocol() == QAbstractSocket::IPv6Protocol) {
        if (prefix < 120) {
            setError(error, QStringLiteral("Réseau IPv6 trop large : préfixe /120 minimum."));
            return {};
        }
        const int count = 1 << (128 - prefix);
        if (count > maxHosts) {
            setError(error, QStringLiteral("Le nombre d'hôtes dépasse la limite autorisée."));
            return {};
        }
        Q_IPV6ADDR current = ipv6Network(base.toIPv6Address(), prefix);
        for (int i = 0; i < count; ++i) {
            candidates.append(QHostAddress(current));
            if (i + 1 < count && !incrementIpv6(current)) {
                setError(error, QStringLiteral("Dépassement de l'espace IPv6."));
                return {};
            }
        }
    } else {
        setError(error, QStringLiteral("Famille d'adresse non prise en charge."));
        return {};
    }

    QList<QHostAddress> approved;
    approved.reserve(candidates.size());
    for (const QHostAddress &target : candidates) {
        QString reason;
        if (!authorize(target, &reason)) {
            setError(error, reason.isEmpty()
                ? QStringLiteral("Périmètre refusé pour %1.").arg(target.toString())
                : QStringLiteral("%1 : %2").arg(target.toString(), reason));
            return {}; // fail closed; never return a partially authorized range
        }
        approved.append(target);
    }
    return approved;
}
