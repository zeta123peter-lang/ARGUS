#include <QSslConfiguration>
#include "NetworkScanEngine.h"
#include <QAbstractSocket>
#include <QElapsedTimer>
#include <QSslCertificate>
#include <QSslCipher>
#include <QSslSocket>
#include <QTcpSocket>
#include <QUdpSocket>
#include <QThread>
#include <QHostInfo>

QString NetworkScanEngine::serviceName(int p) {
    switch (p) {
    case 21:return "FTP"; case 22:return "SSH"; case 23:return "Telnet";
    case 25:return "SMTP"; case 53:return "DNS"; case 80:return "HTTP";
    case 110:return "POP3"; case 123:return "NTP"; case 143:return "IMAP";
    case 161:return "SNMP"; case 389:return "LDAP"; case 443:return "HTTPS";
    case 445:return "SMB"; case 3389:return "RDP"; case 5432:return "PostgreSQL";
    case 3306:return "MySQL"; case 8080:return "HTTP-alt"; case 8443:return "HTTPS-alt";
    default:return "service inconnu";
    }
}
QString NetworkScanEngine::tlsProtocolName(int p) {
    switch (static_cast<QSsl::SslProtocol>(p)) {
    case QSsl::TlsV1_0:return "TLS 1.0"; case QSsl::TlsV1_1:return "TLS 1.1";
    case QSsl::TlsV1_2:return "TLS 1.2"; case QSsl::TlsV1_3:return "TLS 1.3";
    case QSsl::UnknownProtocol:return "Inconnu"; default:return QString("Qt(%1)").arg(p);
    }
}
QList<Finding> NetworkScanEngine::scan(const QHostAddress &host, const QList<int> &tcpPorts,
                                       const QList<int> &udpPorts, int timeoutMs, int delayMs,
                                       const CancellationTokenPtr &cancel,
                                       const ScopeGuard &scopeGuard) const {
    QList<Finding> out;
    const QString target = host.toString();
    const auto stopped = [&]{ return cancel && cancel->isCancelled(); };
    const auto scopeAllowed = [&]() {
        if (!scopeGuard) return true;
        QString reason;
        if (scopeGuard(&reason)) return true;
        if (cancel) cancel->cancel();
        out << makeFinding(target, "SCOPE", "Autorisation révoquée", "High", "SCOPE_REVOKED",
                           reason.isEmpty() ? QStringLiteral("Contrôle de périmètre impossible; arrêt par défaut sécurisé.") : reason,
                           "Rétablir une autorisation explicite et relancer une nouvelle analyse.");
        return false;
    };
    for (int port : tcpPorts) {
        if (stopped() || !scopeAllowed()) break;
        QTcpSocket socket;
        socket.connectToHost(host, quint16(port));
        if (socket.waitForConnected(timeoutMs)) {
            QString evidence = "Connexion TCP établie.";
            if (socket.waitForReadyRead(qMin(timeoutMs, 350))) {
                QByteArray banner = socket.read(512);
                if (!banner.isEmpty()) evidence += " Bannière: " + QString::fromLatin1(banner.toHex(' '));
            }
            out << makeFinding(target, "TCP", QString("Port %1 (%2)").arg(port).arg(serviceName(port)),
                               "Info", "OPEN", evidence,
                               "Vérifier la nécessité du service, son exposition et son niveau de mise à jour.");
            socket.abort();
            if (port==443 || port==465 || port==636 || port==993 || port==995 || port==8443) {
                if (stopped() || !scopeAllowed()) break;
                QSslSocket tls;
                tls.connectToHostEncrypted(host.toString(), quint16(port));
                if (tls.waitForEncrypted(timeoutMs)) {
                    const auto cert=tls.peerCertificate(); const auto cipher=tls.sessionCipher();
                    const QString cn=cert.isNull()?"non présenté":cert.subjectInfo(QSslCertificate::CommonName).join(", ");
                    const QString expiry=cert.isNull()?"inconnue":cert.expiryDate().toUTC().toString(Qt::ISODate);
                    out << makeFinding(target,"TLS",QString("Négociation TLS port %1").arg(port),"Info","NEGOTIATED",
                        QString("CN=%1; protocole=%2; suite=%3; bits=%4; expiration=%5")
                          .arg(cn,tlsProtocolName(tls.sslConfiguration().sessionProtocol()),cipher.name())
                          .arg(cipher.usedBits()).arg(expiry),
                        "Vérifier la chaîne, le nom DNS, l'expiration et les protocoles autorisés.");
                } else {
                    out << makeFinding(target,"TLS",QString("Échec de négociation TLS port %1").arg(port),"Info",
                                       "HANDSHAKE_FAILED",tls.errorString());
                }
            }
        } else if (socket.error()==QAbstractSocket::ConnectionRefusedError) {
            out << makeFinding(target,"TCP",QString("Port %1 (%2)").arg(port).arg(serviceName(port)),"Info","CLOSED","Connexion refusée explicitement.");
        } else {
            out << makeFinding(target,"TCP",QString("Port %1 (%2)").arg(port).arg(serviceName(port)),"Info","FILTERED_OR_SILENT","Aucune réponse concluante; état indéterminé.");
        }
        if (delayMs>0 && !stopped()) QThread::msleep(static_cast<unsigned long>(delayMs));
    }
    for (int port : udpPorts) {
        if (stopped() || !scopeAllowed()) break;
        QUdpSocket udp; udp.connectToHost(host,quint16(port));
        // DNS query for the root name, recursion desired; only port 53 is actively probed.
        QByteArray query=QByteArray::fromHex("a17b01000001000000000000");
        query += QByteArray(1,'\0'); query += QByteArray::fromHex("00010001");
        if (port==53) udp.write(query);
        const bool got=udp.waitForReadyRead(timeoutMs);
        out << makeFinding(target,"UDP",QString("Port %1 (%2)").arg(port).arg(serviceName(port)),"Info",
            got?"OPEN_OR_RESPONDING":"OPEN_FILTERED_OR_SILENT",
            got?"Réponse UDP reçue.":(port==53?"Aucune réponse DNS; silence non concluant.":"Aucune sonde applicative envoyée; état non déterminé."),
            "Interpréter le silence UDP avec prudence; confirmer par un contrôle applicatif autorisé.");
        if (delayMs>0 && !stopped()) QThread::msleep(static_cast<unsigned long>(delayMs));
    }
    if (stopped() && !( !out.isEmpty() && out.last().state == "SCOPE_REVOKED")) out << makeFinding(target,"SCAN","Annulation","Info","CANCELLED","Le scan a été interrompu entre deux sondes.");
    return out;
}
