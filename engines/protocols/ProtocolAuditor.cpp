#include "ProtocolAuditor.h"
#include "../fingerprint/ServiceFingerprint.h"
#include <QTcpSocket>
#include <QSslSocket>
#include <QSslCertificate>
#include <QSslCipher>
#include <QSslConfiguration>
#include <QDateTime>
#include <QAbstractSocket>
#include <QDeadlineTimer>
#include <QRegularExpression>
#include <QMap>
#include <string>
#include <QStringList>
#include <QtEndian>

namespace {
void appendLe16(QByteArray &b, quint16 v) { char x[2]; qToLittleEndian(v, reinterpret_cast<uchar *>(x)); b.append(x,2); }
void appendLe32(QByteArray &b, quint32 v) { char x[4]; qToLittleEndian(v, reinterpret_cast<uchar *>(x)); b.append(x,4); }
void appendLe64(QByteArray &b, quint64 v) { char x[8]; qToLittleEndian(v, reinterpret_cast<uchar *>(x)); b.append(x,8); }
QByteArray smbNegotiateRequest() {
    QByteArray p; p.append("\0\0\0",3); p.append(char(108)); p.append("\xFE" "SMB",4); appendLe16(p,64); appendLe16(p,0); appendLe32(p,0); appendLe16(p,0); appendLe16(p,1); appendLe32(p,0); appendLe32(p,0); appendLe64(p,0); appendLe32(p,0); appendLe32(p,0); appendLe64(p,0); p.append(QByteArray(16,0));
    appendLe16(p,36); appendLe16(p,4); appendLe16(p,1); appendLe16(p,0); appendLe32(p,0);
    p.append(QByteArray::fromHex("00112233445566778899aabbccddeeff"));
    appendLe32(p,112); appendLe16(p,1); appendLe16(p,0);
    appendLe16(p,0x0202); appendLe16(p,0x0210); appendLe16(p,0x0300); appendLe16(p,0x0311);
    p.append(QByteArray(4,0)); // 8-byte aligned negotiate context
    appendLe16(p,1); appendLe16(p,6); appendLe32(p,0); // pre-auth integrity context
    appendLe16(p,1); appendLe16(p,0); appendLe16(p,1); // SHA-512
    p[3]=char(p.size()-4); return p;
}
QByteArray berTlv(char tag, const QByteArray &value) {
    QByteArray out; out.append(tag);
    const int n=value.size();
    if(n<128) out.append(char(n));
    else if(n<=255) { out.append(char(0x81)); out.append(char(n)); }
    else { out.append(char(0x82)); out.append(char((n>>8)&0xff)); out.append(char(n&0xff)); }
    out += value; return out;
}
QByteArray ldapRootDseRequest() {
    QByteArray attributes;
    for (const QByteArray &a : {QByteArray("supportedLDAPVersion"), QByteArray("namingContexts"), QByteArray("defaultNamingContext"), QByteArray("dnsHostName"), QByteArray("supportedSASLMechanisms")}) attributes += berTlv(char(0x04),a);
    attributes = berTlv(char(0x30),attributes);
    const QByteArray filter = berTlv(char(0x87),"objectClass");
    QByteArray search = berTlv(char(0x04),QByteArray()) + berTlv(char(0x0a),QByteArray(1,char(0))) + berTlv(char(0x0a),QByteArray(1,char(0))) + berTlv(char(0x02),QByteArray(1,char(0))) + berTlv(char(0x02),QByteArray(1,char(0))) + berTlv(char(0x01),QByteArray(1,char(0))) + filter + attributes;
    return berTlv(char(0x30),berTlv(char(0x02),QByteArray(1,char(1))) + berTlv(char(0x63),search));
}
bool collectLdapAttributeNames(const QByteArray &data, int start, int end, int depth, QStringList &found) {
    if (depth > 12 || start < 0 || end > data.size() || start > end) return false;
    static const QList<QByteArray> known{"supportedLDAPVersion","namingContexts","defaultNamingContext","dnsHostName","supportedSASLMechanisms"};
    int pos = start;
    while (pos < end) {
        if (pos + 2 > end) return false;
        const uchar tag = uchar(data[pos++]);
        const uchar firstLength = uchar(data[pos++]);
        quint32 length = 0;
        if ((firstLength & 0x80) == 0) length = firstLength;
        else {
            const int count = firstLength & 0x7f;
            if (count == 0 || count > 4 || pos + count > end) return false;
            for (int i=0; i<count; ++i) length = (length << 8) | uchar(data[pos++]);
        }
        if (length > quint32(end - pos)) return false;
        const int valueStart = pos;
        const int valueEnd = pos + int(length);
        if (tag == 0x04) {
            const QByteArray value = data.mid(valueStart, int(length));
            if (known.contains(value)) found << QString::fromLatin1(value);
        } else if ((tag & 0x20) != 0) {
            if (!collectLdapAttributeNames(data, valueStart, valueEnd, depth + 1, found)) return false;
        }
        pos = valueEnd;
    }
    return pos == end;
}
}


QString ProtocolAuditor::classifySshBanner(const QByteArray &banner)
{
    const QString line = QString::fromLatin1(banner.left(512)).section(QRegularExpression("[\\r\\n]"), 0, 0).trimmed();
    if (!line.startsWith("SSH-")) return "Bannière SSH non confirmée";
    if (line.startsWith("SSH-1.99-")) return line.left(160) + "; marqueur historique de compatibilité SSH-2 — confirmer la politique serveur";
    if (line.startsWith("SSH-1.")) return line.left(160) + "; protocole SSH-1 obsolète détecté — vérification requise";
    if (!line.startsWith("SSH-2.0-")) return line.left(160) + "; identifiant de protocole inhabituel — vérification requise";
    return line.left(160) + "; protocole SSH 2.0 observé (algorithmes non énumérés par cette sonde)";
}

QString ProtocolAuditor::classifyServiceBanner(int port, const QByteArray &banner)
{
    const auto parsed = argus::fingerprint::identify(
        port, std::string(banner.constData(), static_cast<std::size_t>(banner.size())));
    return QString::fromStdString(argus::fingerprint::summarize(parsed));
}

QString ProtocolAuditor::summarizeServiceFingerprint(int port, const QByteArray &banner)
{
    const auto parsed = argus::fingerprint::identify(
        port, std::string(banner.constData(), static_cast<std::size_t>(banner.size())));
    return QString::fromStdString(argus::fingerprint::summarize(parsed));
}

QString ProtocolAuditor::assessTransportConfiguration(int port)
{
    // Port conventions indicate a potentially cleartext transport, not proof that
    // STARTTLS, a TLS wrapper, or an application-specific encryption policy is absent.
    switch (port) {
    case 21: return "REVIEW_REQUIRED: FTP conventionnel; vérifier FTPS explicite/implicite et interdire les identifiants en clair";
    case 23: return "REVIEW_REQUIRED: Telnet conventionnel transmet les échanges sans chiffrement; préférer SSH";
    case 25: return "REVIEW_REQUIRED: SMTP conventionnel; vérifier STARTTLS obligatoire selon la politique du service";
    case 80: case 8000: case 8080:
        return "REVIEW_REQUIRED: HTTP sans TLS implicite sur ce port; vérifier redirection HTTPS et HSTS; ne prouve pas l'absence d'un proxy TLS";
    case 110: return "REVIEW_REQUIRED: POP3 conventionnel; vérifier STLS ou TLS implicite et interdire l'authentification en clair";
    case 143: return "REVIEW_REQUIRED: IMAP conventionnel; vérifier STARTTLS ou TLS implicite et interdire l'authentification en clair";
    case 389: return "REVIEW_REQUIRED: LDAP conventionnel; vérifier StartTLS ou LDAPS et la politique d'accès anonyme";
    default: return "NO_TRANSPORT_RULE: aucune conclusion de chiffrement déduite du seul numéro de port";
    }
}

QString ProtocolAuditor::classifyHttpServer(const QByteArray &headers)
{
    const QList<QByteArray> lines = headers.left(8192).split('\n');
    for (QByteArray line : lines) {
        line = line.trimmed();
        if (line.toLower().startsWith("server:"))
            return QString::fromUtf8(line.mid(7).trimmed()).left(200);
    }
    return "Aucun en-tête Server observé";
}

QString ProtocolAuditor::classifySmb2Negotiate(const QByteArray &r) {
    QByteArray smb = r; if (smb.size() >= 8 && uchar(smb[0]) == 0) smb.remove(0,4);
    if (smb.size() < 72 || smb.mid(0,4) != QByteArray("\xFE" "SMB",4)) return "Réponse SMB2 invalide ou non reconnue";
    const quint16 dialect = qFromLittleEndian<quint16>(reinterpret_cast<const uchar *>(smb.constData()+68));
    const QMap<quint16,QString> names{{0x0202,"SMB 2.0.2"},{0x0210,"SMB 2.1"},{0x0300,"SMB 3.0"},{0x0302,"SMB 3.0.2"},{0x0311,"SMB 3.1.1"}};
    return names.value(dialect, QString("Dialecte SMB inconnu (0x%1)").arg(dialect,4,16,QChar('0')));
}
QString ProtocolAuditor::summarizeSmb2Security(const QByteArray &r) {
    QByteArray smb = r; if (smb.size() >= 8 && uchar(smb[0]) == 0) smb.remove(0,4);
    if (smb.size() < 92 || smb.mid(0,4) != QByteArray("\xFE" "SMB",4)) return "Réponse SMB2 trop courte ou invalide pour lire les paramètres de sécurité";
    const quint16 structureSize = qFromLittleEndian<quint16>(reinterpret_cast<const uchar *>(smb.constData()+64));
    if (structureSize != 65) return "Structure SMB2 NEGOTIATE inattendue; paramètres non interprétés";
    const quint16 mode = qFromLittleEndian<quint16>(reinterpret_cast<const uchar *>(smb.constData()+66));
    const quint32 caps = qFromLittleEndian<quint32>(reinterpret_cast<const uchar *>(smb.constData()+88));
    QStringList details;
    details << (mode & 0x0001 ? "signature=activée" : "signature=non annoncée")
            << (mode & 0x0002 ? "signature=requise" : "signature=non exigée");
    if (caps & 0x00000040) details << "chiffrement SMB annoncé";
    if (caps & 0x00000008) details << "multi-channel annoncé";
    if (caps & 0x00000004) details << "large-MTU annoncé";
    if (!(mode & 0x0001)) details << "REVIEW_REQUIRED: signature non activée dans la négociation";
    return details.join("; ");
}
QString ProtocolAuditor::classifyRdpX224(const QByteArray &r) {
    if (r.size() < 12 || uchar(r[0]) != 3 || uchar(r[5]) != 0xd0) return "Réponse X.224/RDP non reconnue";
    const int code = uchar(r[11]);
    const QMap<int,QString> names{{2,"RDP_NEG_RSP"},{3,"RDP_NEG_FAILURE"}};
    return names.value(code, QString("Confirmation X.224 reçue (type %1)").arg(code));
}
QString ProtocolAuditor::summarizeRdpSecurity(const QByteArray &r) {
    if (r.size() < 19 || uchar(r[0]) != 3 || uchar(r[5]) != 0xd0 || uchar(r[11]) != 2)
        return "Aucune réponse RDP_NEG_RSP complète; protocole de sécurité non déterminé";
    const quint32 selected = qFromLittleEndian<quint32>(reinterpret_cast<const uchar *>(r.constData()+15));
    const QMap<quint32,QString> protocols{{0,"RDP Security (standard)"},{1,"TLS"},{2,"CredSSP / NLA (HYBRID)"},{4,"RDSTLS"},{8,"CredSSP / NLA étendu (HYBRID_EX)"}};
    const QString result = protocols.value(selected, QString("Protocole de sécurité sélectionné inconnu (0x%1)").arg(selected,8,16,QChar('0')));
    return result + (selected == 0 ? "; REVIEW_REQUIRED: sécurité RDP standard, NLA/TLS non confirmés" : "; négociation de sécurité observée, configuration à confirmer côté serveur");
}
QString ProtocolAuditor::validateSmb2Frame(const QByteArray &r) {
    if (r.size() < 4 + 64) return "SMB_FRAME_INVALID: en-tête NetBIOS/SMB tronqué";
    if (uchar(r[0]) != 0) return "SMB_FRAME_INVALID: type de session NetBIOS inattendu";
    const quint32 declared = (quint32(uchar(r[1])) << 16) | (quint32(uchar(r[2])) << 8) | quint32(uchar(r[3]));
    if (declared != quint32(r.size() - 4)) return QString("SMB_FRAME_INVALID: longueur annoncée=%1, reçue=%2").arg(declared).arg(r.size()-4);
    const QByteArray smb = r.mid(4);
    if (smb.left(4) != QByteArray("\xFE" "SMB",4)) return "SMB_FRAME_INVALID: signature SMB2 absente";
    const quint16 structureSize = qFromLittleEndian<quint16>(reinterpret_cast<const uchar *>(smb.constData()+4));
    if (structureSize != 64) return "SMB_FRAME_INVALID: taille d'en-tête SMB2 inattendue";
    const quint16 command = qFromLittleEndian<quint16>(reinterpret_cast<const uchar *>(smb.constData()+12));
    if (command != 0) return "SMB_FRAME_UNEXPECTED: commande différente de NEGOTIATE";
    const quint32 flags = qFromLittleEndian<quint32>(reinterpret_cast<const uchar *>(smb.constData()+16));
    if ((flags & 0x00000001u) == 0) return "SMB_FRAME_UNEXPECTED: réponse SMB2 non confirmée (bit SERVER_TO_REDIR absent)";
    return "SMB_FRAME_VALID: trame SMB2 NEGOTIATE cohérente";
}

QString ProtocolAuditor::validateRdpFrame(const QByteArray &r) {
    if (r.size() < 7) return "RDP_FRAME_INVALID: trame TPKT/X.224 tronquée";
    if (uchar(r[0]) != 3 || uchar(r[1]) != 0) return "RDP_FRAME_INVALID: version TPKT inattendue";
    const quint16 declared = qFromBigEndian<quint16>(reinterpret_cast<const uchar *>(r.constData()+2));
    if (declared != r.size()) return QString("RDP_FRAME_INVALID: longueur TPKT annoncée=%1, reçue=%2").arg(declared).arg(r.size());
    const int x224Length = uchar(r[4]);
    if (x224Length < 6 || 5 + x224Length > r.size() || uchar(r[5]) != 0xd0)
        return "RDP_FRAME_INVALID: indicateur X.224 Connection Confirm absent ou incohérent";
    if (r.size() >= 19 && (uchar(r[11]) == 2 || uchar(r[11]) == 3)) {
        const quint16 negoLength = qFromLittleEndian<quint16>(reinterpret_cast<const uchar *>(r.constData()+13));
        if (negoLength != 8 || r.size() < 19) return "RDP_FRAME_INVALID: structure de négociation RDP incohérente";
    }
    return "RDP_FRAME_VALID: trame TPKT/X.224 cohérente";
}

QString ProtocolAuditor::validateLdapBerFrame(const QByteArray &r) {
    if (r.isEmpty() || r.size() > 65536) return "LDAP_BER_INVALID: taille vide ou supérieure à 64 Kio";
    int offset = 0;
    int frames = 0;
    while (offset < r.size()) {
        if (r.size() - offset < 2 || uchar(r[offset]) != 0x30)
            return "LDAP_BER_INVALID: séquence BER LDAP absente ou trame résiduelle";
        int pos = offset + 2;
        quint32 length = uchar(r[offset + 1]);
        if (length & 0x80) {
            const int count = int(length & 0x7f);
            if (count == 0 || count > 4 || pos + count > r.size()) return "LDAP_BER_INVALID: longueur BER indéfinie ou mal formée";
            if (uchar(r[pos]) == 0) return "LDAP_BER_INVALID: longueur BER non canonique";
            length = 0;
            for (int i=0; i<count; ++i) length = (length << 8) | uchar(r[pos++]);
            if (length < 128) return "LDAP_BER_INVALID: longueur BER longue non canonique";
        }
        if (length > quint32(r.size() - pos)) return "LDAP_BER_INVALID: contenu BER tronqué";
        offset = pos + int(length);
        ++frames;
    }
    return QString("LDAP_BER_VALID: %1 message(s) BER LDAP cohérent(s)").arg(frames);
}

QString ProtocolAuditor::tlsServiceName(int port) {
    const QMap<int, QString> names{{443,"HTTPS"},{465,"SMTPS"},{636,"LDAPS"},
        {8443,"HTTPS-alt"},{993,"IMAPS"},{995,"POP3S"},{990,"FTPS"}};
    return names.value(port, "TLS");
}

Finding ProtocolAuditor::probeTlsEndpoint(const QHostAddress &host, quint16 port, int timeoutMs) {
    const QString target = host.toString();
    QSslSocket socket;
    socket.setPeerVerifyMode(QSslSocket::VerifyPeer);
    socket.connectToHostEncrypted(target, port);
    if (!socket.waitForEncrypted(timeoutMs)) {
        const QString error = socket.errorString().left(240);
        return makeFinding(target, "TLS", QString("Négociation TLS %1").arg(port), "Info",
                           "TLS_HANDSHAKE_FAILED", error,
                           "Vérifier la compatibilité TLS, la chaîne de certificats et le nom DNS. Un échec de négociation ne prouve pas à lui seul une vulnérabilité.");
    }
    const QSslCertificate cert = socket.peerCertificate();
    const QSslCipher cipher = socket.sessionCipher();
    QString protocol;
    switch (socket.sessionProtocol()) {
    case QSsl::TlsV1_0: protocol = "TLS 1.0"; break;
    case QSsl::TlsV1_1: protocol = "TLS 1.1"; break;
    case QSsl::TlsV1_2: protocol = "TLS 1.2"; break;
    case QSsl::TlsV1_3: protocol = "TLS 1.3"; break;
    default: protocol = "TLS protocol non identifié"; break;
    }
    const QString cipherName = cipher.name();
    const QString expiry = cert.isNull() ? QStringLiteral("inconnue") : cert.expiryDate().toUTC().toString(Qt::ISODate);
    const QString subject = cert.isNull() ? QStringLiteral("certificat absent") : cert.subjectInfo(QSslCertificate::CommonName).join(", ").left(160);
    const bool expired = !cert.isNull() && cert.expiryDate().toUTC() < QDateTime::currentDateTimeUtc();
    const bool weakCipher = cipherName.contains("RC4", Qt::CaseInsensitive) || cipherName.contains("3DES", Qt::CaseInsensitive)
        || cipherName.contains("DES-CBC", Qt::CaseInsensitive) || cipherName.contains("NULL", Qt::CaseInsensitive);
    const QString evidence = QString("service=%1; protocole=%2; cipher=%3; bits=%4; sujet=%5; expiration=%6; certificat_expire=%7")
        .arg(tlsServiceName(port), protocol, cipherName).arg(cipher.usedBits()).arg(subject, expiry, expired ? "oui" : "non");
    const QString severity = (expired || weakCipher || protocol.contains("TLS 1.0") || protocol.contains("TLS 1.1")) ? "Medium" : "Info";
    return makeFinding(target, "TLS", QString("Configuration TLS %1").arg(port), severity,
        (expired || weakCipher || protocol.contains("TLS 1.0") || protocol.contains("TLS 1.1")) ? "REVIEW_REQUIRED" : "OBSERVED",
        evidence, "Privilégier TLS 1.2/1.3, renouveler les certificats expirés et désactiver les suites cryptographiques obsolètes. Vérifier le nom DNS/SAN et la chaîne de confiance depuis le nom d'hôte attendu.");
}

QString ProtocolAuditor::summarizeLdapRootDse(const QByteArray &r) {
    if (r.isEmpty()) return "Réponse LDAP vide";
    if (r.size() > 65536) return "Réponse LDAP supérieure à 64 Kio; analyse BER ignorée par limite de sécurité";
    QStringList found;
    const bool validBer = collectLdapAttributeNames(r, 0, r.size(), 0, found);
    found.removeDuplicates();
    if (!validBer) return QString("Réponse LDAP reçue (%1 octets); structure BER incomplète ou non prise en charge").arg(r.size());
    return found.isEmpty() ? QString("Réponse BER LDAP valide (%1 octets); aucun attribut RootDSE ciblé observé").arg(r.size()) : QString("Attributs RootDSE décodés : ") + found.join(", ");
}

Finding ProtocolAuditor::probeSmb2Endpoint(const QHostAddress &host, quint16 port, int timeoutMs) {
    QTcpSocket s; s.connectToHost(host,port); if(!s.waitForConnected(timeoutMs)) return makeFinding(host.toString(),"SMB","Négociation SMB2 pré-authentification","Info","UNAVAILABLE",s.errorString());
    s.write(smbNegotiateRequest()); s.flush(); QByteArray data;
    const QDeadlineTimer deadline(qMax(1, timeoutMs));
    int expectedSize = -1;
    while (!deadline.hasExpired()) {
        if (s.bytesAvailable() == 0 && !s.waitForReadyRead(qMax(1, int(deadline.remainingTime())))) break;
        data += s.readAll();
        if (data.size() >= 4 && expectedSize < 0) {
            const quint32 payload = (quint32(uchar(data[1])) << 16) | (quint32(uchar(data[2])) << 8) | quint32(uchar(data[3]));
            if (uchar(data[0]) != 0 || payload < 64 || payload > 16384) break;
            expectedSize = 4 + int(payload);
        }
        if (expectedSize > 0 && data.size() >= expectedSize) break;
    }
    const QString frame = validateSmb2Frame(data);
    const bool frameValid = frame.startsWith("SMB_FRAME_VALID");
    const QString dialect = frameValid ? classifySmb2Negotiate(data) : QStringLiteral("Interprétation SMB2 ignorée: trame non validée");
    const QString security = frameValid ? summarizeSmb2Security(data) : QStringLiteral("Paramètres de sécurité non interprétés");
    return makeFinding(host.toString(),"SMB","Négociation SMB2 pré-authentification","Info",data.isEmpty()?"NO_RESPONSE":(frameValid?"NEGOTIATED":"INVALID_FRAME"),
                       frame + "; " + dialect + "; " + security,"Contrôler la signature SMB côté serveur, le chiffrement et la désactivation de SMBv1. Les indicateurs annoncés ne remplacent pas une validation de configuration.");
}
Finding ProtocolAuditor::probeRdpEndpoint(const QHostAddress &host, quint16 port, int timeoutMs) {
    QTcpSocket s; s.connectToHost(host,port); if(!s.waitForConnected(timeoutMs)) return makeFinding(host.toString(),"RDP","Négociation X.224 pré-authentification","Info","UNAVAILABLE",s.errorString());
    s.write(QByteArray::fromHex("030000130ee000000000000100080003000000")); s.flush(); QByteArray data;
    const QDeadlineTimer deadline(qMax(1, timeoutMs));
    while (data.size() < 19 && !deadline.hasExpired()) {
        if (s.bytesAvailable() == 0 && !s.waitForReadyRead(qMax(1, int(deadline.remainingTime())))) break;
        data += s.readAll();
    }
    const QString frame = validateRdpFrame(data);
    const bool frameValid = frame.startsWith("RDP_FRAME_VALID");
    return makeFinding(host.toString(),"RDP","Négociation X.224 pré-authentification","Info",data.isEmpty()?"NO_RESPONSE":(frameValid?"NEGOTIATED":"INVALID_FRAME"),
                       frame + "; " + (frameValid ? classifyRdpX224(data) + "; " + summarizeRdpSecurity(data) : QStringLiteral("Interprétation de sécurité ignorée")),"Exiger NLA/TLS lorsque compatible et limiter les sources réseau autorisées.");
}

Finding ProtocolAuditor::auditReadOnlyProbe(const QHostAddress &host, int port, int timeoutMs,
                                             const CancellationTokenPtr &cancel)
{
    const QString target = host.toString();
    if (cancel && cancel->isCancelled()) return makeFinding(target,"PROTO","Sonde protocolaire","Info","CANCELLED","Annulée avant connexion.");
    if (port == 445) return probeSmb2Endpoint(host, quint16(port), timeoutMs);
    if (port == 3389) return probeRdpEndpoint(host, quint16(port), timeoutMs);
    QTcpSocket socket;
    socket.connectToHost(host, quint16(port));
    if (!socket.waitForConnected(timeoutMs))
        return makeFinding(target,"PROTO",QString("Contrôle port %1").arg(port),"Info","UNAVAILABLE",socket.errorString());

    if (port == 22) {
        if (socket.waitForReadyRead(timeoutMs)) {
            const QByteArray banner = socket.read(512);
            return makeFinding(target,"SSH","Bannière SSH","Info","IDENTIFIED",classifySshBanner(banner),
                               "Vérifier la version et les algorithmes SSH selon la politique de sécurité.");
        }
        return makeFinding(target,"SSH","Bannière SSH","Info","NO_BANNER","Le service n'a pas envoyé de bannière dans le délai imparti.");
    }

    if (port == 80 || port == 8080 || port == 8000) {
        socket.write("HEAD / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: ARGUS-Professional/5.6.0\r\nConnection: close\r\n\r\n");
        socket.flush();
        if (!socket.waitForReadyRead(timeoutMs))
            return makeFinding(target,"HTTP","Métadonnées HTTP","Info","NO_RESPONSE","Aucune réponse à la requête HEAD.");
        const QByteArray headers = socket.read(8192);
        return makeFinding(target,"HTTP","Réponse HEAD","Info","OBSERVED",
                           QString::fromUtf8(headers.left(8192)).section("\r\n",0,0) + "; Server=" + classifyHttpServer(headers),
                           "Limiter les informations de version exposées si elles ne sont pas nécessaires.");
    }

    if (port == 21 || port == 23 || port == 25 || port == 110 || port == 143 || port == 3306) {
        if (!socket.waitForReadyRead(timeoutMs))
            return makeFinding(target, "SERVICE", QString("Bannière %1").arg(port), "Info", "NO_BANNER",
                               "Connexion établie, mais aucune bannière initiale reçue.",
                               "Ne pas déduire une vulnérabilité du seul port ouvert.");
        const QByteArray banner = socket.read(1024);
        return makeFinding(target, "SERVICE", QString("Identification service port %1").arg(port), "Info", "IDENTIFIED",
                           summarizeServiceFingerprint(port, banner),
                           "Vérifier la version exacte, la configuration et les avis éditeur avant toute conclusion CVE.");
    }

    // LDAP RootDSE anonymous base search; no credentials and no directory writes.
    if (port == 389) {
        socket.write(ldapRootDseRequest()); socket.flush();
        QByteArray bytes; if (socket.waitForReadyRead(timeoutMs)) { bytes += socket.readAll(); while (socket.waitForReadyRead(100)) bytes += socket.readAll(); }
        return makeFinding(target,"LDAP","Lecture RootDSE anonyme", "Info", bytes.isEmpty()?"NO_RESPONSE":(validateLdapBerFrame(bytes).startsWith("LDAP_BER_VALID")?"RESPONSE":"INVALID_FRAME"), validateLdapBerFrame(bytes) + "; " + summarizeLdapRootDse(bytes),
                           "Limiter l'accès anonyme aux seules métadonnées RootDSE nécessaires.");
    }
    return makeFinding(target,"PROTO",QString("Port %1").arg(port),"Info","CONNECTED","Connexion TCP confirmée; aucun échange spécifique exécuté.");
}

QList<Finding> ProtocolAuditor::audit(const QHostAddress &host, const QList<int> &openPorts,
                                      int timeoutMs, const CancellationTokenPtr &cancel, const ScopeGuard &scopeGuard) const
{
    QList<Finding> out;
    for (int port : openPorts) {
        if (cancel && cancel->isCancelled()) break;
        if (scopeGuard) {
            QString reason;
            if (!scopeGuard(&reason)) {
                if (cancel) cancel->cancel();
                out << makeFinding(host.toString(), "SCOPE", "Autorisation révoquée", "High", "SCOPE_REVOKED",
                                   reason.isEmpty() ? QStringLiteral("Contrôle de périmètre impossible; arrêt sécurisé.") : reason,
                                   "Rétablir une autorisation explicite avant toute nouvelle analyse.");
                break;
            }
        }
        if (port==443 || port==465 || port==636 || port==990 || port==993 || port==995 || port==8443) {
            out << probeTlsEndpoint(host, quint16(port), timeoutMs);
            continue;
        }
        if (port==21 || port==22 || port==23 || port==25 || port==80 || port==8080 || port==8000 || port==110 || port==143 || port==389 || port==445 || port==3306 || port==3389) {
            out << auditReadOnlyProbe(host,port,timeoutMs,cancel);
            const QString transport = assessTransportConfiguration(port);
            if (transport.startsWith("REVIEW_REQUIRED"))
                out << makeFinding(host.toString(), "TRANSPORT", QString("Examen du transport port %1").arg(port),
                                  "Low", "REVIEW_REQUIRED", transport,
                                  "Confirmer la configuration réelle côté serveur; activer TLS/STARTTLS selon le protocole et la politique. Le numéro de port seul ne prouve pas une faiblesse.");
        }
    }
    return out;
}
