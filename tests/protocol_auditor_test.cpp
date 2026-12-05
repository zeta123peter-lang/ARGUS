#include "../engines/protocols/ProtocolAuditor.h"
#include <QCoreApplication>
#include <QDebug>

static QByteArray ber(char tag, const QByteArray &value) {
    QByteArray out; out.append(tag);
    if (value.size() < 128) out.append(char(value.size()));
    else { out.append(char(0x81)); out.append(char(value.size())); }
    out += value; return out;
}

int main(int argc, char **argv) {
    QCoreApplication app(argc,argv);
    const auto ssh = ProtocolAuditor::classifySshBanner("SSH-2.0-OpenSSH_9.8\r\n");
    if (!ssh.startsWith("SSH-2.0-OpenSSH") || !ssh.contains("algorithmes non énumérés")) return 1;
    if (!ProtocolAuditor::classifySshBanner("SSH-1.5-legacy\r\n").contains("SSH-1 obsolète")) return 8;
    const auto ftp = ProtocolAuditor::classifyServiceBanner(21, "220 ProFTPD 1.3.8 Server ready\r\n");
    if (!ftp.contains("FTP") || !ftp.contains("1.3.8")) return 5;
    const auto highConfidence = ProtocolAuditor::summarizeServiceFingerprint(21, "220 ProFTPD 1.3.8 Server ready\r\n");
    if (!highConfidence.contains("VERSION_CONFIDENCE=HIGH") || !highConfidence.contains("1.3.8")) return 26;
    const auto mediumConfidence = ProtocolAuditor::summarizeServiceFingerprint(25, "220 relay 4.2.1 ESMTP ready\r\n");
    if (!mediumConfidence.contains("VERSION_CONFIDENCE=MEDIUM")) return 27;
    const auto lowConfidence = ProtocolAuditor::summarizeServiceFingerprint(23, "Welcome to server\r\n");
    if (!lowConfidence.contains("VERSION_CONFIDENCE=LOW")) return 28;
    const auto noBanner = ProtocolAuditor::summarizeServiceFingerprint(21, QByteArray());
    if (!noBanner.contains("VERSION_CONFIDENCE=NONE")) return 29;
    const auto smtp = ProtocolAuditor::classifyServiceBanner(25, "220 mail.example ESMTP Postfix 3.8.6\r\n");
    if (!smtp.contains("SMTP") || !smtp.contains("3.8.6")) return 6;
    const auto telnet = ProtocolAuditor::classifyServiceBanner(23, "Welcome to legacy host\r\n");
    if (!telnet.contains("Telnet")) return 21;
    if (!ProtocolAuditor::assessTransportConfiguration(23).contains("préférer SSH")) return 22;
    if (!ProtocolAuditor::assessTransportConfiguration(25).contains("STARTTLS")) return 23;
    if (!ProtocolAuditor::assessTransportConfiguration(389).contains("StartTLS")) return 24;
    if (!ProtocolAuditor::assessTransportConfiguration(3306).startsWith("NO_TRANSPORT_RULE")) return 25;
    if (ProtocolAuditor::tlsServiceName(993) != "IMAPS" || ProtocolAuditor::tlsServiceName(443) != "HTTPS") return 7;
    const auto http = ProtocolAuditor::classifyHttpServer("HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n");
    if (http != "nginx") return 2;
    QByteArray smb(72,0); smb.replace(0,4,QByteArray("\xFE" "SMB",4)); smb[68]=char(0x11); smb[69]=char(0x03);
    if (ProtocolAuditor::classifySmb2Negotiate(smb) != "SMB 3.1.1") return 3;
    QByteArray smbFull(92,0); smbFull.replace(0,4,QByteArray("\xFE" "SMB",4));
    smbFull[64]=char(65); smbFull[66]=char(3); smbFull[68]=char(0x11); smbFull[69]=char(0x03);
    smbFull[88]=char(0x40);
    const auto smbSecurity=ProtocolAuditor::summarizeSmb2Security(smbFull);
    if (!smbSecurity.contains("signature=requise") || !smbSecurity.contains("chiffrement SMB annoncé")) return 9;
    smbFull[66]=0;
    if (!ProtocolAuditor::summarizeSmb2Security(smbFull).contains("REVIEW_REQUIRED")) return 10;
    const auto rdp = ProtocolAuditor::classifyRdpX224(QByteArray::fromHex("030000130ed000000000000200080000000000"));
    if (!rdp.contains("RDP_NEG_RSP")) return 4;
    const auto rdpSecurity=ProtocolAuditor::summarizeRdpSecurity(QByteArray::fromHex("030000130ed000000000000200080000000000"));
    if (!rdpSecurity.contains("RDP Security (standard)") || !rdpSecurity.contains("REVIEW_REQUIRED")) return 11;
    QByteArray rdpTls=QByteArray::fromHex("030000130ed000000000000200080000000000"); rdpTls[15]=1;
    if (!ProtocolAuditor::summarizeRdpSecurity(rdpTls).contains("TLS")) return 12;
    const QByteArray ldapAttribute = ber(char(0x30), ber(char(0x02), QByteArray(1,char(1))) +
        ber(char(0x64), ber(char(0x04), QByteArray()) +
            ber(char(0x30), ber(char(0x30), ber(char(0x04), QByteArray("defaultNamingContext")) +
                ber(char(0x31), ber(char(0x04), QByteArray("DC=example,DC=com")))))));
    if (!ProtocolAuditor::summarizeLdapRootDse(ldapAttribute).contains("defaultNamingContext")) return 13;
    // Strict framing checks: SMB2 NetBIOS length/header, RDP TPKT length, LDAP BER envelope.
    QByteArray smbFrame(4 + 92, 0);
    smbFrame[0]=0; smbFrame[1]=0; smbFrame[2]=0; smbFrame[3]=char(92);
    smbFrame.replace(4,4,QByteArray("\xFE" "SMB",4));
    smbFrame[8]=char(64); // SMB2 header StructureSize
    smbFrame[16]=0; smbFrame[17]=0; // command NEGOTIATE
    smbFrame[20]=1; // SERVER_TO_REDIR flag, little endian at SMB offset 16
    if (!ProtocolAuditor::validateSmb2Frame(smbFrame).startsWith("SMB_FRAME_VALID")) return 14;
    smbFrame[3]=char(91);
    if (!ProtocolAuditor::validateSmb2Frame(smbFrame).contains("longueur annoncée")) return 15;
    const QByteArray rdpFrame=QByteArray::fromHex("030000130ed000000000000200080000000000");
    if (!ProtocolAuditor::validateRdpFrame(rdpFrame).startsWith("RDP_FRAME_VALID")) return 16;
    QByteArray badRdp=rdpFrame; badRdp[3]=char(18);
    if (!ProtocolAuditor::validateRdpFrame(badRdp).contains("longueur TPKT")) return 17;
    const QByteArray ldapFrame=ber(char(0x30), ber(char(0x02), QByteArray(1,char(1))));
    if (!ProtocolAuditor::validateLdapBerFrame(ldapFrame).startsWith("LDAP_BER_VALID")) return 18;
    if (!ProtocolAuditor::validateLdapBerFrame(ldapFrame + ldapFrame).contains("2 message(s)")) return 20;
    QByteArray badLdap=ldapFrame; badLdap[1]=char(0x80);
    if (!ProtocolAuditor::validateLdapBerFrame(badLdap).contains("indéfinie")) return 19;
    qInfo() << "ProtocolAuditor unit checks passed";
    return 0;
}
