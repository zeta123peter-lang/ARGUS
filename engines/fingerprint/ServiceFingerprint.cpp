#include "ServiceFingerprint.h"
#include <algorithm>
#include <cctype>
#include <regex>
#include <sstream>
#include <unordered_map>

namespace argus::fingerprint {
namespace {
std::string trim(std::string value) {
    const auto ws = [](unsigned char c) { return std::isspace(c) != 0; };
    while (!value.empty() && ws(static_cast<unsigned char>(value.front()))) value.erase(value.begin());
    while (!value.empty() && ws(static_cast<unsigned char>(value.back()))) value.pop_back();
    return value;
}
std::string cleanBanner(const std::string &input) {
    std::string out;
    out.reserve(std::min<std::size_t>(input.size(), 512));
    for (unsigned char c : input) {
        if (out.size() >= 512 || c == '\r' || c == '\n') break;
        if (c == 0 || (c < 0x20 && c != '\t') || c == 0x7f) continue;
        out.push_back(static_cast<char>(c));
    }
    return trim(out);
}
std::string serviceForPort(int p) {
    static const std::unordered_map<int, std::string> ports{
        {20,"FTP-data"},{21,"FTP"},{22,"SSH"},{23,"Telnet"},{25,"SMTP"},{53,"DNS"},
        {80,"HTTP"},{110,"POP3"},{111,"RPCbind"},{135,"MS-RPC"},{139,"NetBIOS"},
        {143,"IMAP"},{389,"LDAP"},{443,"HTTPS"},{445,"SMB"},{465,"SMTPS"},
        {587,"SMTP-submission"},{636,"LDAPS"},{993,"IMAPS"},{995,"POP3S"},
        {1433,"Microsoft SQL Server"},{1521,"Oracle TNS"},{2049,"NFS"},{3306,"MySQL"},
        {3389,"RDP"},{5432,"PostgreSQL"},{5900,"VNC"},{6379,"Redis"},
        {8080,"HTTP-alt"},{8443,"HTTPS-alt"},{9200,"Elasticsearch"},{27017,"MongoDB"}
    };
    const auto it = ports.find(p);
    return it == ports.end() ? "Unknown/TCP" : it->second;
}
std::string extractMySqlVersion(const std::string &raw) {
    if (raw.size() < 6) return {};
    // MySQL protocol v10 greeting: 3-byte payload length, sequence, protocol byte, NUL-terminated server version.
    if (static_cast<unsigned char>(raw[4]) != 10) return {};
    const auto end = raw.find('\0', 5);
    if (end == std::string::npos || end <= 5 || end > 128) return {};
    return raw.substr(5, end - 5);
}
}

ServiceFingerprint identify(int port, const std::string &raw) {
    ServiceFingerprint fp;
    fp.port = port;
    // Bound parsing work and reject impossible transport ports before interpreting data.
    if (port < 1 || port > 65535 || raw.size() > 4096) {
        fp.inputValid = false;
        return fp;
    }
    fp.service = serviceForPort(port);
    fp.banner = cleanBanner(raw);
    if (port == 3306) {
        const auto mysql = extractMySqlVersion(raw);
        if (!mysql.empty()) {
            fp.banner = mysql;
            fp.product = mysql.find("MariaDB") != std::string::npos ? "MariaDB" : "MySQL";
            const std::regex mysqlVersion(R"(([0-9]+(?:\.[0-9A-Za-z_-]+){1,3}))");
            std::smatch mysqlMatch;
            if (std::regex_search(mysql, mysqlMatch, mysqlVersion)) {
                fp.version = mysqlMatch[1].str();
                fp.confidence = Confidence::High;
                fp.versionObserved = true;
                return fp;
            }
        }
    }
    if (fp.banner.empty()) return fp;

    // Recognize explicit product/version pairs. A match is evidence of a banner string,
    // not proof that the running binary has that exact version (proxies can rewrite banners).
    static const std::regex productRx(
        R"((OpenSSH|Dropbear|ProFTPD|Pure-FTPd|vsftpd|Postfix|Exim|Dovecot|MariaDB|MySQL|nginx|Apache(?:/| HTTP Server)?|Microsoft-IIS|Redis|PostgreSQL)[ /_-]*([0-9]+(?:\.[0-9A-Za-z_-]+){1,3}))",
        std::regex::icase);
    std::smatch m;
    if (std::regex_search(fp.banner, m, productRx)) {
        fp.product = m[1].str();
        fp.version = m[2].str();
        fp.confidence = Confidence::High;
        fp.versionObserved = true;
        return fp;
    }
    static const std::regex genericRx(R"((?:^|[ /_-])([0-9]+\.[0-9]+(?:\.[0-9A-Za-z_-]+){0,2})(?:$|[ /_-]))");
    if (std::regex_search(fp.banner, m, genericRx)) {
        fp.version = m[1].str();
        fp.confidence = Confidence::Medium;
        fp.versionObserved = true;
    } else {
        fp.confidence = Confidence::Low;
    }
    return fp;
}

const char *confidenceName(Confidence c) noexcept {
    switch (c) {
    case Confidence::High: return "HIGH";
    case Confidence::Medium: return "MEDIUM";
    case Confidence::Low: return "LOW";
    default: return "NONE";
    }
}

std::string summarize(const ServiceFingerprint &fp) {
    std::ostringstream out;
    out << fp.service;
    if (!fp.inputValid) out << "; entrée_invalide=true";
    if (!fp.product.empty()) out << "; produit=" << fp.product;
    if (!fp.version.empty()) out << "; version_observee=" << fp.version;
    if (!fp.banner.empty()) out << "; bannière=" << fp.banner.substr(0, 180);
    out << "; VERSION_CONFIDENCE=" << confidenceName(fp.confidence);
    if (fp.confidence == Confidence::High)
        out << " (produit et motif de version reconnus; confirmer auprès de l'éditeur)";
    else if (fp.confidence == Confidence::Medium)
        out << " (motif numérique candidat non attribué avec certitude)";
    else if (fp.confidence == Confidence::Low)
        out << " (bannière reçue sans version fiable)";
    else
        out << " (bannière absente)";
    return out.str();
}
} // namespace argus::fingerprint
