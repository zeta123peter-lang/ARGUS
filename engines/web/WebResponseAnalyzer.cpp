#include "WebResponseAnalyzer.h"
#include <algorithm>
#include <cctype>

namespace argus::web {
namespace {
std::string lower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return value;
}
bool hasToken(const std::string &value, const std::string &token) {
    const std::string v = lower(value), t = lower(token);
    std::size_t pos = 0;
    while ((pos = v.find(t, pos)) != std::string::npos) {
        const bool left = pos == 0 || v[pos - 1] == ';' || v[pos - 1] == ',' || std::isspace(static_cast<unsigned char>(v[pos - 1]));
        const std::size_t end = pos + t.size();
        const bool right = end == v.size() || v[end] == ';' || v[end] == ',' || std::isspace(static_cast<unsigned char>(v[end]));
        if (left && right) return true;
        pos = end;
    }
    return false;
}
}

std::vector<HeaderFinding> WebResponseAnalyzer::analyze(const Headers &input, bool https) {
    Headers h;
    for (const auto &[name, value] : input) h[lower(name)] = value;
    std::vector<HeaderFinding> out;
    const auto missing = [&](const char *name, const char *code, const char *remediation) {
        if (!h.count(name)) out.push_back({code, "Low", std::string("En-tête absent : ") + name, remediation});
    };
    missing("content-security-policy", "CSP_MISSING", "Définir une CSP adaptée aux ressources et scripts réellement utilisés.");
    missing("x-content-type-options", "NOSNIFF_MISSING", "Définir X-Content-Type-Options: nosniff.");
    missing("referrer-policy", "REFERRER_POLICY_MISSING", "Définir une politique Referrer-Policy explicite.");
    missing("permissions-policy", "PERMISSIONS_POLICY_MISSING", "Restreindre les fonctionnalités navigateur non nécessaires.");
    if (https) missing("strict-transport-security", "HSTS_MISSING", "Activer HSTS après validation HTTPS de tous les hôtes concernés.");

    const auto cookies = h.find("set-cookie");
    if (cookies != h.end()) {
        const std::string c = lower(cookies->second);
        if (c.find("secure") == std::string::npos)
            out.push_back({"COOKIE_SECURE_MISSING", "Medium", "Attribut Secure non observé sur l'en-tête Set-Cookie analysé.", "Ajouter Secure aux cookies transmis uniquement via HTTPS."});
        if (!hasToken(c, "httponly"))
            out.push_back({"COOKIE_HTTPONLY_MISSING", "Low", "Attribut HttpOnly non observé sur l'en-tête Set-Cookie analysé.", "Ajouter HttpOnly aux cookies de session qui ne nécessitent pas d'accès JavaScript."});
        if (c.find("samesite") == std::string::npos)
            out.push_back({"COOKIE_SAMESITE_MISSING", "Low", "Attribut SameSite non observé sur l'en-tête Set-Cookie analysé.", "Définir SameSite=Lax ou Strict selon les flux d'authentification."});
    }
    const auto server = h.find("server");
    if (server != h.end() && !server->second.empty())
        out.push_back({"SERVER_HEADER_EXPOSED", "Info", "Bannière Server présente; sa valeur n'est pas reproduite dans le rapport.", "Réduire les détails de version exposés si cela ne perturbe pas l'exploitation."});
    const auto powered = h.find("x-powered-by");
    if (powered != h.end() && !powered->second.empty())
        out.push_back({"X_POWERED_BY_EXPOSED", "Low", "En-tête X-Powered-By présent; sa valeur n'est pas reproduite.", "Supprimer ou réduire les informations de plateforme exposées."});
    return out;
}
}
