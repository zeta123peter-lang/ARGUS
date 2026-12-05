#include <argus/reports/AuditComparisonReport.h>
#include <argus/core/Finding.h>
#include <sstream>

namespace argus::reports {
namespace {
std::string jsonEscape(const std::string& value) {
    std::ostringstream out;
    for (unsigned char c : value) {
        switch (c) {
        case '"': out << "\\\""; break;
        case '\\': out << "\\\\"; break;
        case '\b': out << "\\b"; break;
        case '\f': out << "\\f"; break;
        case '\n': out << "\\n"; break;
        case '\r': out << "\\r"; break;
        case '\t': out << "\\t"; break;
        default:
            if (c < 0x20) {
                const char* hex = "0123456789abcdef";
                out << "\\u00" << hex[c >> 4] << hex[c & 0x0f];
            } else out << static_cast<char>(c);
        }
    }
    return out.str();
}
std::string htmlEscape(const std::string& value) {
    std::string out;
    for (char c : value) {
        switch (c) {
        case '&': out += "&amp;"; break;
        case '<': out += "&lt;"; break;
        case '>': out += "&gt;"; break;
        case '"': out += "&quot;"; break;
        case '\'': out += "&#39;"; break;
        default: out += c;
        }
    }
    return out;
}
const char* lifecycle(correlation::Lifecycle state) {
    switch (state) {
    case correlation::Lifecycle::New: return "NEW";
    case correlation::Lifecycle::Persistent: return "PERSISTENT";
    case correlation::Lifecycle::Resolved: return "RESOLVED";
    case correlation::Lifecycle::Reappeared: return "REAPPEARED";
    }
    return "UNKNOWN";
}
void appendFindings(std::ostringstream& json, const char* key,
                    const std::vector<correlation::LifecycleChange>& findings,
                    bool& firstArray) {
    if (!firstArray) json << ',';
    firstArray = false;
    json << '\"' << key << "\":[";
    bool first = true;
    for (const auto& f : findings) {
        if (!first) json << ',';
        first = false;
        json << "{\"correlation_key\":\"" << jsonEscape(f.correlationKey)
             << "\",\"finding_id\":\"" << jsonEscape(f.findingId)
             << "\",\"severity\":\"" << core::toString(f.severity)
             << "\",\"lifecycle\":\"" << lifecycle(f.state) << "\"}";
    }
    json << ']';
}
}
ComparisonReport AuditComparisonReport::render(const comparison::ComparisonSummary& s) {
    ComparisonReport out;
    if (!s.ok || s.previousRunId <= 0 || s.currentRunId <= s.previousRunId) {
        out.error = "Comparaison invalide : impossible de générer le rapport";
        return out;
    }
    std::ostringstream j;
    j << "{\"schema\":\"argus.audit-comparison.v1\",\"previous_run_id\":" << s.previousRunId
      << ",\"current_run_id\":" << s.currentRunId << ",\"summary\":{\"new\":" << s.newCount
      << ",\"persistent\":" << s.persistentCount << ",\"resolved\":" << s.resolvedCount
      << ",\"reappeared\":" << s.reappearedCount << ",\"severity_escalations\":"
      << s.severityEscalationCount << ",\"severity_reductions\":" << s.severityReductionCount << "},\"findings\":{";
    bool first = true;
    appendFindings(j, "new", s.newFindings, first);
    appendFindings(j, "persistent", s.persistentFindings, first);
    appendFindings(j, "resolved", s.resolvedFindings, first);
    appendFindings(j, "reappeared", s.reappearedFindings, first);
    j << "},\"severity_changes\":[";
    for (std::size_t i = 0; i < s.severityChanges.size(); ++i) {
        const auto& d = s.severityChanges[i];
        if (i) j << ',';
        j << "{\"correlation_key\":\"" << jsonEscape(d.correlationKey)
          << "\",\"previous\":\"" << core::toString(d.previous)
          << "\",\"current\":\"" << core::toString(d.current)
          << "\",\"direction\":\"" << (d.escalated ? "ESCALATED" : "REDUCED") << "\"}";
    }
    j << "],\"interpretation\":\"Les transitions décrivent les observations enregistrées; elles ne constituent pas à elles seules une validation indépendante des vulnérabilités.\"}";
    out.json = j.str();

    std::ostringstream h;
    h << "<!doctype html><html lang=\"fr\"><head><meta charset=\"utf-8\"><title>ARGUS - Comparaison des audits</title>"
      << "<style>body{font-family:Arial,sans-serif;margin:32px;color:#1d2939}table{border-collapse:collapse;width:100%;margin:16px 0}th,td{border:1px solid #ccd5df;padding:8px;text-align:left}.kpi{display:inline-block;border:1px solid #ccd5df;border-radius:6px;padding:10px;margin:4px}small{color:#596579}</style></head><body>"
      << "<h1>Comparaison des audits ARGUS</h1><p>Audit précédent #" << s.previousRunId
      << " · Audit courant #" << s.currentRunId << "</p><h2>Synthèse</h2>"
      << "<div class=\"kpi\">Nouvelles : <b>" << s.newCount << "</b></div>"
      << "<div class=\"kpi\">Persistantes : <b>" << s.persistentCount << "</b></div>"
      << "<div class=\"kpi\">Résolues : <b>" << s.resolvedCount << "</b></div>"
      << "<div class=\"kpi\">Réapparues : <b>" << s.reappearedCount << "</b></div>"
      << "<h2>Évolution de la gravité</h2><p>Aggravations : <b>" << s.severityEscalationCount
      << "</b> · Réductions : <b>" << s.severityReductionCount << "</b></p><table><thead><tr><th>Clé</th><th>Avant</th><th>Après</th><th>Évolution</th></tr></thead><tbody>";
    for (const auto& d : s.severityChanges) {
        h << "<tr><td>" << htmlEscape(d.correlationKey) << "</td><td>" << core::toString(d.previous)
          << "</td><td>" << core::toString(d.current) << "</td><td>" << (d.escalated ? "Aggravation" : "Réduction") << "</td></tr>";
    }
    h << "</tbody></table><h2>Interprétation</h2><p>Les transitions décrivent les observations enregistrées; elles ne constituent pas à elles seules une validation indépendante des vulnérabilités.</p>"
      << "<small>Rapport de comparaison généré par ARGUS Professional.</small></body></html>";
    out.html = h.str();
    out.ok = true;
    return out;
}
} // namespace argus::reports
