#include <argus/correlation/FindingCorrelation.h>
#include <algorithm>
#include <cctype>
#include <map>
#include <set>
#include <tuple>
#include <cstdint>
#include <iomanip>
#include <sstream>

namespace argus::correlation {
namespace {
std::string trim(std::string s) {
    const auto first = std::find_if_not(s.begin(), s.end(), [](unsigned char c){ return std::isspace(c); });
    const auto last = std::find_if_not(s.rbegin(), s.rend(), [](unsigned char c){ return std::isspace(c); }).base();
    return first >= last ? std::string{} : std::string(first, last);
}
std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c){ return static_cast<char>(std::tolower(c)); });
    return s;
}
std::string correlatedId(const std::string& key) {
    std::uint64_t h = 14695981039346656037ull;
    for (unsigned char c : key) { h ^= c; h *= 1099511628211ull; }
    std::ostringstream out; out << "COR-" << std::uppercase << std::hex << std::setw(16) << std::setfill('0') << h;
    return out.str();
}
int rank(core::Severity s) { return static_cast<int>(s); }
int rank(core::Confidence c) { return static_cast<int>(c); }
int rank(core::Verification v) { return static_cast<int>(v); }
void mergeEvidence(std::vector<core::Evidence>& into, const std::vector<core::Evidence>& from) {
    for (const auto& e : from) {
        const auto duplicate = std::find_if(into.begin(), into.end(), [&](const auto& x) {
            if (!e.sha256.empty() && !x.sha256.empty()) return e.sha256 == x.sha256;
            return std::tie(e.kind,e.summary,e.artifactPath) == std::tie(x.kind,x.summary,x.artifactPath);
        });
        if (duplicate == into.end() && into.size() < 100) into.push_back(e);
    }
}
void mergeReferences(std::vector<std::string>& into, const std::vector<std::string>& from) {
    for (const auto& r : from) if (!r.empty() && std::find(into.begin(), into.end(), r) == into.end() && into.size() < 50) into.push_back(r);
}
std::map<std::string, core::Finding> index(const std::vector<core::Finding>& items) {
    std::map<std::string, core::Finding> out;
    for (const auto& raw : items) {
        auto n = core::normalizeFinding(raw);
        if (n.accepted) out.emplace(FindingCorrelation::correlationKey(n.finding), std::move(n.finding));
    }
    return out;
}
}

std::string FindingCorrelation::correlationKey(const core::Finding& raw) {
    auto n = core::normalizeFinding(raw);
    const auto& f = n.finding;
    const std::string identity = !f.cwe.empty() ? lower(f.cwe) : lower(trim(f.title));
    // Length-prefix fields to avoid delimiter-collision ambiguity.
    const auto field = [](const std::string& s){ return std::to_string(s.size()) + ":" + s; };
    return field(lower(trim(f.asset))) + field(trim(f.endpoint)) + field(identity);
}

CorrelationResult FindingCorrelation::correlate(const std::vector<core::Finding>& current,
                                                  const std::vector<core::Finding>& previous,
                                                  const std::vector<core::Finding>& beforePrevious) const {
    CorrelationResult result;
    std::map<std::string, std::size_t> positions;
    for (const auto& raw : current) {
        auto normalized = core::normalizeFinding(raw);
        if (!normalized.accepted) continue;
        auto f = std::move(normalized.finding);
        const auto key = correlationKey(f);
        const auto found = positions.find(key);
        if (found == positions.end()) {
            CorrelatedFinding item;
            item.finding = std::move(f);
            item.finding.id = correlatedId(key);
            item.sourceModules.push_back(item.finding.sourceModule);
            positions.emplace(key, result.findings.size());
            result.findings.push_back(std::move(item));
            continue;
        }
        auto& target = result.findings[found->second];
        ++target.mergedCount;
        if (std::find(target.sourceModules.begin(), target.sourceModules.end(), f.sourceModule) == target.sourceModules.end())
            target.sourceModules.push_back(f.sourceModule);
        if (rank(f.severity) > rank(target.finding.severity)) target.finding.severity = f.severity;
        if (rank(f.confidence) > rank(target.finding.confidence)) target.finding.confidence = f.confidence;
        if (rank(f.verification) > rank(target.finding.verification)) target.finding.verification = f.verification;
        if (f.cvss && (!target.finding.cvss || *f.cvss > *target.finding.cvss)) target.finding.cvss = f.cvss;
        if (target.finding.description.empty() && !f.description.empty()) target.finding.description = f.description;
        if (target.finding.cve.empty()) target.finding.cve = f.cve;
        mergeEvidence(target.finding.evidence, f.evidence);
        mergeReferences(target.finding.references, f.references);
    }

    const auto prior = index(previous);
    const auto older = index(beforePrevious);
    std::set<std::string> currentKeys;
    for (const auto& item : result.findings) {
        const auto key = correlationKey(item.finding);
        currentKeys.insert(key);
        const auto p = prior.find(key);
        const auto o = older.find(key);
        const auto state = p != prior.end() ? Lifecycle::Persistent : (o != older.end() ? Lifecycle::Reappeared : Lifecycle::New);
        {
            LifecycleChange change{key, state, item.finding.id, item.finding.severity, std::nullopt};
            if (p != prior.end()) change.previousSeverity = p->second.severity;
            result.lifecycle.push_back(std::move(change));
        }
    }
    for (const auto& [key, finding] : prior) {
        if (!currentKeys.contains(key))
            result.lifecycle.push_back({key, Lifecycle::Resolved, finding.id, finding.severity, finding.severity});
    }
    return result;
}

const char* FindingCorrelation::toString(Lifecycle state) noexcept {
    switch (state) {
        case Lifecycle::New: return "NEW";
        case Lifecycle::Persistent: return "PERSISTENT";
        case Lifecycle::Resolved: return "RESOLVED";
        case Lifecycle::Reappeared: return "REAPPEARED";
    }
    return "NEW";
}
} // namespace argus::correlation
