#include <argus/evidence/EvidenceAccessJournal.h>
#include <openssl/evp.h>
#include <array>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>

namespace fs = std::filesystem;
namespace argus::evidence {
namespace {
constexpr const char* zeroHash = "0000000000000000000000000000000000000000000000000000000000000000";
bool safeField(const std::string& s, std::size_t max) {
    if (s.empty() || s.size() > max) return false;
    for (unsigned char c : s) if (c < 0x20 || c == 0x7f) return false;
    return true;
}
bool validDigest(const std::string& s) {
    if (s.size() != 64) return false;
    for (unsigned char c : s) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    return true;
}
std::string digest(const std::string& value) {
    std::array<unsigned char, EVP_MAX_MD_SIZE> out{}; unsigned int n = 0;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new(); if (!ctx) return {};
    const bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1 &&
        EVP_DigestUpdate(ctx, value.data(), value.size()) == 1 &&
        EVP_DigestFinal_ex(ctx, out.data(), &n) == 1;
    EVP_MD_CTX_free(ctx); if (!ok || n != 32) return {};
    std::ostringstream hex; hex << std::hex << std::setfill('0');
    for (unsigned int i = 0; i < n; ++i) hex << std::setw(2) << static_cast<unsigned int>(out[i]);
    return hex.str();
}
std::string nowUtc() {
    const auto now = std::chrono::system_clock::now(); const std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    std::ostringstream out; out << std::put_time(&tm, "%Y-%m-%dT%H:%M:%SZ"); return out.str();
}
std::string payload(const EvidenceJournalEvent& e) {
    return e.timestampUtc + '\t' + e.actor + '\t' + e.action + '\t' + e.artifactSha256 + '\t' + e.previousHash;
}
}
EvidenceAccessJournal::EvidenceAccessJournal(std::string path) : path_(std::move(path)) {}
JournalResult EvidenceAccessJournal::verify() const {
    if (path_.empty()) return {false, 0, {}, "Chemin du journal manquant"};
    std::ifstream in(path_, std::ios::binary); if (!in) {
        if (!fs::exists(path_)) return {true, 0, zeroHash, {}};
        return {false, 0, {}, "Ouverture du journal impossible"};
    }
    std::string line, previous = zeroHash; std::size_t count = 0;
    while (std::getline(in, line)) {
        if (line.empty()) return {false, count, previous, "Ligne vide dans le journal"};
        std::array<std::string, 6> fields; std::size_t start = 0;
        for (std::size_t i = 0; i < 5; ++i) { const auto p = line.find('\t', start); if (p == std::string::npos) return {false,count,previous,"Enregistrement mal formé"}; fields[i] = line.substr(start,p-start); start=p+1; }
        if (line.find('\t', start) != std::string::npos) return {false,count,previous,"Enregistrement mal formé"};
        fields[5] = line.substr(start);
        if (!safeField(fields[0], 32) || !safeField(fields[1], 128) || !safeField(fields[2], 64) ||
            !validDigest(fields[3]) || fields[4] != previous || !validDigest(fields[5]))
            return {false,count,previous,"Chaîne de preuve invalide"};
        EvidenceJournalEvent e{fields[0],fields[1],fields[2],fields[3],fields[4],fields[5]};
        if (digest(payload(e)) != e.recordHash) return {false,count,previous,"Empreinte de journal invalide"};
        previous = e.recordHash; ++count;
    }
    if (!in.eof()) return {false,count,previous,"Lecture du journal interrompue"};
    return {true,count,previous,{}};
}
JournalHistoryResult EvidenceAccessJournal::history(std::size_t limit) const {
    if (limit == 0 || limit > 10000) return {false, {}, "Limite d'historique invalide (1 à 10000)"};
    const auto integrity = verify();
    if (!integrity) return {false, {}, integrity.error};
    std::ifstream in(path_, std::ios::binary);
    if (!in) {
        if (!fs::exists(path_)) return {true, {}, {}};
        return {false, {}, "Ouverture du journal impossible"};
    }
    std::vector<EvidenceJournalEvent> events;
    std::string line;
    while (std::getline(in, line)) {
        std::array<std::string, 6> fields; std::size_t start = 0;
        for (std::size_t i = 0; i < 5; ++i) {
            const auto pos = line.find('\t', start);
            if (pos == std::string::npos) return {false, {}, "Enregistrement mal formé"};
            fields[i] = line.substr(start, pos - start); start = pos + 1;
        }
        fields[5] = line.substr(start);
        events.push_back({fields[0], fields[1], fields[2], fields[3], fields[4], fields[5]});
    }
    if (!in.eof()) return {false, {}, "Lecture du journal interrompue"};
    if (events.size() > limit) events.erase(events.begin(), events.end() - static_cast<std::ptrdiff_t>(limit));
    return {true, std::move(events), {}};
}

JournalResult EvidenceAccessJournal::append(const std::string& actor, const std::string& action,
                                             const std::string& artifactSha256) const {
    if (path_.empty() || !safeField(actor,128) || !safeField(action,64) || !validDigest(artifactSha256))
        return {false,0,{},"Acteur, action ou empreinte invalide"};
    const auto current = verify(); if (!current) return current;
    std::error_code ec; const fs::path p(path_);
    if (!p.parent_path().empty()) fs::create_directories(p.parent_path(),ec);
    if (ec) return {false,current.verifiedRecords,current.headHash,"Création du dossier du journal impossible"};
    EvidenceJournalEvent e{nowUtc(),actor,action,artifactSha256,current.headHash,{}};
    e.recordHash = digest(payload(e)); if (e.recordHash.empty()) return {false,current.verifiedRecords,current.headHash,"Calcul SHA-256 impossible"};
    std::ofstream out(path_,std::ios::binary|std::ios::app); if (!out) return {false,current.verifiedRecords,current.headHash,"Ouverture en ajout impossible"};
    out << payload(e) << '\t' << e.recordHash << '\n'; out.flush();
    if (!out) return {false,current.verifiedRecords,current.headHash,"Écriture du journal interrompue"};
    return {true,current.verifiedRecords+1,e.recordHash,{}};
}
}
