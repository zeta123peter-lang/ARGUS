#include <argus/persistence/UnifiedFindingRepository.h>
#include <sqlite3.h>
#include <memory>
#include <sstream>
#include <utility>
#include <filesystem>

namespace argus::persistence {
namespace {
struct Statement {
    sqlite3_stmt* value{};
    ~Statement() { if (value) sqlite3_finalize(value); }
    Statement() = default;
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;
};
struct Transaction {
    sqlite3* db{}; bool active{false};
    explicit Transaction(sqlite3* handle) : db(handle) { active = sqlite3_exec(db, "BEGIN IMMEDIATE", nullptr, nullptr, nullptr) == SQLITE_OK; }
    ~Transaction() { if (active) sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr); }
    bool commit() { if (!active) return false; if (sqlite3_exec(db, "COMMIT", nullptr, nullptr, nullptr) != SQLITE_OK) return false; active = false; return true; }
};
std::string dbError(sqlite3* db, const std::string& prefix) { return prefix + ": " + (db ? sqlite3_errmsg(db) : "database unavailable"); }
bool prepare(sqlite3* db, const char* sql, Statement& s) { return sqlite3_prepare_v2(db, sql, -1, &s.value, nullptr) == SQLITE_OK; }
void bindText(sqlite3_stmt* s, int index, const std::string& v) { sqlite3_bind_text(s, index, v.c_str(), static_cast<int>(v.size()), SQLITE_TRANSIENT); }
std::string columnText(sqlite3_stmt* s, int col) { const auto* p = sqlite3_column_text(s, col); return p ? reinterpret_cast<const char*>(p) : ""; }
int stepDone(sqlite3_stmt* s) { return sqlite3_step(s) == SQLITE_DONE; }
}

struct UnifiedFindingRepository::Database { sqlite3* handle{}; };
UnifiedFindingRepository::UnifiedFindingRepository(std::string path) : databasePath_(std::move(path)), db_(new Database) {
    if (sqlite3_open_v2(databasePath_.c_str(), &db_->handle, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nullptr) != SQLITE_OK) {
        if (db_->handle) { sqlite3_close(db_->handle); }
        db_->handle = nullptr;
    } else {
        sqlite3_busy_timeout(db_->handle, 5000);
    }
}
UnifiedFindingRepository::~UnifiedFindingRepository() { if (db_) { if (db_->handle) sqlite3_close(db_->handle); delete db_; } }

RepositoryResult UnifiedFindingRepository::initialize() {
    if (!db_ || !db_->handle) return {false, "Impossible d'ouvrir la base SQLite: " + databasePath_};
    std::error_code directoryError;
    const std::filesystem::path dbPath(databasePath_);
    if (databasePath_ != ":memory:" && dbPath.has_parent_path())
        std::filesystem::create_directories(dbPath.parent_path(), directoryError);
    if (directoryError) return {false, "Création du dossier de base impossible: " + directoryError.message()};
    const char* schema = R"SQL(
PRAGMA foreign_keys=ON;
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS unified_finding_meta (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL);
INSERT OR IGNORE INTO unified_finding_meta(key,value) VALUES('schema_version','1');
CREATE TABLE IF NOT EXISTS unified_findings (
 id TEXT PRIMARY KEY NOT NULL, title TEXT NOT NULL, description TEXT NOT NULL,
 asset TEXT NOT NULL, endpoint TEXT NOT NULL, source_module TEXT NOT NULL,
 cwe TEXT NOT NULL, cve TEXT NOT NULL, severity TEXT NOT NULL,
 confidence TEXT NOT NULL, verification TEXT NOT NULL, cvss REAL,
 created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE TABLE IF NOT EXISTS unified_finding_evidence (
 finding_id TEXT NOT NULL REFERENCES unified_findings(id) ON DELETE CASCADE,
 ordinal INTEGER NOT NULL, kind TEXT NOT NULL, summary TEXT NOT NULL,
 artifact_path TEXT NOT NULL, sha256 TEXT NOT NULL,
 PRIMARY KEY(finding_id, ordinal)
);
CREATE TABLE IF NOT EXISTS unified_evidence_history (
 sequence INTEGER PRIMARY KEY AUTOINCREMENT,
 finding_id TEXT NOT NULL REFERENCES unified_findings(id) ON DELETE CASCADE,
 recorded_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
 kind TEXT NOT NULL, summary TEXT NOT NULL, artifact_path TEXT NOT NULL,
 sha256 TEXT NOT NULL,
 UNIQUE(finding_id, artifact_path, sha256)
);
CREATE INDEX IF NOT EXISTS idx_unified_evidence_history_finding ON unified_evidence_history(finding_id, sequence);
CREATE TABLE IF NOT EXISTS unified_finding_references (
 finding_id TEXT NOT NULL REFERENCES unified_findings(id) ON DELETE CASCADE,
 ordinal INTEGER NOT NULL, uri TEXT NOT NULL,
 PRIMARY KEY(finding_id, ordinal)
);
CREATE INDEX IF NOT EXISTS idx_unified_findings_asset ON unified_findings(asset);
CREATE INDEX IF NOT EXISTS idx_unified_findings_severity ON unified_findings(severity);
)SQL";
    char* message = nullptr;
    if (sqlite3_exec(db_->handle, schema, nullptr, nullptr, &message) != SQLITE_OK) {
        std::string error = message ? message : sqlite3_errmsg(db_->handle); sqlite3_free(message); return {false, error};
    }
    return {true, {}};
}

RepositoryResult UnifiedFindingRepository::save(const core::Finding& input) {
    if (!db_ || !db_->handle) return {false, "Base SQLite indisponible"};
    auto normalized = core::normalizeFinding(input);
    if (!normalized.accepted) {
        std::ostringstream out; out << "Finding rejeté par le contrat commun";
        for (const auto& issue : normalized.issues) out << "; " << issue.field << ": " << issue.message;
        return {false, out.str()};
    }
    const auto& f = normalized.finding; Transaction tx(db_->handle);
    if (!tx.active) return {false, dbError(db_->handle, "Début de transaction impossible")};
    Statement parent;
    const char* upsert = "INSERT INTO unified_findings(id,title,description,asset,endpoint,source_module,cwe,cve,severity,confidence,verification,cvss) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET title=excluded.title,description=excluded.description,asset=excluded.asset,endpoint=excluded.endpoint,source_module=excluded.source_module,cwe=excluded.cwe,cve=excluded.cve,severity=excluded.severity,confidence=excluded.confidence,verification=excluded.verification,cvss=excluded.cvss";
    if (!prepare(db_->handle, upsert, parent)) return {false, dbError(db_->handle, "Préparation finding impossible")};
    bindText(parent.value,1,f.id); bindText(parent.value,2,f.title); bindText(parent.value,3,f.description); bindText(parent.value,4,f.asset); bindText(parent.value,5,f.endpoint); bindText(parent.value,6,f.sourceModule); bindText(parent.value,7,f.cwe); bindText(parent.value,8,f.cve); bindText(parent.value,9,core::toString(f.severity)); bindText(parent.value,10,core::toString(f.confidence)); bindText(parent.value,11,core::toString(f.verification));
    if (f.cvss) sqlite3_bind_double(parent.value,12,*f.cvss); else sqlite3_bind_null(parent.value,12);
    if (!stepDone(parent.value)) return {false, dbError(db_->handle, "Écriture finding impossible")};
    Statement delE, delR;
    if (!prepare(db_->handle,"DELETE FROM unified_finding_evidence WHERE finding_id=?",delE) || !prepare(db_->handle,"DELETE FROM unified_finding_references WHERE finding_id=?",delR)) return {false,dbError(db_->handle,"Préparation remplacement des pièces impossible")};
    bindText(delE.value,1,f.id); if (!stepDone(delE.value)) return {false,dbError(db_->handle,"Suppression anciennes preuves impossible")};
    bindText(delR.value,1,f.id); if (!stepDone(delR.value)) return {false,dbError(db_->handle,"Suppression anciennes références impossible")};
    for (std::size_t i=0;i<f.evidence.size();++i) {
        Statement s; if (!prepare(db_->handle,"INSERT INTO unified_finding_evidence(finding_id,ordinal,kind,summary,artifact_path,sha256) VALUES(?,?,?,?,?,?)",s)) return {false,dbError(db_->handle,"Préparation preuve impossible")};
        bindText(s.value,1,f.id); sqlite3_bind_int64(s.value,2,static_cast<sqlite3_int64>(i)); bindText(s.value,3,f.evidence[i].kind); bindText(s.value,4,f.evidence[i].summary); bindText(s.value,5,f.evidence[i].artifactPath); bindText(s.value,6,f.evidence[i].sha256);
        if (!stepDone(s.value)) return {false,dbError(db_->handle,"Écriture preuve impossible")};
        const auto& evidence = f.evidence[i];
        // Keep an append-only record for each distinct file-backed evidence version.
        // Text-only legacy evidence intentionally stays out of this cryptographic history.
        if (!evidence.artifactPath.empty() && evidence.sha256.size() == 64) {
            Statement history;
            if (!prepare(db_->handle, "INSERT OR IGNORE INTO unified_evidence_history(finding_id,kind,summary,artifact_path,sha256) VALUES(?,?,?,?,?)", history))
                return {false, dbError(db_->handle, "Préparation historique de preuve impossible")};
            bindText(history.value, 1, f.id); bindText(history.value, 2, evidence.kind);
            bindText(history.value, 3, evidence.summary); bindText(history.value, 4, evidence.artifactPath);
            bindText(history.value, 5, evidence.sha256);
            if (!stepDone(history.value)) return {false, dbError(db_->handle, "Archivage historique de preuve impossible")};
        }
    }
    for (std::size_t i=0;i<f.references.size();++i) {
        Statement s; if (!prepare(db_->handle,"INSERT INTO unified_finding_references(finding_id,ordinal,uri) VALUES(?,?,?)",s)) return {false,dbError(db_->handle,"Préparation référence impossible")};
        bindText(s.value,1,f.id); sqlite3_bind_int64(s.value,2,static_cast<sqlite3_int64>(i)); bindText(s.value,3,f.references[i]);
        if (!stepDone(s.value)) return {false,dbError(db_->handle,"Écriture référence impossible")};
    }
    if (!tx.commit()) return {false,dbError(db_->handle,"Validation transaction impossible")};
    return {true,{}};
}

std::optional<core::Finding> UnifiedFindingRepository::findById(const std::string& id, std::string* error) const {
    if (!db_ || !db_->handle) { if(error)*error="Base SQLite indisponible"; return std::nullopt; }
    Statement s; if(!prepare(db_->handle,"SELECT id,title,description,asset,endpoint,source_module,cwe,cve,severity,confidence,verification,cvss FROM unified_findings WHERE id=?",s)){if(error)*error=dbError(db_->handle,"Lecture impossible");return std::nullopt;}
    bindText(s.value,1,id); int rc=sqlite3_step(s.value); if(rc==SQLITE_DONE)return std::nullopt; if(rc!=SQLITE_ROW){if(error)*error=dbError(db_->handle,"Lecture finding impossible");return std::nullopt;}
    core::Finding f; f.id=columnText(s.value,0); f.title=columnText(s.value,1); f.description=columnText(s.value,2); f.asset=columnText(s.value,3); f.endpoint=columnText(s.value,4); f.sourceModule=columnText(s.value,5); f.cwe=columnText(s.value,6); f.cve=columnText(s.value,7);
    const auto sev=columnText(s.value,8), conf=columnText(s.value,9), ver=columnText(s.value,10);
    f.severity=sev=="CRITICAL"?core::Severity::Critical:sev=="HIGH"?core::Severity::High:sev=="MEDIUM"?core::Severity::Medium:sev=="LOW"?core::Severity::Low:core::Severity::Info;
    f.confidence=conf=="CONFIRMED"?core::Confidence::Confirmed:conf=="HIGH"?core::Confidence::High:conf=="MEDIUM"?core::Confidence::Medium:core::Confidence::Low;
    f.verification=ver=="VALIDATED"?core::Verification::Validated:ver=="REPRODUCED"?core::Verification::Reproduced:ver=="SUSPECTED"?core::Verification::Suspected:core::Verification::Informational;
    if(sqlite3_column_type(s.value,11)!=SQLITE_NULL)f.cvss=sqlite3_column_double(s.value,11);
    Statement e; if(!prepare(db_->handle,"SELECT kind,summary,artifact_path,sha256 FROM unified_finding_evidence WHERE finding_id=? ORDER BY ordinal",e)){if(error)*error=dbError(db_->handle,"Lecture preuves impossible");return std::nullopt;} bindText(e.value,1,id); while((rc=sqlite3_step(e.value))==SQLITE_ROW)f.evidence.push_back({columnText(e.value,0),columnText(e.value,1),columnText(e.value,2),columnText(e.value,3)}); if(rc!=SQLITE_DONE){if(error)*error=dbError(db_->handle,"Lecture preuves impossible");return std::nullopt;}
    Statement r; if(!prepare(db_->handle,"SELECT uri FROM unified_finding_references WHERE finding_id=? ORDER BY ordinal",r)){if(error)*error=dbError(db_->handle,"Lecture références impossible");return std::nullopt;} bindText(r.value,1,id); while((rc=sqlite3_step(r.value))==SQLITE_ROW)f.references.push_back(columnText(r.value,0)); if(rc!=SQLITE_DONE){if(error)*error=dbError(db_->handle,"Lecture références impossible");return std::nullopt;}
    return f;
}

std::vector<core::Finding> UnifiedFindingRepository::listAll(std::string* error) const {
    std::vector<core::Finding> result; if(!db_||!db_->handle){if(error)*error="Base SQLite indisponible";return result;}
    Statement s; if(!prepare(db_->handle,"SELECT id FROM unified_findings ORDER BY created_at,id",s)){if(error)*error=dbError(db_->handle,"Liste impossible");return result;}
    int rc; while((rc=sqlite3_step(s.value))==SQLITE_ROW){auto f=findById(columnText(s.value,0),error);if(f)result.push_back(std::move(*f));} if(rc!=SQLITE_DONE&&error)*error=dbError(db_->handle,"Liste impossible"); return result;
}
RepositoryResult UnifiedFindingRepository::erase(const std::string& id) {
    if (!db_ || !db_->handle) return {false, "Base SQLite indisponible"};
    Statement s;
    if (!prepare(db_->handle, "DELETE FROM unified_findings WHERE id=?", s)) return {false, dbError(db_->handle, "Préparation suppression impossible")};
    bindText(s.value, 1, id);
    if (!stepDone(s.value)) return {false, dbError(db_->handle, "Suppression impossible")};
    return {true, {}};
}
std::optional<std::size_t> UnifiedFindingRepository::count(std::string* error) const {
    if(!db_||!db_->handle){if(error)*error="Base SQLite indisponible";return std::nullopt;} Statement s; if(!prepare(db_->handle,"SELECT COUNT(*) FROM unified_findings",s)){if(error)*error=dbError(db_->handle,"Comptage impossible");return std::nullopt;} if(sqlite3_step(s.value)!=SQLITE_ROW){if(error)*error=dbError(db_->handle,"Comptage impossible");return std::nullopt;} return static_cast<std::size_t>(sqlite3_column_int64(s.value,0));
}

std::vector<EvidenceHistoryEntry> UnifiedFindingRepository::evidenceHistory(const std::string& findingId, std::string* error) const {
    std::vector<EvidenceHistoryEntry> result;
    if (!db_ || !db_->handle) { if (error) *error = "Base SQLite indisponible"; return result; }
    Statement s;
    const char* sql = "SELECT sequence, finding_id, recorded_at, kind, summary, artifact_path, sha256 FROM unified_evidence_history WHERE finding_id=? ORDER BY sequence";
    if (!prepare(db_->handle, sql, s)) { if (error) *error = dbError(db_->handle, "Lecture historique de preuves impossible"); return result; }
    bindText(s.value, 1, findingId);
    int rc;
    while ((rc = sqlite3_step(s.value)) == SQLITE_ROW) {
        EvidenceHistoryEntry entry;
        entry.sequence = sqlite3_column_int64(s.value, 0);
        entry.findingId = columnText(s.value, 1);
        entry.recordedAt = columnText(s.value, 2);
        entry.evidence = {columnText(s.value, 3), columnText(s.value, 4), columnText(s.value, 5), columnText(s.value, 6)};
        result.push_back(std::move(entry));
    }
    if (rc != SQLITE_DONE && error) *error = dbError(db_->handle, "Lecture historique de preuves impossible");
    return result;
}
} // namespace argus::persistence
