#include <argus/snapshots/AuditSnapshotRepository.h>
#include <sqlite3.h>
#include <algorithm>
#include <map>
#include <set>
#include <utility>

namespace argus::snapshots {
namespace {
struct Stmt { sqlite3_stmt* p{}; ~Stmt(){ if(p) sqlite3_finalize(p); } };
struct Tx { sqlite3* db; bool active; explicit Tx(sqlite3* d):db(d),active(sqlite3_exec(d,"BEGIN IMMEDIATE",nullptr,nullptr,nullptr)==SQLITE_OK){} ~Tx(){if(active)sqlite3_exec(db,"ROLLBACK",nullptr,nullptr,nullptr);} bool commit(){if(!active||sqlite3_exec(db,"COMMIT",nullptr,nullptr,nullptr)!=SQLITE_OK)return false;active=false;return true;} };
bool prep(sqlite3* d,const char* q,Stmt& s){return sqlite3_prepare_v2(d,q,-1,&s.p,nullptr)==SQLITE_OK;}
void bind(sqlite3_stmt* s,int i,const std::string& v){sqlite3_bind_text(s,i,v.c_str(),static_cast<int>(v.size()),SQLITE_TRANSIENT);}
std::string col(sqlite3_stmt* s,int i){auto p=sqlite3_column_text(s,i);return p?reinterpret_cast<const char*>(p):"";}
std::string err(sqlite3* d,const char* prefix){return std::string(prefix)+": "+sqlite3_errmsg(d);}
std::string severityName(core::Severity s){return core::toString(s);}
core::Severity parseSeverity(const std::string& s){
 if(s=="LOW")return core::Severity::Low;
 if(s=="MEDIUM")return core::Severity::Medium;
 if(s=="HIGH")return core::Severity::High;
 if(s=="CRITICAL")return core::Severity::Critical;
 return core::Severity::Info;
}
bool hasColumn(sqlite3* db,const char* table,const char* name){
 Stmt q; if(!prep(db,(std::string("PRAGMA table_info(")+table+")").c_str(),q))return false;
 int rc; while((rc=sqlite3_step(q.p))==SQLITE_ROW)if(col(q.p,1)==name)return true;
 return false;
}
bool migrateColumn(sqlite3* db,const char* table,const char* name,const char* definition){
 if(hasColumn(db,table,name))return true;
 const auto sql=std::string("ALTER TABLE ")+table+" ADD COLUMN "+name+" "+definition;
 return sqlite3_exec(db,sql.c_str(),nullptr,nullptr,nullptr)==SQLITE_OK;
}
}
struct AuditSnapshotRepository::Db { sqlite3* h{}; };
AuditSnapshotRepository::AuditSnapshotRepository(std::string p):path_(std::move(p)),db_(new Db){if(sqlite3_open_v2(path_.c_str(),&db_->h,SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE|SQLITE_OPEN_FULLMUTEX,nullptr)!=SQLITE_OK){if(db_->h)sqlite3_close(db_->h);db_->h=nullptr;}else sqlite3_busy_timeout(db_->h,5000);}
AuditSnapshotRepository::~AuditSnapshotRepository(){if(db_){if(db_->h)sqlite3_close(db_->h);delete db_;}}
SnapshotResult AuditSnapshotRepository::initialize(){
 if(!db_||!db_->h)return {false,0,{},"Ouverture SQLite impossible"};
 const char* sql=R"SQL(PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL;
 CREATE TABLE IF NOT EXISTS audit_runs(id INTEGER PRIMARY KEY AUTOINCREMENT, project_id TEXT NOT NULL, started_at TEXT NOT NULL DEFAULT(strftime('%Y-%m-%dT%H:%M:%fZ','now')), finding_count INTEGER NOT NULL DEFAULT 0);
 CREATE INDEX IF NOT EXISTS idx_audit_runs_project ON audit_runs(project_id,id DESC);
 CREATE TABLE IF NOT EXISTS audit_snapshot_findings(run_id INTEGER NOT NULL REFERENCES audit_runs(id) ON DELETE CASCADE, correlation_key TEXT NOT NULL, finding_id TEXT NOT NULL, lifecycle TEXT NOT NULL CHECK(lifecycle IN('NEW','PERSISTENT','RESOLVED','REAPPEARED')), PRIMARY KEY(run_id,correlation_key));
 CREATE INDEX IF NOT EXISTS idx_snapshot_finding_id ON audit_snapshot_findings(finding_id);
 )SQL";
 if(sqlite3_exec(db_->h,sql,nullptr,nullptr,nullptr)!=SQLITE_OK) return {false,0,{},err(db_->h,"Initialisation snapshots impossible")};
 // Forward-compatible migration: older databases receive INFO as the historical default.
 if(!migrateColumn(db_->h,"audit_snapshot_findings","severity","TEXT NOT NULL DEFAULT 'INFO'") ||
    !migrateColumn(db_->h,"audit_snapshot_findings","previous_severity","TEXT"))
     return {false,0,{},err(db_->h,"Migration de sévérité impossible")};
 return {true,0,{}, {}};
}
SnapshotResult AuditSnapshotRepository::recordRun(const std::string& project,const std::vector<core::Finding>& input){
 if(!db_||!db_->h) return {false,0,{},"Base indisponible"};
 if(project.empty()||project.size()>256) return {false,0,{},"Identifiant de projet invalide"};
 struct Current { std::string id; core::Severity severity; };
 std::map<std::string,Current> current;
 for(const auto& f:input){auto n=core::normalizeFinding(f);if(!n.accepted)continue;auto key=correlation::FindingCorrelation::correlationKey(n.finding);current.emplace(std::move(key),Current{n.finding.id,n.finding.severity});}
 Tx tx(db_->h);if(!tx.active)return {false,0,{},err(db_->h,"Transaction impossible")};
 std::int64_t previous=0,older=0; Stmt runs;
 if(!prep(db_->h,"SELECT id FROM audit_runs WHERE project_id=? ORDER BY id DESC LIMIT 2",runs)) return {false,0,{},err(db_->h,"Lecture historique impossible")};
 bind(runs.p,1,project);
 if(sqlite3_step(runs.p)==SQLITE_ROW){previous=sqlite3_column_int64(runs.p,0);if(sqlite3_step(runs.p)==SQLITE_ROW)older=sqlite3_column_int64(runs.p,0);}
 struct Prior { std::string id; core::Severity severity; };
 std::map<std::string,Prior> prior; std::set<std::string> old;
 auto loadPrior=[&](){if(!previous)return true;Stmt s;if(!prep(db_->h,"SELECT correlation_key,finding_id,severity FROM audit_snapshot_findings WHERE run_id=? AND lifecycle<>'RESOLVED'",s))return false;sqlite3_bind_int64(s.p,1,previous);int rc;while((rc=sqlite3_step(s.p))==SQLITE_ROW)prior.emplace(col(s.p,0),Prior{col(s.p,1),parseSeverity(col(s.p,2))});return rc==SQLITE_DONE;};
 auto loadOlder=[&](){if(!older)return true;Stmt s;if(!prep(db_->h,"SELECT correlation_key FROM audit_snapshot_findings WHERE run_id=? AND lifecycle<>'RESOLVED'",s))return false;sqlite3_bind_int64(s.p,1,older);int rc;while((rc=sqlite3_step(s.p))==SQLITE_ROW)old.insert(col(s.p,0));return rc==SQLITE_DONE;};
 if(!loadPrior()||!loadOlder()) return {false,0,{},err(db_->h,"Chargement snapshots impossible")};
 Stmt insRun;if(!prep(db_->h,"INSERT INTO audit_runs(project_id,finding_count) VALUES(?,?)",insRun))return {false,0,{},err(db_->h,"Création audit impossible")};bind(insRun.p,1,project);sqlite3_bind_int(insRun.p,2,static_cast<int>(current.size()));if(sqlite3_step(insRun.p)!=SQLITE_DONE)return {false,0,{},err(db_->h,"Enregistrement audit impossible")};auto run=sqlite3_last_insert_rowid(db_->h);
 std::vector<correlation::LifecycleChange> changes;
 Stmt ins;if(!prep(db_->h,"INSERT INTO audit_snapshot_findings(run_id,correlation_key,finding_id,lifecycle,severity,previous_severity) VALUES(?,?,?,?,?,?)",ins))return {false,0,{},err(db_->h,"Préparation snapshot impossible")};
 for(const auto& [key,value]:current){
  auto it=prior.find(key);
  auto state=it!=prior.end()?correlation::Lifecycle::Persistent:(old.contains(key)?correlation::Lifecycle::Reappeared:correlation::Lifecycle::New);
  const char* name=correlation::FindingCorrelation::toString(state);
  sqlite3_reset(ins.p);sqlite3_clear_bindings(ins.p);sqlite3_bind_int64(ins.p,1,run);bind(ins.p,2,key);bind(ins.p,3,value.id);bind(ins.p,4,name);bind(ins.p,5,severityName(value.severity));
  if(it!=prior.end())bind(ins.p,6,severityName(it->second.severity));else sqlite3_bind_null(ins.p,6);
  if(sqlite3_step(ins.p)!=SQLITE_DONE)return {false,0,{},err(db_->h,"Écriture snapshot impossible")};
  correlation::LifecycleChange change{key,state,value.id,value.severity,std::nullopt};change.severity=value.severity;if(it!=prior.end())change.previousSeverity=it->second.severity;changes.push_back(std::move(change));
 }
 for(const auto& [key,priorFinding]:prior) if(!current.contains(key)){
  changes.push_back({key,correlation::Lifecycle::Resolved,priorFinding.id,priorFinding.severity,priorFinding.severity});
 }
 // Persist resolved transitions too, preserving the last known severity.
 for(const auto& c:changes)if(c.state==correlation::Lifecycle::Resolved){sqlite3_reset(ins.p);sqlite3_clear_bindings(ins.p);sqlite3_bind_int64(ins.p,1,run);bind(ins.p,2,c.correlationKey);bind(ins.p,3,c.findingId);bind(ins.p,4,"RESOLVED");bind(ins.p,5,severityName(c.severity));if(c.previousSeverity)bind(ins.p,6,severityName(*c.previousSeverity));else sqlite3_bind_null(ins.p,6);if(sqlite3_step(ins.p)!=SQLITE_DONE)return {false,0,{},err(db_->h,"Écriture résolution impossible")};}
 if(!tx.commit()) return {false,0,{},err(db_->h,"Validation transaction impossible")};
 return {true,run,std::move(changes),{}};
}
std::size_t AuditSnapshotRepository::runCount(const std::string& project,std::string* error)const{if(!db_||!db_->h){if(error)*error="Base indisponible";return 0;}Stmt s;if(!prep(db_->h,"SELECT COUNT(*) FROM audit_runs WHERE project_id=?",s)){if(error)*error=err(db_->h,"Comptage impossible");return 0;}bind(s.p,1,project);if(sqlite3_step(s.p)!=SQLITE_ROW){if(error)*error=err(db_->h,"Comptage impossible");return 0;}return static_cast<std::size_t>(sqlite3_column_int64(s.p,0));}
std::vector<SnapshotResult> AuditSnapshotRepository::recentRuns(const std::string& project,std::size_t limit,std::string* error) const {
 std::vector<SnapshotResult> result;
 if(!db_||!db_->h){if(error)*error="Base indisponible";return result;}
 if(project.empty()||project.size()>256||limit==0||limit>500){if(error)*error="Paramètres d'historique invalides";return result;}
 Stmt runs;if(!prep(db_->h,"SELECT id FROM audit_runs WHERE project_id=? ORDER BY id DESC LIMIT ?",runs)){if(error)*error=err(db_->h,"Préparation historique impossible");return result;}
 bind(runs.p,1,project);sqlite3_bind_int64(runs.p,2,static_cast<sqlite3_int64>(limit));std::vector<std::int64_t> ids;int rc;
 while((rc=sqlite3_step(runs.p))==SQLITE_ROW)ids.push_back(sqlite3_column_int64(runs.p,0));
 if(rc!=SQLITE_DONE){if(error)*error=err(db_->h,"Lecture historique impossible");return {};}
 for(const auto id:ids){SnapshotResult item;item.ok=true;item.runId=id;Stmt rows;
  if(!prep(db_->h,"SELECT correlation_key,finding_id,lifecycle,severity,previous_severity FROM audit_snapshot_findings WHERE run_id=? ORDER BY correlation_key",rows)){if(error)*error=err(db_->h,"Préparation transitions impossible");return {};}
  sqlite3_bind_int64(rows.p,1,id);
  while((rc=sqlite3_step(rows.p))==SQLITE_ROW){const auto stateText=col(rows.p,2);correlation::Lifecycle state;
   if(stateText=="NEW")state=correlation::Lifecycle::New;else if(stateText=="PERSISTENT")state=correlation::Lifecycle::Persistent;else if(stateText=="RESOLVED")state=correlation::Lifecycle::Resolved;else if(stateText=="REAPPEARED")state=correlation::Lifecycle::Reappeared;else{if(error)*error="État de cycle de vie inconnu dans l'historique";return {};}
   correlation::LifecycleChange change{col(rows.p,0),state,col(rows.p,1),core::Severity::Info,std::nullopt};change.severity=parseSeverity(col(rows.p,3));if(sqlite3_column_type(rows.p,4)!=SQLITE_NULL)change.previousSeverity=parseSeverity(col(rows.p,4));item.changes.push_back(std::move(change));
  }
  if(rc!=SQLITE_DONE){if(error)*error=err(db_->h,"Lecture transitions impossible");return {};}result.push_back(std::move(item));
 }
 if(error) error->clear();
 return result;
}
}
