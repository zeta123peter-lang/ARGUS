#include <argus/snapshots/AuditSnapshotRepository.h>
#include <cassert>
#include <filesystem>
#include <iostream>
#include <sqlite3.h>
using namespace argus;
static core::Finding f(std::string id,std::string title="SQL injection",core::Severity severity=core::Severity::High){core::Finding x;x.id=id;x.title=title;x.asset="lab.local";x.endpoint="/api/items";x.sourceModule="web";x.cwe="CWE-89";x.severity=severity;x.confidence=core::Confidence::High;x.verification=core::Verification::Suspected;return x;}
int main(){auto path=(std::filesystem::temp_directory_path()/"argus_snapshot_576.sqlite").string();std::filesystem::remove(path);snapshots::AuditSnapshotRepository repo(path);assert(repo.initialize());
 auto a=repo.recordRun("lab",{f("F-1")});assert(a&&a.changes.size()==1&&a.changes[0].state==correlation::Lifecycle::New);
 auto b=repo.recordRun("lab",{f("F-1","SQL injection",core::Severity::Critical)});assert(b&&b.changes[0].state==correlation::Lifecycle::Persistent);assert(b.changes[0].previousSeverity==core::Severity::High&&b.changes[0].severity==core::Severity::Critical);
 auto c=repo.recordRun("lab",{});assert(c&&c.changes.size()==1&&c.changes[0].state==correlation::Lifecycle::Resolved&&c.changes[0].findingId=="F-1");
 auto d=repo.recordRun("lab",{f("F-1")});assert(d&&d.changes[0].state==correlation::Lifecycle::Reappeared);
 assert(repo.runCount("lab")==4);assert(repo.runCount("other")==0);
 auto history=repo.recentRuns("lab",10);assert(history.size()==4);assert(history[0].runId==d.runId);assert(history[0].changes[0].state==correlation::Lifecycle::Reappeared);assert(history[1].changes[0].state==correlation::Lifecycle::Resolved);assert(history[1].changes[0].severity==core::Severity::Critical);assert(history[2].changes[0].state==correlation::Lifecycle::Persistent);assert(history[2].changes[0].severity==core::Severity::Critical&&history[2].changes[0].previousSeverity==core::Severity::High);
 auto e=repo.recordRun("lab",{f("F-1")});assert(e&&e.changes[0].state==correlation::Lifecycle::Persistent); // a finding present in consecutive runs is persistent after reappearing
 auto newest=repo.recentRuns("lab",1);assert(newest.size()==1&&newest[0].changes[0].state==correlation::Lifecycle::Persistent);
 auto bad=repo.recordRun("",{});assert(!bad);std::filesystem::remove(path);
 // Verify an existing pre-5.79 database is upgraded without losing its rows.
 auto legacyPath=(std::filesystem::temp_directory_path()/"argus_snapshot_legacy.sqlite").string();std::filesystem::remove(legacyPath);
 sqlite3* legacyDb=nullptr;assert(sqlite3_open(legacyPath.c_str(),&legacyDb)==SQLITE_OK);
 const char* legacySql="CREATE TABLE audit_runs(id INTEGER PRIMARY KEY AUTOINCREMENT,project_id TEXT NOT NULL,started_at TEXT NOT NULL DEFAULT 'now',finding_count INTEGER NOT NULL DEFAULT 0);CREATE TABLE audit_snapshot_findings(run_id INTEGER NOT NULL,correlation_key TEXT NOT NULL,finding_id TEXT NOT NULL,lifecycle TEXT NOT NULL,PRIMARY KEY(run_id,correlation_key));INSERT INTO audit_runs(id,project_id) VALUES(1,'legacy');INSERT INTO audit_snapshot_findings(run_id,correlation_key,finding_id,lifecycle) VALUES(1,'legacy-key','legacy-f','PERSISTENT');";
 assert(sqlite3_exec(legacyDb,legacySql,nullptr,nullptr,nullptr)==SQLITE_OK);sqlite3_close(legacyDb);
 snapshots::AuditSnapshotRepository legacyRepo(legacyPath);assert(legacyRepo.initialize());auto migrated=legacyRepo.recentRuns("legacy",5);assert(migrated.size()==1&&migrated[0].changes.size()==1);assert(migrated[0].changes[0].severity==core::Severity::Info&&!migrated[0].changes[0].previousSeverity);std::filesystem::remove(legacyPath);
 std::cout<<"AuditSnapshotRepositoryTests: OK\n";}
