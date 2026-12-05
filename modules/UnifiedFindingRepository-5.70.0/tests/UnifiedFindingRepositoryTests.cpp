#include <argus/persistence/UnifiedFindingRepository.h>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <string>
#include <unistd.h>
#include <sqlite3.h>
using namespace argus;
namespace {
void require(bool condition, const char* message) { if (!condition) { std::cerr << "FAIL: " << message << '\n'; std::exit(1); } }
core::Finding sample() {
    core::Finding f; f.id="ARGUS-TEST-001"; f.title="SQL injection test"; f.description="Controlled test evidence"; f.asset="https://lab.example"; f.endpoint="/search?q=test"; f.sourceModule="WebAudit"; f.cwe="CWE-89"; f.cve=""; f.severity=core::Severity::High; f.confidence=core::Confidence::High; f.verification=core::Verification::Reproduced; f.cvss=8.1; f.references={"https://cwe.mitre.org/data/definitions/89.html"}; f.evidence.push_back({"http-response","Synthetic lab response","evidence/response.txt","ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}); return f;
}
}
int main() {
    const std::string path="/tmp/argus_repository_test_"+std::to_string(getpid())+".db";
    std::remove(path.c_str()); std::remove((path+"-wal").c_str()); std::remove((path+"-shm").c_str());
    // The historical Qt application already owns a table named `findings`.
    // Seed that legacy schema before opening the unified repository.
    sqlite3* legacyDb = nullptr;
    require(sqlite3_open(path.c_str(), &legacyDb) == SQLITE_OK, "create legacy database");
    require(sqlite3_exec(legacyDb, "CREATE TABLE findings(id INTEGER PRIMARY KEY AUTOINCREMENT,timestamp TEXT NOT NULL,target TEXT NOT NULL,category TEXT NOT NULL,title TEXT NOT NULL,severity TEXT NOT NULL,state TEXT NOT NULL,evidence TEXT,remediation TEXT)", nullptr, nullptr, nullptr) == SQLITE_OK, "create legacy findings schema");
    sqlite3_close(legacyDb);
    {
        persistence::UnifiedFindingRepository repo(path);
        require(repo.initialize().ok,"initialize database");
        auto f=sample(); require(repo.save(f).ok,"insert finding");
        // Confirm the old table remains independently writable and unchanged.
        require(sqlite3_open(path.c_str(), &legacyDb) == SQLITE_OK, "reopen legacy database");
        require(sqlite3_exec(legacyDb, "INSERT INTO findings(timestamp,target,category,title,severity,state,evidence,remediation) VALUES('now','lab','legacy','legacy row','LOW','OPEN','','')", nullptr, nullptr, nullptr) == SQLITE_OK, "legacy findings table preserved");
        sqlite3_close(legacyDb);
        auto loaded=repo.findById(f.id); require(loaded.has_value(),"read finding");
        require(loaded->title==f.title && loaded->severity==core::Severity::High,"round-trip core fields");
        require(loaded->evidence.size()==1 && loaded->evidence[0].sha256=="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","round-trip evidence");
        require(loaded->references.size()==1,"round-trip references");
        auto history = repo.evidenceHistory(f.id);
        require(history.size() == 1 && history[0].evidence.sha256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "first file-backed evidence version archived");
        f.title="Updated title";
        f.evidence={{"http-response", "Updated lab response", "evidence/response.txt", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}};
        f.references={"https://example.org/advisory"};
        require(repo.save(f).ok,"transactional upsert"); loaded=repo.findById(f.id);
        require(loaded && loaded->title=="Updated title" && loaded->evidence.size()==1 && loaded->references.size()==1,"upsert replaces current child records");
        history = repo.evidenceHistory(f.id);
        require(history.size() == 2 && history[0].evidence.sha256 != history[1].evidence.sha256, "evidence history preserves prior digest version");
        auto invalid=f; invalid.title="  "; require(!repo.save(invalid).ok,"reject invalid normalized record");
        auto total=repo.count(); require(total && *total==1,"count rows");
        auto all=repo.listAll(); require(all.size()==1,"list rows");
        require(repo.erase(f.id).ok,"delete finding"); total=repo.count(); require(total && *total==0,"delete count");
        require(!repo.findById(f.id).has_value(),"deleted row absent");
        require(repo.evidenceHistory(f.id).empty(), "evidence history cascades with finding deletion");
    }
    {
        persistence::UnifiedFindingRepository reopened(path); require(reopened.initialize().ok,"reopen database");
        require(reopened.count().value_or(99)==0,"database persists across reopen");
    }
    std::remove(path.c_str()); std::remove((path+"-wal").c_str()); std::remove((path+"-shm").c_str());
    std::cout << "UnifiedFindingRepositoryTests: all checks passed\n";
}
