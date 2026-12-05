#include <argus/integration/LegacyFindingAdapter.h>
#include <argus/persistence/UnifiedFindingRepository.h>
#include <sqlite3.h>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <string>
#include <unistd.h>

namespace {
void check(bool ok, const char* message) {
    if (!ok) { std::cerr << "FAIL: " << message << '\n'; std::exit(1); }
}
}

int main() {
    const std::string path = "/tmp/argus_legacy_storage_" + std::to_string(getpid()) + ".sqlite3";
    std::remove(path.c_str());
    sqlite3* db = nullptr;
    check(sqlite3_open(path.c_str(), &db) == SQLITE_OK, "open shared database");
    check(sqlite3_exec(db, "CREATE TABLE findings(id INTEGER PRIMARY KEY AUTOINCREMENT,timestamp TEXT NOT NULL,target TEXT NOT NULL,category TEXT NOT NULL,title TEXT NOT NULL,severity TEXT NOT NULL,state TEXT NOT NULL,evidence TEXT,remediation TEXT)", nullptr, nullptr, nullptr) == SQLITE_OK, "create legacy Qt schema");
    sqlite3_close(db);

    argus::persistence::UnifiedFindingRepository repository(path);
    check(repository.initialize().ok, "initialize unified tables alongside legacy schema");
    argus::integration::LegacyFindingRecord legacy{
        "2026-12-04T18:00:00Z", "https://authorized-lab.example", "Web exposure",
        "Missing security header", "MEDIUM", "REPRODUCED", "Strict-Transport-Security absent",
        "Configure HSTS after validating HTTPS deployment"
    };
    auto adapted = argus::integration::adaptLegacyFinding(legacy, "web-audit");
    check(adapted.normalized.accepted, "adapt legacy finding");
    const auto stableId = adapted.normalized.finding.id;
    check(repository.save(adapted.normalized.finding).ok, "persist adapted finding");

    legacy.evidence = "Repeated scan: header still absent";
    auto repeated = argus::integration::adaptLegacyFinding(legacy, "web-audit");
    check(repeated.normalized.finding.id == stableId, "stable id across repeated scan");
    check(repository.save(repeated.normalized.finding).ok, "upsert repeated finding");
    check(repository.count().value_or(0) == 1, "deduplicate repeated finding by stable id");
    const auto loaded = repository.findById(stableId);
    check(loaded.has_value(), "read persisted finding");
    check(loaded->evidence.size() == 1 && loaded->evidence.front().summary == "Repeated scan: header still absent", "persist latest evidence");

    check(sqlite3_open(path.c_str(), &db) == SQLITE_OK, "reopen shared database");
    check(sqlite3_exec(db, "INSERT INTO findings(timestamp,target,category,title,severity,state,evidence,remediation) VALUES('now','legacy','legacy','legacy row','LOW','OPEN','','')", nullptr, nullptr, nullptr) == SQLITE_OK, "legacy table remains compatible");
    sqlite3_close(db);
    std::remove(path.c_str()); std::remove((path + "-wal").c_str()); std::remove((path + "-shm").c_str());
    std::cout << "LegacyFindingStorageIntegrationTests: all checks passed\n";
    return 0;
}
