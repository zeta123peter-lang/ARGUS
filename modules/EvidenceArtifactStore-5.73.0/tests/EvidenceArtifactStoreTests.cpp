#include <argus/evidence/EvidenceArtifactStore.h>
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

namespace fs = std::filesystem;
int main() {
    const auto base = fs::temp_directory_path() / "argus-evidence-store-573";
    std::error_code ec; fs::remove_all(base, ec); fs::create_directories(base);
    const auto dbPath = (base / "findings.sqlite").string();
    argus::persistence::UnifiedFindingRepository repo(dbPath);
    assert(repo.initialize());
    argus::core::Finding f;
    f.id = "finding-artifact-1"; f.title = "Test artifact"; f.description = "Test";
    f.asset = "127.0.0.1"; f.sourceModule = "unit-test";
    assert(argus::core::normalizeFinding(f).accepted);
    assert(repo.save(f));

    const auto source = base / "scanner-output.txt";
    { std::ofstream out(source, std::ios::binary); out << "authorized scanner evidence\n"; }
    argus::evidence::EvidenceArtifactStore store((base / "vault").string(), 1024);
    const auto captured = store.capture(repo, f.id, source.string(), "http-response", "Réponse HTTP capturée");
    assert(captured && captured.sizeBytes > 0 && captured.sha256.size() == 64);
    auto loaded = repo.findById(f.id);
    assert(loaded && loaded->evidence.size() == 1);
    assert(loaded->evidence[0].sha256 == captured.sha256);
    assert(store.verify(captured.storedPath, captured.sha256));
    assert(!store.verify(source.string(), captured.sha256)); // outside the vault
    const auto duplicate = store.capture(repo, f.id, source.string(), "http-response", "Duplicate capture");
    assert(duplicate && duplicate.storedPath == captured.storedPath);
    loaded = repo.findById(f.id);
    assert(loaded && loaded->evidence.size() == 2);

    { std::ofstream out(captured.storedPath, std::ios::binary | std::ios::trunc); out << "tampered"; }
    assert(!store.verify(captured.storedPath, captured.sha256));
    assert(!store.capture(repo, "missing-finding", source.string(), "x", "y"));

    // Scanner text observations can now be archived without leaving a caller-managed temp file.
    const auto textCapture = store.captureText(repo, f.id, "HTTP header: X-Content-Type-Options missing\n",
                                               "web-observation", "Captured HTTP observation");
    assert(textCapture && textCapture.sizeBytes > 0 && textCapture.sha256.size() == 64);
    assert(store.verify(textCapture.storedPath, textCapture.sha256));
    loaded = repo.findById(f.id);
    assert(loaded && loaded->evidence.size() == 3);
    assert(loaded->evidence.back().kind == "web-observation");
    assert(!store.captureText(repo, f.id, "", "web", "empty"));

    const auto tooLarge = base / "large.bin";
    { std::ofstream out(tooLarge, std::ios::binary); out << std::string(2048, 'x'); }
    assert(!store.capture(repo, f.id, tooLarge.string(), "file", "too large"));
    const auto link = base / "source-link.txt";
    fs::create_symlink(source, link, ec);
    if (!ec) assert(!store.capture(repo, f.id, link.string(), "file", "symlink"));

    fs::remove_all(base, ec);
    std::cout << "EvidenceArtifactStoreTests: OK\n";
}
