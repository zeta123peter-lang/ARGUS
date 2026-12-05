#include <argus/evidence/EvidenceIntegrity.h>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>
#include <filesystem>
#include <unistd.h>
namespace { void require(bool v, const char* m) { if (!v) { std::cerr << "FAIL: " << m << '\n'; std::exit(1); } } }
int main() {
    const std::string path = "/tmp/argus_evidence_hash_" + std::to_string(getpid()) + ".txt";
    { std::ofstream out(path, std::ios::binary); out << "abc"; }
    auto hash = argus::evidence::sha256File(path);
    require(hash.ok, "hash file");
    require(hash.sha256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "known SHA-256 vector");
    require(argus::evidence::verifyFile(path, hash.sha256).ok, "verify matching digest");
    require(!argus::evidence::verifyFile(path, std::string(64, '0')).ok, "detect changed digest");
    require(!argus::evidence::verifyFile(path, "not-a-hash").ok, "reject malformed digest");
    { std::ofstream out(path, std::ios::binary | std::ios::trunc); out << "changed"; }
    auto tampered = argus::evidence::verifyFile(path, hash.sha256);
    require(!tampered.ok && !tampered.sha256.empty(), "detect file tampering");
    require(!argus::evidence::sha256File(path + ".missing").ok, "reject missing file");
    const std::string link = path + ".link";
    std::error_code linkError;
    std::filesystem::create_symlink(path, link, linkError);
    if (!linkError) {
        require(!argus::evidence::sha256File(link).ok, "reject symbolic link");
        std::filesystem::remove(link);
    }
    std::remove(path.c_str());
    std::cout << "EvidenceIntegrityTests: all checks passed\n";
}
