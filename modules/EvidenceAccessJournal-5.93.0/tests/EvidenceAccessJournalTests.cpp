#include <argus/evidence/EvidenceAccessJournal.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
namespace fs = std::filesystem;
int main() {
    const auto dir = fs::temp_directory_path() / "argus-evidence-journal-593"; std::error_code ec; fs::remove_all(dir,ec);
    const auto path = (dir / "access.log").string(); argus::evidence::EvidenceAccessJournal journal(path);
    const std::string hash(64,'a'); int passed=0;
    if (journal.verify().ok && journal.verify().verifiedRecords==0) ++passed;
    if (journal.append("analyst","CAPTURE",hash).ok) ++passed;
    if (journal.append("analyst","VERIFY",hash).verifiedRecords==2) ++passed;
    if (journal.verify().ok && journal.verify().verifiedRecords==2) ++passed;
    if (!journal.append("bad\nactor","DELETE",hash).ok) ++passed;
    { std::ofstream out(path,std::ios::app); out << "tampered\n"; }
    if (!journal.verify().ok) ++passed;
    fs::remove_all(dir,ec);
    std::cout << passed << "/6 tests passed\n"; return passed==6 ? 0 : 1;
}
