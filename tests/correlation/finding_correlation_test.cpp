#include "../../database/FindingCorrelationRepository.h"
#include <QCoreApplication>
#include <QTemporaryDir>
#include <iostream>

int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    QTemporaryDir dir; if (!dir.isValid()) return 1;
    QString error;
    FindingCorrelationRepository repo(dir.filePath("correlation.sqlite3"));
    if (!repo.initialize(&error)) { std::cerr << error.toStdString(); return 2; }

    Finding a = makeFinding("https://lab.local", "WEB", "Missing CSP header", "Low", "OBSERVED", "header absent");
    Finding same = makeFinding(" HTTPS://LAB.LOCAL ", "web", "  Missing   CSP header ", "Low", "OBSERVED", "same issue");
    Finding related = makeFinding("https://lab.local", "WEB", "Weak browser policy", "Medium", "OBSERVED", "policy detail");
    Finding otherTarget = makeFinding("https://other.local", "WEB", "Missing CSP header", "Low", "OBSERVED", "header absent");

    CorrelationResult first, second, third, fourth;
    if (!repo.observe(a, "CVE-2024-1111", "CWE-693", &first, &error)) return 3;
    if (first.duplicate || first.relatedFindings != 1 || first.occurrences != 1) return 4;
    if (!repo.observe(same, "CVE-2024-1111", "CWE-693", &second, &error)) return 5;
    if (!second.duplicate || second.occurrences != 2 || second.relatedFindings != 1) return 6;
    if (!repo.observe(related, "CVE-2024-1111", "CWE-693", &third, &error)) return 7;
    if (third.duplicate || third.relatedFindings != 2) return 8;
    if (!repo.observe(otherTarget, "CVE-2024-1111", "CWE-693", &fourth, &error)) return 9;
    if (fourth.groupId == first.groupId || fourth.relatedFindings != 1) return 10;
    if (repo.totalFindings(&error) != 3 || repo.groupSize(first.groupId, &error) != 2) return 11;
    std::cout << "finding correlation tests passed\n";
    return 0;
}
