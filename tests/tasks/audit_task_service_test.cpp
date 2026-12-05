#include "../../core/tasks/AuditTaskService.h"
#include <QCoreApplication>
#include <QTemporaryDir>
#include <QUuid>
#include <iostream>

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    QTemporaryDir dir;
    if (!dir.isValid()) return 1;
    const QString db = dir.filePath("argus-service.sqlite3");
    ProjectAssetRepository projects(db);
    QString error;
    if (!projects.initialize(&error)) { std::cerr << error.toStdString(); return 2; }
    Argus::Project project;
    project.id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    project.name = QStringLiteral("Service test");
    if (!projects.createProject(project, &error)) return 3;
    Argus::AuditTaskService service(db, 1);
    if (!service.initialize(&error)) { std::cerr << error.toStdString(); return 4; }

    // Each public submission method must fail closed before anything is queued.
    if (!service.submitNetwork(project.id, QStringLiteral("192.0.2.10"), {80}, {}, 500, 0, &error).isEmpty()) return 5;
    if (error.isEmpty()) return 6;
    error.clear();
    if (!service.submitWeb(project.id, QUrl(QStringLiteral("https://not-authorized.invalid/")), 1000, &error).isEmpty()) return 7;
    if (error.isEmpty()) return 8;
    error.clear();
    if (!service.submitOpenApi(project.id, QUrl(QStringLiteral("https://not-authorized.invalid/openapi.json")), 1000, &error).isEmpty()) return 9;
    if (error.isEmpty()) return 10;

    // Submission validation rejects malformed workload parameters before queuing.
    error.clear();
    if (!service.submitNetwork(project.id, QStringLiteral("192.0.2.10"), {0}, {}, 500, 0, &error).isEmpty() || error.isEmpty()) return 11;
    error.clear();
    if (!service.submitNetwork(project.id, QStringLiteral("192.0.2.10"), {80, 80}, {}, 500, 0, &error).isEmpty() || error.isEmpty()) return 12;
    error.clear();
    if (!service.submitNetwork(project.id, QStringLiteral("192.0.2.10"), {80}, {}, 50, 0, &error).isEmpty() || error.isEmpty()) return 13;
    error.clear();
    if (!service.submitWeb(project.id, QUrl(QStringLiteral("ftp://example.invalid/")), 1000, &error).isEmpty() || error.isEmpty()) return 14;
    error.clear();
    if (!service.submitWeb(project.id, QUrl(QStringLiteral("https://user:pass@example.invalid/")), 1000, &error).isEmpty() || error.isEmpty()) return 15;
    error.clear();
    if (!service.submitOpenApi(project.id, QUrl(QStringLiteral("https://example.invalid/openapi.json#fragment")), 1000, &error).isEmpty() || error.isEmpty()) return 16;

    std::cout << "PASS: scope and workload validation reject invalid audit submissions\n";
    return 0;
}
