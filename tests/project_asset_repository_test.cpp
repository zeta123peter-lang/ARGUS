#include "../database/ProjectAssetRepository.h"
#include <QCoreApplication>
#include <QFile>
#include <QTemporaryDir>
#include <QUuid>
#include <iostream>

static int fail(const char *message) { std::cerr << "FAIL: " << message << '\n'; return 1; }
int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    QTemporaryDir dir;
    if (!dir.isValid()) return fail("temporary directory");
    const QString dbPath = dir.filePath("argus-test.sqlite3");
    ProjectAssetRepository repo(dbPath);
    QString error;
    if (!repo.initialize(&error)) { std::cerr << error.toStdString() << '\n'; return fail("initialize"); }

    Argus::Project project;
    project.id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    project.name = QStringLiteral("Lab validation");
    project.owner = QStringLiteral("ARGUS test suite");
    if (!repo.createProject(project, &error)) { std::cerr << error.toStdString() << '\n'; return fail("create project"); }
    if (repo.projects().size() != 1) return fail("project listing");

    Argus::Asset asset;
    asset.id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    asset.projectId = project.id;
    asset.name = QStringLiteral("Local test host");
    asset.target = QStringLiteral("127.0.0.1");
    if (!repo.addAsset(asset, &error)) { std::cerr << error.toStdString() << '\n'; return fail("add asset"); }
    if (repo.assets(project.id).size() != 1) return fail("asset listing");

    if (repo.authorizeTarget(project.id, "127.0.0.1") != Argus::ScopeDecision::NotConfigured)
        return fail("default deny when no scope entry exists");
    if (!repo.setScopeEntry(project.id, "127.0.0.1", true, "Local lab authorization", &error)) { std::cerr << error.toStdString() << '\n'; return fail("allow scope"); }
    if (repo.authorizeTarget(project.id, "127.0.0.1") != Argus::ScopeDecision::Allowed)
        return fail("explicit allow");
    if (!repo.setScopeEntry(project.id, "127.0.0.1", false, "Excluded from current test", &error)) { std::cerr << error.toStdString() << '\n'; return fail("deny scope"); }
    if (repo.authorizeTarget(project.id, "127.0.0.1") != Argus::ScopeDecision::Denied)
        return fail("explicit deny overrides prior allow");
    if (repo.authorizeTarget(project.id, "example.com/path") != Argus::ScopeDecision::InvalidTarget)
        return fail("reject URL path as target");
    if (repo.authorizeTarget(project.id, "10.0.0.0/24") != Argus::ScopeDecision::InvalidTarget)
        return fail("reject CIDR until CIDR support is implemented");

    if (!repo.removeAsset(project.id, asset.id, &error)) { std::cerr << error.toStdString() << '\n'; return fail("remove asset"); }
    if (!repo.assets(project.id).isEmpty()) return fail("asset removal");
    std::cout << "PASS: project, asset, explicit allow/deny, default-deny and invalid-target checks\n";
    return 0;
}
