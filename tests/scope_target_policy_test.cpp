#include "../core/scope/ScopedTaskGateway.h"
#include <QCoreApplication>
#include <QTemporaryDir>
#include <QUuid>
#include <iostream>

static int fail(const char *m) { std::cerr << "FAIL: " << m << '\\n'; return 1; }
int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    QTemporaryDir dir;
    if (!dir.isValid()) return fail("temporary directory");
    ProjectAssetRepository repo(dir.filePath("scope-policy.sqlite3"));
    Argus::TaskScheduler scheduler(dir.filePath("scope-policy.sqlite3"), 1);
    Argus::ScopedTaskGateway gateway(scheduler, repo);
    QString error;
    if (!gateway.initialize(&error)) return fail("gateway init");
    Argus::Project project;
    project.id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    project.name = QStringLiteral("URL scope fixture");
    if (!repo.createProject(project, &error)) return fail("create project");
    if (!repo.setScopeEntry(project.id, QStringLiteral("https://example.test"), true,
                            QStringLiteral("Explicit fixture authorization"), &error)) return fail("allow URL");
    if (gateway.authorizeRedirect(project.id, QStringLiteral("https://example.test/path"), &error))
        return fail("path URL must not silently widen exact scope entry");
    if (gateway.authorizeRedirect(project.id, QStringLiteral("https://other.test/"), &error))
        return fail("out-of-scope redirect must be denied");
    if (gateway.authorizeRedirect(project.id, QStringLiteral("https://user:pass@example.test/"), &error))
        return fail("userinfo URL must be denied");
    if (gateway.authorizeRedirect(project.id, QStringLiteral("javascript:alert(1)"), &error))
        return fail("non HTTP scheme must be denied");
    std::cout << "PASS: redirect destinations require independent explicit scope authorization\\n";
    return 0;
}
