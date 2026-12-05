#include "../core/scope/ScopedTaskGateway.h"
#include <QCoreApplication>
#include <QTemporaryDir>
#include <QThread>
#include <QUuid>
#include <iostream>
#include <atomic>

static int fail(const char *m) { std::cerr << "FAIL: " << m << '\n'; return 1; }
int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    QTemporaryDir dir;
    if (!dir.isValid()) return fail("temporary directory");
    const QString db = dir.filePath("scope-gateway.sqlite3");
    ProjectAssetRepository repo(db);
    QString error;
    if (!repo.initialize(&error)) return fail("project repository init");
    Argus::Project project;
    project.id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    project.name = QStringLiteral("Authorized local lab");
    if (!repo.createProject(project, &error)) return fail("create project");
    if (!repo.setScopeEntry(project.id, QStringLiteral("127.0.0.1"), true,
                            QStringLiteral("Explicit loopback lab permission"), &error)) return fail("allow target");

    Argus::TaskScheduler scheduler(db, 1);
    Argus::ScopedTaskGateway gateway(scheduler, repo);
    if (!gateway.initialize(&error)) { std::cerr << error.toStdString() << '\n'; return fail("gateway init"); }
    if (!gateway.registerHandler(QStringLiteral("fixture"),
        [](const Argus::TaskRecord &, const CancellationTokenPtr &,
           const Argus::TaskScheduler::ProgressCallback &) {
            return Argus::TaskExecutionResult{true, QStringLiteral("fixture executed"), {}};
        }, &error)) return fail("register handler");

    if (!gateway.submit(QStringLiteral("fixture"), project.id, QStringLiteral("192.0.2.1"), {}, 0, &error).isEmpty())
        return fail("unlisted target must be denied before queueing");
    const QString id = gateway.submit(QStringLiteral("fixture"), project.id, QStringLiteral("127.0.0.1"), {}, 0, &error);
    if (id.isEmpty()) { std::cerr << error.toStdString() << '\n'; return fail("authorized target submit"); }

    // Revoke permission after queueing. The handler must re-check scope at execution.
    if (!repo.setScopeEntry(project.id, QStringLiteral("127.0.0.1"), false,
                            QStringLiteral("Revoked during queue wait"), &error)) return fail("revoke target");
    for (int i = 0; i < 100; ++i) {
        const auto record = scheduler.task(id);
        if (record.status == Argus::TaskStatus::Failed) {
            if (!record.error.contains(QStringLiteral("Revoked"))) return fail("execution-time denial reason");
            std::cout << "PASS: default-deny submission and execution-time scope revocation\n";
            return 0;
        }
        QThread::msleep(20);
        QCoreApplication::processEvents();
    }
    return fail("task did not finish within test timeout");
}
