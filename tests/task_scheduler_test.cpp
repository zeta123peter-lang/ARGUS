#include "../core/tasks/TaskScheduler.h"

#include <QCoreApplication>
#include <QEventLoop>
#include <QTemporaryDir>
#include <QTimer>
#include <QThread>
#include <iostream>

using namespace Argus;

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    QTemporaryDir directory;
    if (!directory.isValid()) return 1;

    const QString database = directory.filePath(QStringLiteral("tasks.sqlite3"));
    TaskScheduler scheduler(database, 2);
    QString error;
    if (!scheduler.registerHandler(QStringLiteral("test.progress"),
        [](const TaskRecord &, const CancellationTokenPtr &token, const TaskScheduler::ProgressCallback &progress) {
            for (int i = 1; i <= 5; ++i) {
                if (token->isCancelled()) return TaskExecutionResult{false, QStringLiteral("cancelled"), {}, QStringLiteral("[{\"partial\":true}]")};
                QThread::msleep(10);
                progress(i * 20, QStringLiteral("step %1").arg(i));
            }
            return TaskExecutionResult{true, QStringLiteral("fixture complete"), {}, QStringLiteral("[{\"fixture\":true}]")};
        }, &error)) {
        std::cerr << error.toStdString() << '\n'; return 2;
    }
    if (!scheduler.initialize(&error)) { std::cerr << error.toStdString() << '\n'; return 3; }

    QEventLoop loop;
    TaskRecord completed;
    QObject::connect(&scheduler, &TaskScheduler::taskCompleted, &loop,
        [&loop, &completed](const TaskRecord &record) { completed = record; loop.quit(); });
    QJsonObject fixturePayload;
    fixturePayload.insert(QStringLiteral("fixture"), true);
    const QString id = scheduler.submit(QStringLiteral("test.progress"), fixturePayload, 10, &error);
    if (id.isEmpty()) { std::cerr << error.toStdString() << '\n'; return 4; }
    QTimer::singleShot(5000, &loop, &QEventLoop::quit);
    loop.exec();

    if (completed.id != id || completed.status != TaskStatus::Succeeded || completed.progress != 100
        || completed.resultJson != QStringLiteral("[{\"fixture\":true}]")) {
        std::cerr << "Task scheduler did not complete the fixture as expected\n"; return 5;
    }
    const auto persisted = scheduler.tasks(20, &error);
    bool found = false;
    for (const auto &record : persisted)
        if (record.id == id && record.status == TaskStatus::Succeeded && record.resultJson == QStringLiteral("[{\"fixture\":true}]")) found = true;
    if (!found) { std::cerr << "Completed task was not persisted\n"; return 6; }

    // Verify cooperative cancellation of an active handler with a separate scheduler.
    // Use a separate scheduler instance because handlers are immutable after initialization.
    TaskScheduler cancelScheduler(directory.filePath(QStringLiteral("cancel.sqlite3")), 1);
    if (!cancelScheduler.registerHandler(QStringLiteral("test.long"),
        [](const TaskRecord &, const CancellationTokenPtr &token, const TaskScheduler::ProgressCallback &progress) {
            for (int i = 0; i < 100; ++i) {
                if (token->isCancelled()) return TaskExecutionResult{false, QStringLiteral("cancelled"), {}, QStringLiteral("[{\"partial\":true}]")};
                QThread::msleep(10); progress(i, QStringLiteral("working"));
            }
            return TaskExecutionResult{true, QStringLiteral("unexpected completion"), {}};
        }, &error) || !cancelScheduler.initialize(&error)) {
        std::cerr << error.toStdString() << '\n'; return 8;
    }
    QEventLoop cancelLoop;
    TaskRecord cancelled;
    QObject::connect(&cancelScheduler, &TaskScheduler::taskCompleted, &cancelLoop,
        [&cancelLoop, &cancelled](const TaskRecord &record) { cancelled = record; cancelLoop.quit(); });
    const QString cancelId = cancelScheduler.submit(QStringLiteral("test.long"), {}, 0, &error);
    if (cancelId.isEmpty()) { std::cerr << error.toStdString() << '\n'; return 9; }
    QTimer::singleShot(30, &cancelLoop, [&cancelScheduler, cancelId] { cancelScheduler.cancel(cancelId); });
    QTimer::singleShot(5000, &cancelLoop, &QEventLoop::quit);
    cancelLoop.exec();
    if (cancelled.id != cancelId || cancelled.status != TaskStatus::Cancelled || cancelled.resultJson != QStringLiteral("[{\"partial\":true}]")) {
        std::cerr << "Cooperative task cancellation failed\n"; return 10;
    }

    std::cout << "Task scheduler execution, persistence and cancellation passed\n";
    return 0;
}
