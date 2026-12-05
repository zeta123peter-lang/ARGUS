#include <argus/comparison/AuditComparisonService.h>
#include <cassert>
#include <iostream>
using namespace argus;
static correlation::LifecycleChange item(const char* key, correlation::Lifecycle state) {
    return {key, state, std::string("finding-") + key};
}
int main() {
    snapshots::SnapshotResult before{true, 10, {item("a", correlation::Lifecycle::Persistent)}, {}};
    snapshots::SnapshotResult after{true, 11, {
        item("b", correlation::Lifecycle::New),
        item("c", correlation::Lifecycle::Persistent),
        item("d", correlation::Lifecycle::Resolved),
        item("e", correlation::Lifecycle::Reappeared)}, {}};
    after.changes[1].previousSeverity = core::Severity::Low;
    after.changes[1].severity = core::Severity::Critical;
    after.changes[3].previousSeverity = core::Severity::High;
    after.changes[3].severity = core::Severity::Medium;
    auto result = comparison::AuditComparisonService::compare(before, after);
    assert(result.ok && result.previousRunId == 10 && result.currentRunId == 11);
    assert(result.newCount == 1 && result.persistentCount == 1);
    assert(result.resolvedCount == 1 && result.reappearedCount == 1);
    assert(result.newFindings.front().correlationKey == "b");
    assert(result.severityEscalationCount == 1 && result.severityReductionCount == 1);
    assert(result.severityChanges.size() == 2 && result.severityChanges[0].escalated);

    snapshots::SnapshotResult empty{true, 12, {}, {}};
    auto noFindings = comparison::AuditComparisonService::compare(after, empty);
    assert(noFindings.ok && noFindings.newCount == 0 && noFindings.resolvedCount == 0);

    auto invalidOrder = comparison::AuditComparisonService::compare(after, before);
    assert(!invalidOrder.ok && !invalidOrder.error.empty());
    auto invalidSnapshot = before; invalidSnapshot.ok = false;
    assert(!comparison::AuditComparisonService::compare(invalidSnapshot, after).ok);
    auto duplicate = after; duplicate.changes.push_back(item("b", correlation::Lifecycle::New));
    assert(!comparison::AuditComparisonService::compare(before, duplicate).ok);
    auto emptyKey = after; emptyKey.changes.push_back(item("", correlation::Lifecycle::New));
    assert(!comparison::AuditComparisonService::compare(before, emptyKey).ok);
    std::cout << "AuditComparisonServiceTests: OK\n";
}
