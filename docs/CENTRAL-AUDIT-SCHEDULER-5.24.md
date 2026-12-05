# ARGUS Professional 5.24.0 — Central audit execution

## Change

Network, Web and OpenAPI audits now submit through `AuditTaskService`. The service registers three typed handlers with `TaskScheduler`; every submission goes through `ScopedTaskGateway`, which checks an active project and an exact explicitly authorized target before queueing and rechecks authorization when the handler begins. The network and Web/API engines retain their own per-probe/per-request scope guards.

The UI now uses the same task queue for all three audit types. Task progress/status is surfaced through scheduler signals; cancellation uses the scheduler task ID. Findings are serialized in the task completion payload and restored into the existing findings/evidence workflow on the UI thread.

OpenAPI continues to retrieve only the supplied JSON specification; it does not invoke API operations. Web audit remains non-destructive.

## Validation

`tests/tasks/audit_task_service_test.cpp` verifies that all three submission entry points reject targets without explicit scope before queueing. Existing scope-gateway and scheduler integration tests remain enabled.

A successful CMake build and CTest run are required on a machine with Qt 6 development packages. Do not mark the milestone production-validated until those commands pass.

## Limitations

- Progress is currently coarse-grained at phase boundaries; the underlying engines do not yet report per-port/per-request progress.
- The result payload stores structured findings in the task completion message; a dedicated task-result table/blob store is a future improvement for large audits.
- The scheduler queue persists task metadata, but process-restart recovery marks interrupted tasks rather than automatically resuming in-flight scans.
- Exact host/IP scope remains the supported authorization model; CIDR and wildcard scopes are not enabled.
