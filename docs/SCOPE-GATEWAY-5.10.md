# ARGUS 5.10.0 — Scope-enforced task gateway

`ScopedTaskGateway` is the boundary between callers and task handlers for work against project targets.

## Required usage

1. Initialize the project/asset repository and task scheduler through `ScopedTaskGateway::initialize`.
2. Register security-sensitive task handlers through `ScopedTaskGateway::registerHandler`, not directly on `TaskScheduler`.
3. Submit work through `ScopedTaskGateway::submit`, supplying an active project ID and exact target.
4. The gateway checks explicit authorization before queueing and checks it again immediately before handler execution.

Both checks fail closed. A missing project, inactive project, missing allow entry, explicit deny, malformed target, or database error prevents execution. Revoking a scope entry while work is queued blocks it when dispatched.

## Current constraints

- Exact host/IP entries only; no CIDR or wildcard expansion.
- No automatic DNS resolution or IP pinning in this milestone.
- The gateway must be used by all scan entry points. Direct calls to `TaskScheduler::submit` bypass this policy and must not be exposed to UI/API code.
- This is an application-level authorization boundary, not a replacement for network egress controls or contractual authorization.

## Test

`scope_enforced_task_gateway` uses a temporary SQLite database and a one-worker scheduler. It occupies the worker, queues an authorized task, revokes its target, then releases the worker and verifies the handler is denied at execution time.
