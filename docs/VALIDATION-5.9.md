# Validation record — ARGUS Professional 5.9.0

## Implemented in source

- `TaskRecord`: stable task identifier, type, JSON payload, bounded priority, lifecycle state, progress and UTC timestamps.
- `TaskRepository`: SQLite schema, prepared insert/update operations, bounded listing, busy timeout, WAL mode and recovery of stale RUNNING records.
- `TaskScheduler`: bounded priority queue, configurable worker count (1–16), registered task handlers, background execution, progress callbacks, cooperative cancellation, exception containment and completion notifications.
- `task_scheduler_integration`: exercises successful execution, progress completion, SQLite persistence and cancellation using a local temporary database.

## Static checks completed in this build environment

- `bash -n scripts/build-kali.sh`: passed.
- CMake project version and source registration inspected: passed.
- Archive integrity: to be checked after packaging.

## Checks not completed

The authoring environment does not have Qt 6 development package metadata (`Qt6Core` is not available through `pkg-config`, and CMake cannot locate `Qt6Config.cmake`). Consequently, the C++ targets have **not** been compiled and CTest has **not** been run here. Do not treat the new scheduler as compiler-validated until the Kali build script completes successfully.

## Known scope boundaries

- The existing GUI network scan still uses its legacy worker; it has not yet been migrated to `TaskScheduler`.
- Interrupted tasks are recorded for operator review, not automatically retried.
- No task dependencies, retry policy, recurring jobs, distributed queue or multi-process coordination.
- Task result payloads are currently represented by status, progress, message and error fields; structured output storage is future work.
- The scheduler API is designed for calls from its QObject owner thread.

## Build and test on Kali

```bash
sudo apt update
sudo apt install -y build-essential cmake ninja-build qt6-base-dev libqt6sql6-sqlite
chmod +x scripts/build-kali.sh
./scripts/build-kali.sh
```
