# ARGUS Professional 5.11.0 — Projects, assets and scope UI

## Implemented
- Project selector and project creation, persisted in the existing SQLite database.
- Asset creation and deletion, with exact IP/hostname validation delegated to the repository.
- Explicit allow/deny scope entries with a reason/reference.
- Scope table refresh and project-specific asset/scope views.
- Network scan entry point requires an ACTIVE project and an explicit `Allowed` scope entry for the exact target before starting the worker.
- Scan still requires the operator's explicit authorization confirmation.

## Important boundaries
- Scope matching is exact only; no CIDR, wildcard, range, URL or implicit DNS expansion.
- Network scan UI still accepts a single IP address only.
- This milestone checks authorization immediately before starting the current network worker. It does not yet interrupt an already-running scan if an administrator revokes scope mid-run.
- The generic `ScopedTaskGateway` is not yet the universal path for every task type. All future scan/task entry points must use the gateway; direct scheduler submission remains a bypass until migrated.
- Project editing/status administration, scope-entry deletion, role-based permissions, audit log of scope changes and signed authorization records are not implemented here.

## Validation
Build and tests must be run on a machine with Qt 6 development packages. Do not infer compilation success from source/ZIP integrity checks.
