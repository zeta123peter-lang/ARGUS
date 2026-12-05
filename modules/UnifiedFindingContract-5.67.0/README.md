# ARGUS Professional 5.67.0 — Unified Finding Contract

Standalone C++20 integration foundation for normalizing findings emitted by ARGUS scanners.

## Build and test

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
```

## Contract

`Finding` unifies asset, endpoint, source module, severity, confidence, verification state, optional CVSS, CWE/CVE references and bounded evidence metadata. `normalizeFinding` trims and bounds text, checks required fields and CVSS range, and returns structured validation issues. A deterministic FNV-1a correlation key is generated when no ID is supplied.

## Important limits

- This is an independent library, not yet connected to the missing main ARGUS repository, Qt UI, SQLite persistence or scanner orchestrator.
- FNV-1a is a stable correlation key, **not** a cryptographic digest or unique proof of identity.
- `Reproduced`/`Validated` are caller-supplied states; this library does not perform vulnerability verification.
- Evidence paths and SHA-256 strings are metadata only; this module does not read files or verify digests.
