# Report integrity pipeline — 5.88.0

This integration test exercises the portable C++ modules in sequence:

1. Normalize and persist a synthetic finding in SQLite.
2. Capture scanner-produced evidence in the controlled evidence vault.
3. Reload the finding and confirm the evidence reference and SHA-256 digest persisted.
4. Produce a deterministic JSON report fixture from the persisted record.
5. Create and verify a SHA-256 report manifest.
6. Modify the report and confirm manifest verification fails.
7. Modify the evidence artifact and confirm evidence verification fails.
8. Confirm traversal and symbolic-link report paths are rejected.

The fixture is intentionally synthetic and uses loopback-only data. It validates cross-module persistence and integrity contracts, not vulnerability scanning accuracy. The Qt `ReportExporter` PDF/HTML/JSON integration tests remain separate and require Qt6.
