# Evidence Artifact Store 5.73/5.74

The module stores scanner-produced files and text observations in a content-addressed evidence vault. `captureText` safely stages bounded scanner text inside a uniquely reserved temporary directory, delegates hashing and persistence to `capture`, and removes the staging directory. SHA-256 is verified before and after archival.

The Qt `AuditTaskService` now uses this API for non-empty legacy scanner evidence from Network, Web, and OpenAPI findings. Each finding is saved first, then its scanner observation is archived and attached to the normalized finding repository. The evidence root is `<database-path>.evidence`. This integration is source-level until the Qt application and its integration test are built on a host with Qt6 installed.

Build the standalone modules with CMake and run CTest.
