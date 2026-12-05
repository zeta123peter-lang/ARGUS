cmake_minimum_required(VERSION 3.21)
project(ARGUS_Modules VERSION 5.88.0 LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
include(CTest)

# Standard C++20 modules are always available.
add_subdirectory(GraphQLSchemaAnalyzer-5.62.0)
add_subdirectory(GraphQLSchemaValidator-5.63.0)
add_subdirectory(GraphQLInterfaceUnionAnalyzer-5.64.0)
add_subdirectory(GraphQLInputValidator-5.65.0)
add_subdirectory(UnifiedFindingContract-5.67.0)

# These two historical GraphQL modules depend on Qt6. Include them only when
# the required Qt components are installed; their source is retained either way.
find_package(Qt6 QUIET COMPONENTS Core Test)
if(Qt6_FOUND)
  add_subdirectory(GraphQLDocumentParser-5.60.0)
  add_subdirectory(GraphQLSemanticAnalyzer-5.61.0)
else()
  message(STATUS "Qt6 not found: GraphQL 5.60/5.61 source retained but not built")
endif()

# Bridges the historical Qt Finding payload to the normalized 5.67 contract.
add_subdirectory(LegacyFindingAdapter-5.69.0)

# SQLite persistence for normalized findings (5.70).
add_subdirectory(UnifiedFindingRepository-5.70.0)

# 5.71 integration is performed by the Qt AuditTaskService in the parent application.

# Cross-module integration: legacy scanner payload -> normalized contract -> SQLite.
add_executable(LegacyFindingStorageIntegrationTests tests/LegacyFindingStorageIntegrationTests.cpp)
target_link_libraries(LegacyFindingStorageIntegrationTests PRIVATE argus_legacy_finding_adapter argus_finding_repository)
add_test(NAME LegacyFindingStorageIntegrationTests COMMAND LegacyFindingStorageIntegrationTests)

# SHA-256 evidence hashing and integrity verification (5.72).
add_subdirectory(EvidenceIntegrity-5.72.0)

add_subdirectory(AuditReportManifest-5.83.0)

# Integrity manifests for exported HTML/JSON/PDF report artifacts (5.83).
# Controlled artifact capture, content-addressed storage and verification (5.73/5.74 scanner text capture).
add_subdirectory(EvidenceArtifactStore-5.73.0)

# Cross-scanner correlation and audit lifecycle tracking (5.75).
add_subdirectory(FindingCorrelation-5.75.0)

# Persistent per-project audit snapshots and NEW/PERSISTENT/RESOLVED/REAPPEARED transitions (5.76).
add_subdirectory(AuditSnapshotRepository-5.76.0)

# Deterministic comparison summaries for consecutive persisted audit snapshots (5.78).
add_subdirectory(AuditComparisonService-5.78.0)

# Machine-readable and HTML rendering of audit lifecycle/severity comparisons (5.80).
add_subdirectory(AuditComparisonReport-5.80.0)

# End-to-end non-Qt pipeline: normalized finding -> SQLite -> evidence vault ->
# report JSON fixture -> SHA-256 manifest -> tamper detection. The Qt exporter
# remains covered by its dedicated parent-application tests.
add_executable(ReportIntegrityPipelineIntegrationTests tests_ReportIntegrityPipelineIntegrationTests.cpp)
target_link_libraries(ReportIntegrityPipelineIntegrationTests PRIVATE
  argus_evidence_artifact_store argus_audit_report_manifest argus_finding_repository)
add_test(NAME ReportIntegrityPipelineIntegrationTests COMMAND ReportIntegrityPipelineIntegrationTests)

# 5.93 append-only, hash-chained evidence access and lifecycle journal.
add_subdirectory(EvidenceAccessJournal-5.93.0)

# 5.94: orchestrate evidence capture with automatic lifecycle journal entries.
add_subdirectory(EvidenceLifecycleService-5.94.0)
