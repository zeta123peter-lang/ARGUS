cmake_minimum_required(VERSION 3.21)
project(ARGUSProfessional VERSION 6.06.2 LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTORCC ON)
find_package(Qt6 6.4 REQUIRED COMPONENTS Core Gui Widgets Network Sql)
add_executable(argus app/branding.qrc app/main.cpp core/security/AuthRepository.cpp core/security/AuthRepository.h interface/MainWindow.cpp interface/MainWindow.h interface/pages/BasicPages.cpp interface/pages/BasicPages.h interface/pages/ProjectsScopePage.cpp interface/pages/ProjectsScopePage.h interface/pages/TaskCenterPage.cpp interface/pages/TaskCenterPage.h interface/pages/EventCenterPage.cpp interface/pages/EventCenterPage.h interface/pages/AdminSecurityPage.cpp interface/pages/AdminSecurityPage.h database/EventRepository.cpp database/EventRepository.h core/NetworkAuditOrchestrator.cpp core/NetworkAuditOrchestrator.h core/Finding.h core/CancellationToken.h core/tasks/TaskRecord.h core/tasks/TaskRepository.h core/tasks/TaskRepository.cpp core/tasks/TaskScheduler.h core/tasks/TaskScheduler.cpp core/tasks/AuditTaskService.cpp core/tasks/AuditTaskService.h database/FindingRepository.cpp database/FindingRepository.h database/FindingWorkflowRepository.cpp database/FindingWorkflowRepository.h database/FindingEvidenceRepository.cpp database/FindingEvidenceRepository.h database/ProjectAssetRepository.cpp database/ProjectAssetRepository.h database/ReportHistoryRepository.cpp database/ReportHistoryRepository.h database/VulnerabilityIntelligenceRepository.cpp database/VulnerabilityIntelligenceRepository.h core/VulnerabilityClassifier.cpp core/VulnerabilityClassifier.h reports/ReportExporter.cpp reports/ReportExporter.h core/scope/ProjectAsset.h core/scope/ScopedTaskGateway.h core/scope/ScopedTaskGateway.cpp engines/network/NetworkScanEngine.cpp engines/network/NetworkScanEngine.h engines/protocols/ProtocolAuditor.cpp engines/protocols/ProtocolAuditor.h engines/web/WebAuditEngine.cpp engines/web/WebAuditEngine.h engines/web/WebExposureScanner.cpp engines/web/WebExposureScanner.h engines/web/WebInputScanner.cpp engines/web/WebInputScanner.h engines/web/WebResponseAnalyzer.cpp engines/web/WebResponseAnalyzer.h engines/api/OpenApiAuditEngine.cpp engines/api/OpenApiAuditEngine.h core/correlation/FindingCorrelation.cpp core/correlation/FindingCorrelation.h database/FindingCorrelationRepository.cpp database/FindingCorrelationRepository.h engines/network/NetworkTargetPlanner.cpp engines/network/NetworkTargetPlanner.h engines/fingerprint/ServiceFingerprint.cpp engines/fingerprint/ServiceFingerprint.h)
# Build and expose the normalized finding, SQLite persistence, and evidence-integrity modules (5.88.0).
add_subdirectory(modules)
target_link_libraries(argus PRIVATE Qt6::Core Qt6::Gui Qt6::Widgets Qt6::Network Qt6::Sql
  argus_legacy_finding_adapter argus_finding_repository argus_evidence_integrity argus_evidence_artifact_store argus_finding_correlation argus_audit_report_manifest argus_evidence_access_journal argus_evidence_lifecycle_service)
target_compile_definitions(argus PRIVATE ARGUS_VERSION="${PROJECT_VERSION}")
if(MSVC)
 target_compile_options(argus PRIVATE /W4 /permissive-)
else()
 target_compile_options(argus PRIVATE -Wall -Wextra -Wpedantic)
endif()
include(CTest)
if(BUILD_TESTING)
 find_package(Threads REQUIRED)
 add_executable(argus_protocol_tests tests/protocol_auditor_test.cpp engines/protocols/ProtocolAuditor.cpp engines/fingerprint/ServiceFingerprint.cpp)
 target_link_libraries(argus_protocol_tests PRIVATE Qt6::Core Qt6::Network)
 add_test(NAME protocol_auditor_unit COMMAND argus_protocol_tests)
 add_executable(argus_protocol_loopback_tests tests/integration/protocol_loopback_test.cpp engines/protocols/ProtocolAuditor.cpp engines/fingerprint/ServiceFingerprint.cpp)
 target_link_libraries(argus_protocol_loopback_tests PRIVATE Qt6::Core Qt6::Network Threads::Threads)
 add_test(NAME protocol_loopback_integration COMMAND argus_protocol_loopback_tests)
 add_executable(argus_database_tests tests/database_repository_test.cpp database/FindingRepository.cpp)
 target_link_libraries(argus_database_tests PRIVATE Qt6::Core Qt6::Sql)
 add_test(NAME sqlite_repository_integration COMMAND argus_database_tests)
 add_executable(argus_project_asset_tests tests/project_asset_repository_test.cpp database/ProjectAssetRepository.cpp)
 target_link_libraries(argus_project_asset_tests PRIVATE Qt6::Core Qt6::Sql Qt6::Network)
 add_test(NAME project_asset_scope_integration COMMAND argus_project_asset_tests)

 add_executable(argus_scope_gateway_tests tests/scope_gateway_test.cpp
   core/scope/ScopedTaskGateway.cpp core/tasks/TaskRecord.h core/tasks/TaskRepository.h
   core/tasks/TaskRepository.cpp core/tasks/TaskScheduler.h core/tasks/TaskScheduler.cpp
   database/ProjectAssetRepository.cpp)
 target_link_libraries(argus_scope_gateway_tests PRIVATE Qt6::Core Qt6::Sql Qt6::Network)
 add_test(NAME scope_enforced_task_gateway COMMAND argus_scope_gateway_tests)
 add_executable(argus_task_scheduler_tests tests/task_scheduler_test.cpp core/tasks/TaskRecord.h core/tasks/TaskRepository.h core/tasks/TaskRepository.cpp core/tasks/TaskScheduler.h core/tasks/TaskScheduler.cpp)
 target_link_libraries(argus_task_scheduler_tests PRIVATE Qt6::Core Qt6::Sql)
 add_test(NAME task_scheduler_integration COMMAND argus_task_scheduler_tests)
 add_executable(argus_scope_revocation_engine_tests tests/scope_revocation_engine_test.cpp engines/network/NetworkScanEngine.cpp)
 target_link_libraries(argus_scope_revocation_engine_tests PRIVATE Qt6::Core Qt6::Network)
 add_test(NAME scope_revocation_stops_network_probes COMMAND argus_scope_revocation_engine_tests)
endif()
if(BUILD_TESTING)
 add_executable(argus_network_target_planner_tests
   tests/network/network_target_planner_test.cpp
   engines/network/NetworkTargetPlanner.cpp)
 target_link_libraries(argus_network_target_planner_tests PRIVATE Qt6::Core Qt6::Network)
 add_test(NAME network_target_planner_ipv4_ipv6_scope COMMAND argus_network_target_planner_tests)
endif()

include(GNUInstallDirs)
install(TARGETS argus
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
  BUNDLE DESTINATION .)

# Linux desktop integration: launcher and scalable application icon.
if(UNIX AND NOT APPLE)
  install(FILES packaging/linux/argus.desktop
    DESTINATION ${CMAKE_INSTALL_DATAROOTDIR}/applications)
  install(FILES packaging/linux/argus.svg
    DESTINATION ${CMAKE_INSTALL_DATAROOTDIR}/icons/hicolor/scalable/apps)
  install(FILES assets/branding/argus-icon.png
    DESTINATION ${CMAKE_INSTALL_DATAROOTDIR}/icons/hicolor/512x512/apps RENAME argus.png)
endif()

# Native package metadata. Linux builds produce a Debian package; Windows
# builds produce an NSIS installer when NSIS is available on the builder.
set(CPACK_PACKAGE_NAME "argus-professional")
set(CPACK_PACKAGE_VENDOR "ARGUS Project")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "ARGUS - authorized cybersecurity assessment platform")
set(CPACK_PACKAGE_DESCRIPTION "ARGUS is a C++20/Qt desktop application for authorized network, web and API security assessment. It is free software distributed without commercial subscription.")
set(CPACK_PACKAGE_VERSION ${PROJECT_VERSION})
set(CPACK_PACKAGE_INSTALL_DIRECTORY "ARGUS Professional")
set(CPACK_PACKAGE_CONTACT "ARGUS Project")
set(CPACK_PACKAGE_FILE_NAME "ARGUS-Professional-${PROJECT_VERSION}-${CMAKE_SYSTEM_PROCESSOR}")
if(WIN32)
  set(CPACK_GENERATOR "NSIS")
  set(CPACK_NSIS_DISPLAY_NAME "ARGUS Professional ${PROJECT_VERSION}")
  set(CPACK_NSIS_PACKAGE_NAME "ARGUS Professional")
  set(CPACK_NSIS_ENABLE_UNINSTALL_BEFORE_INSTALL ON)
  set(CPACK_NSIS_MODIFY_PATH OFF)
  set(CPACK_NSIS_INSTALLED_ICON_NAME "bin\argus.exe")
  set(CPACK_NSIS_URL_INFO_ABOUT "")
elseif(UNIX AND NOT APPLE)
  set(CPACK_GENERATOR "DEB")
  set(CPACK_DEBIAN_PACKAGE_MAINTAINER "ARGUS Project")
  set(CPACK_DEBIAN_PACKAGE_SECTION "utils")
  set(CPACK_DEBIAN_PACKAGE_PRIORITY "optional")
  set(CPACK_DEBIAN_PACKAGE_DEPENDS "libqt6sql6-sqlite")
  set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
  set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
endif()
include(CPack)

if(BUILD_TESTING)
 add_executable(argus_web_audit_tests tests/web/web_audit_engine_test.cpp engines/web/WebAuditEngine.cpp engines/web/WebExposureScanner.cpp engines/web/WebInputScanner.cpp engines/web/WebResponseAnalyzer.cpp)
 target_link_libraries(argus_web_audit_tests PRIVATE Qt6::Core Qt6::Network)
 add_test(NAME web_audit_engine_integration COMMAND argus_web_audit_tests)
endif()

if(BUILD_TESTING)
 add_executable(argus_openapi_audit_tests tests/api/openapi_audit_test.cpp engines/api/OpenApiAuditEngine.cpp)
 target_link_libraries(argus_openapi_audit_tests PRIVATE Qt6::Core Qt6::Network)
 add_test(NAME openapi_spec_audit_integration COMMAND argus_openapi_audit_tests)
endif()

if(BUILD_TESTING)
 add_executable(argus_finding_workflow_tests tests/findings/finding_workflow_test.cpp database/FindingWorkflowRepository.cpp)
 target_link_libraries(argus_finding_workflow_tests PRIVATE Qt6::Core Qt6::Sql)
 add_test(NAME finding_workflow_repository COMMAND argus_finding_workflow_tests)
endif()

if(BUILD_TESTING)
 add_executable(argus_finding_evidence_tests tests/findings/finding_evidence_test.cpp database/FindingEvidenceRepository.cpp database/FindingWorkflowRepository.cpp)
 target_link_libraries(argus_finding_evidence_tests PRIVATE Qt6::Core Qt6::Sql)
 add_test(NAME finding_evidence_repository COMMAND argus_finding_evidence_tests)
endif()

if(BUILD_TESTING)
 add_executable(argus_report_export_tests tests/reports/report_exporter_test.cpp reports/ReportExporter.cpp core/correlation/FindingCorrelation.cpp database/FindingRepository.cpp database/FindingWorkflowRepository.cpp database/FindingEvidenceRepository.cpp database/ReportHistoryRepository.cpp)
 target_link_libraries(argus_report_export_tests PRIVATE Qt6::Core Qt6::Gui Qt6::Sql argus_audit_report_manifest argus_evidence_access_journal argus_evidence_lifecycle_service)
 add_test(NAME report_export_json_html_pdf COMMAND argus_report_export_tests)
 set_tests_properties(report_export_json_html_pdf PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen")
endif()

if(BUILD_TESTING)
 add_executable(argus_report_history_tests tests/reports/report_history_test.cpp database/ReportHistoryRepository.cpp)
 target_link_libraries(argus_report_history_tests PRIVATE Qt6::Core Qt6::Sql argus_audit_report_manifest argus_evidence_access_journal argus_evidence_lifecycle_service)
 add_test(NAME report_history_comparison COMMAND argus_report_history_tests)
endif()

if(BUILD_TESTING)
 add_executable(argus_vulnerability_intelligence_tests tests/vulnerabilities/vulnerability_intelligence_test.cpp core/VulnerabilityClassifier.cpp database/VulnerabilityIntelligenceRepository.cpp database/FindingWorkflowRepository.cpp)
 target_link_libraries(argus_vulnerability_intelligence_tests PRIVATE Qt6::Core Qt6::Sql)
 add_test(NAME vulnerability_intelligence_and_prioritization COMMAND argus_vulnerability_intelligence_tests)
endif()

if(BUILD_TESTING)
 add_executable(argus_finding_correlation_tests tests/correlation/finding_correlation_test.cpp core/correlation/FindingCorrelation.cpp database/FindingCorrelationRepository.cpp)
 target_link_libraries(argus_finding_correlation_tests PRIVATE Qt6::Core Qt6::Sql)
 add_test(NAME finding_correlation_and_deduplication COMMAND argus_finding_correlation_tests)
endif()

if(BUILD_TESTING)
 add_executable(argus_audit_task_service_tests tests/tasks/audit_task_service_test.cpp
   core/tasks/AuditTaskService.cpp core/scope/ScopedTaskGateway.cpp
   core/tasks/TaskScheduler.cpp core/tasks/TaskRepository.cpp
   core/NetworkAuditOrchestrator.cpp engines/network/NetworkScanEngine.cpp
   engines/network/NetworkTargetPlanner.cpp engines/protocols/ProtocolAuditor.cpp engines/web/WebAuditEngine.cpp
   engines/api/OpenApiAuditEngine.cpp database/ProjectAssetRepository.cpp
    engines/fingerprint/ServiceFingerprint.cpp
    engines/web/WebInputScanner.cpp
    engines/web/WebExposureScanner.cpp
    engines/web/WebResponseAnalyzer.cpp)
 target_link_libraries(argus_audit_task_service_tests PRIVATE Qt6::Core Qt6::Network Qt6::Sql
   argus_legacy_finding_adapter argus_finding_repository argus_evidence_integrity argus_evidence_artifact_store argus_finding_correlation)
 add_test(NAME unified_audit_task_service_scope COMMAND argus_audit_task_service_tests)
endif()

if(BUILD_TESTING)
 add_executable(argus_event_repository_tests tests/events/event_repository_test.cpp database/EventRepository.cpp)
 target_link_libraries(argus_event_repository_tests PRIVATE Qt6::Core Qt6::Sql)
 add_test(NAME audit_event_repository_integration COMMAND argus_event_repository_tests)
endif()

if(BUILD_TESTING)
 add_executable(argus_auth_repository_tests tests/security/auth_repository_test.cpp core/security/AuthRepository.cpp)
 target_link_libraries(argus_auth_repository_tests PRIVATE Qt6::Core Qt6::Sql)
 add_test(NAME user_authentication_and_rbac COMMAND argus_auth_repository_tests)
endif()

if(BUILD_TESTING)
 add_executable(argus_web_exposure_tests tests/web/web_exposure_scanner_test.cpp engines/web/WebExposureScanner.cpp)
 target_link_libraries(argus_web_exposure_tests PRIVATE Qt6::Core Qt6::Network)
 add_test(NAME web_common_exposure_checks COMMAND argus_web_exposure_tests)
endif()

if(BUILD_TESTING)
 add_executable(argus_web_input_tests tests/web/web_input_scanner_test.cpp engines/web/WebInputScanner.cpp)
 target_link_libraries(argus_web_input_tests PRIVATE Qt6::Core Qt6::Network)
 add_test(NAME web_input_reflection_and_sql_error_candidates COMMAND argus_web_input_tests)
endif()

# Link recovered unified finding modules into the real Qt application and its task-service integration test.
if(TARGET argus_finding_repository AND TARGET argus_legacy_finding_adapter)
  target_link_libraries(argus PRIVATE argus_finding_repository argus_legacy_finding_adapter argus_finding_correlation)
  if(TARGET argus_audit_task_service_tests)
    target_link_libraries(argus_audit_task_service_tests PRIVATE argus_finding_repository argus_legacy_finding_adapter)
  endif()
endif()


# Standalone, dependency-free service fingerprint parser tests.
if(BUILD_TESTING)
  add_executable(argus_service_fingerprint_tests
    tests/fingerprint/service_fingerprint_test.cpp
    engines/fingerprint/ServiceFingerprint.cpp)
  add_test(NAME service_fingerprint_parser COMMAND argus_service_fingerprint_tests)
endif()

# Pure C++ passive HTTP response-header analyzer tests (no network activity).
if(BUILD_TESTING)
 add_executable(argus_web_response_analyzer_tests tests/web/web_response_analyzer_test.cpp engines/web/WebResponseAnalyzer.cpp)
 add_test(NAME web_response_header_policy_analysis COMMAND argus_web_response_analyzer_tests)
endif()

# 5.92.0: explicit URL syntax and redirect destination authorization policy.
if(BUILD_TESTING)
  add_executable(argus_scope_target_policy_tests
    tests/scope_target_policy_test.cpp
    core/scope/ScopedTaskGateway.cpp core/tasks/TaskRecord.h core/tasks/TaskRepository.h
    core/tasks/TaskRepository.cpp core/tasks/TaskScheduler.h core/tasks/TaskScheduler.cpp
    database/ProjectAssetRepository.cpp)
  target_link_libraries(argus_scope_target_policy_tests PRIVATE Qt6::Core Qt6::Sql Qt6::Network)
  add_test(NAME scope_url_and_redirect_authorization COMMAND argus_scope_target_policy_tests)
endif()

# Embed the ARGUS icon into the Windows executable itself (Explorer/taskbar).
if(WIN32)
  enable_language(RC)
  target_sources(argus PRIVATE app/argus.rc app/argus-icon.ico)
  set_source_files_properties(app/argus-icon.ico PROPERTIES HEADER_FILE_ONLY TRUE)
endif()
