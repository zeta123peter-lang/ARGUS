#pragma once
#include <QMainWindow>
#include "../core/Finding.h"
#include "../core/tasks/TaskRecord.h"
#include "../core/security/AuthRepository.h"
#include <QList>
#include <QString>
class ProjectsScopePage;
class TaskCenterPage;
class EventCenterPage;
class AdminSecurityPage;
class QEvent;
class EventRepository;
class ProjectAssetRepository;
class FindingWorkflowRepository;
class FindingEvidenceRepository;
class ReportHistoryRepository;
class VulnerabilityIntelligenceRepository;
namespace Argus { class AuditTaskService; }

class MainWindow final : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(const Argus::AuthSession &session, QWidget *parent=nullptr);
    ~MainWindow() override;
    bool eventFilter(QObject *watched, QEvent *event) override;
private slots:
    void startScan(); void cancelScan(); void resolveDns();
    void runWebAudit(); void cancelWebAudit(); void runApiAudit();
    void appendFindings(const QList<Finding> &items); void refreshHistory();
    void exportJson(); void applyTheme(); void filterResults(const QString &query);
    void manageSelectedFinding(); void manageUsers();
private:
    void addFinding(const Finding &f);
    void persistAutomaticEvidence(const Finding &f, const QString &engine);
    void setBusy(bool busy);
    void handleAuditTaskCompleted(const Argus::TaskRecord &task);
    class FindingRepository *m_repository=nullptr;
    class NetworkPage *m_network=nullptr; class DashboardPage *m_dashboard=nullptr;
    class DnsPage *m_dns=nullptr; class WebPage *m_web=nullptr;
    class HistoryPage *m_history=nullptr; class ResultsPage *m_results=nullptr;
    TaskCenterPage *m_taskCenter=nullptr;
    EventCenterPage *m_eventCenter=nullptr;
    AdminSecurityPage *m_adminSecurity=nullptr;
    EventRepository *m_eventRepository=nullptr;
    class QStackedWidget *m_stack=nullptr; class QLabel *m_status=nullptr;
    QList<Finding> m_sessionFindings; bool m_darkTheme=true;
    class QLineEdit *m_globalSearch=nullptr; class QLabel *m_serviceState=nullptr;
    ProjectAssetRepository *m_projectAssets=nullptr;
    FindingWorkflowRepository *m_workflowRepository=nullptr;
    FindingEvidenceRepository *m_evidenceRepository=nullptr;
    ReportHistoryRepository *m_reportHistoryRepository=nullptr;
    VulnerabilityIntelligenceRepository *m_vulnerabilityIntelligence=nullptr;
    ProjectsScopePage *m_projectsPage=nullptr;
    Argus::AuditTaskService *m_auditService=nullptr;
    QString m_activeTaskId;
    Argus::AuthSession m_session;
    Argus::AuthRepository *m_authRepository=nullptr;
    class QTimer *m_idleTimer=nullptr;
    void resetIdleTimeout();
    void recordSecurityEvent(const QString &type,const QString &severity,const QString &title,const QString &message);
    bool recordEvidenceJournalEvent(const QString &action, const QString &sha256, const QString &actor = QString());
    void verifyEvidenceJournal();
};
QMainWindow *createMainWindow(const Argus::AuthSession &session);
