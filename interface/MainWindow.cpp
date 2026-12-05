#include "MainWindow.h"
#include <argus/evidence/EvidenceAccessJournal.h>
#include "pages/BasicPages.h"
#include "pages/ProjectsScopePage.h"
#include "pages/TaskCenterPage.h"
#include "pages/EventCenterPage.h"
#include "pages/AdminSecurityPage.h"
#include "../core/Finding.h"
#include "../core/CancellationToken.h"
#include "../core/tasks/AuditTaskService.h"
#include "../core/tasks/TaskRecord.h"
#include "../database/FindingRepository.h"
#include "../database/FindingWorkflowRepository.h"
#include "../database/FindingEvidenceRepository.h"
#include "../database/ProjectAssetRepository.h"
#include "../reports/ReportExporter.h"
#include "../database/ReportHistoryRepository.h"
#include "../database/VulnerabilityIntelligenceRepository.h"
#include "../database/EventRepository.h"
#include "../engines/web/WebAuditEngine.h"
#include "../engines/api/OpenApiAuditEngine.h"
#include <QApplication>
#include <QStackedWidget>
#include <QHBoxLayout>
#include <QVBoxLayout>
#include <QLabel>
#include <QStatusBar>
#include <QMessageBox>
#include <QTableWidgetItem>
#include <QFileDialog>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QHostAddress>
#include <QUrl>
#include <QHostInfo>
#include <QMap>
#include <QSet>
#include <QPushButton>
#include <QToolButton>
#include <QCheckBox>
#include <QSpinBox>
#include <QLineEdit>
#include <QDateTime>
#include <QCloseEvent>
#include <QThread>
#include <QMetaObject>
#include <QJsonArray>
#include <QFrame>
#include <QComboBox>
#include <QInputDialog>
#include <QHeaderView>
#include <QInputDialog>
#include <QTableWidget>
#include <QScrollArea>
#include <QHash>
#include <QTimer>
#include <QEvent>
#include <memory>
#include <string>
#include <algorithm>
#ifndef ARGUS_VERSION
#define ARGUS_VERSION "5.32.0"
#endif

static QList<int> parsePorts(const QString &s) {
    QList<int> out; QSet<int> seen;
    for (const auto &part : s.split(',', Qt::SkipEmptyParts)) {
        bool ok=false; const int p=part.trimmed().toInt(&ok);
        if(ok && p>0 && p<=65535 && !seen.contains(p)){out<<p;seen.insert(p);}
    }
    return out;
}
static QLabel *sectionLabel(const QString &text, QWidget *parent) {
    auto *l=new QLabel(text,parent); l->setObjectName("NavSection"); return l;
}
static QPushButton *navButton(const QString &glyph,const QString &text,int index,QWidget *parent) {
    auto *b=new QPushButton(glyph+"   "+text,parent); b->setProperty("navIndex",index); b->setObjectName("NavButton");
    b->setCursor(Qt::PointingHandCursor); b->setMinimumHeight(42); b->setCheckable(true); return b;
}

MainWindow::MainWindow(const Argus::AuthSession &session,QWidget *parent):QMainWindow(parent),m_session(session) {
    qRegisterMetaType<QList<Finding>>();
    setWindowTitle(QString("ARGUS Professional %1").arg(ARGUS_VERSION)); resize(1440,900); setMinimumSize(1100,700);
    m_repository=new FindingRepository; QString error;
    if(!m_repository->open(&error)) QMessageBox::warning(this,"SQLite", "Initialisation du dépôt impossible : "+error);
    m_workflowRepository=new FindingWorkflowRepository(m_repository->path());
    if(!m_workflowRepository->initialize(&error)) QMessageBox::warning(this,"Workflow des constats","Initialisation du suivi impossible : "+error);
    m_evidenceRepository=new FindingEvidenceRepository(m_repository->path());
    if(!m_evidenceRepository->initialize(&error)) QMessageBox::warning(this,"Preuves techniques","Initialisation du registre de preuves impossible : "+error);
    m_reportHistoryRepository=new ReportHistoryRepository(m_repository->path());
    if(!m_reportHistoryRepository->initialize(&error)) QMessageBox::warning(this,"Historique des rapports","Initialisation impossible : "+error);
    m_vulnerabilityIntelligence=new VulnerabilityIntelligenceRepository(m_repository->path());
    if(!m_vulnerabilityIntelligence->initialize(&error)) QMessageBox::warning(this,"Intelligence vulnérabilités","Initialisation impossible : "+error);
    m_projectAssets=new ProjectAssetRepository(m_repository->path());
    if(!m_projectAssets->initialize(&error)) QMessageBox::warning(this,"Projets et actifs", "Initialisation du registre impossible : "+error);
    m_auditService=new Argus::AuditTaskService(m_repository->path(),2);
    if(!m_auditService->initialize(&error)) QMessageBox::critical(this,"Moteur central des audits", "Initialisation impossible : "+error);
    m_authRepository=new Argus::AuthRepository(m_repository->path());
    m_eventRepository=new EventRepository(m_repository->path());
    if(!m_eventRepository->initialize(&error)) QMessageBox::warning(this,"Journal des événements","Initialisation impossible : "+error);
    if(m_auditService){
        connect(m_auditService->scheduler(), &Argus::TaskScheduler::taskChanged, this, [this](const Argus::TaskRecord &task){
            if(task.id==m_activeTaskId) m_status->setText(QString("%1 — %2%3").arg(task.message).arg(task.progress).arg("%"));
            if(task.status==Argus::TaskStatus::Running && m_eventRepository){
                AuditEvent event; event.eventKey="task_started:"+task.id; event.eventType="TASK_STARTED"; event.severity="INFO";
                event.projectId=task.payload.value("projectId").toString(); event.taskId=task.id; event.target=task.payload.value("target").toString();
                event.title="Audit démarré"; event.message=task.message; m_eventRepository->appendOnce(event,nullptr);
            }
        });
        connect(m_auditService->scheduler(), &Argus::TaskScheduler::taskCompleted, this, &MainWindow::handleAuditTaskCompleted);
    }

    auto *central=new QWidget(this); central->setObjectName("AppRoot");
    auto *root=new QHBoxLayout(central); root->setContentsMargins(0,0,0,0); root->setSpacing(0);
    auto *sidebar=new QFrame(central); sidebar->setObjectName("Sidebar"); sidebar->setFixedWidth(238);
    auto *side=new QVBoxLayout(sidebar); side->setContentsMargins(14,18,14,16); side->setSpacing(7);
    auto *brand=new QLabel("◈  ARGUS",sidebar); brand->setObjectName("Brand");
    auto *version=new QLabel(QString("PROFESSIONAL  •  %1").arg(ARGUS_VERSION),sidebar); version->setObjectName("BrandSub");
    side->addWidget(brand); side->addWidget(version); side->addSpacing(22);
    side->addWidget(sectionLabel("ESPACE DE SUPERVISION",sidebar));
    m_stack=new QStackedWidget(central);
    m_dashboard=new DashboardPage; m_network=new NetworkPage; m_web=new WebPage; m_dns=new DnsPage;
    m_results=new ResultsPage; m_history=new HistoryPage; m_projectsPage=new ProjectsScopePage(m_projectAssets);
    m_taskCenter=new TaskCenterPage(m_auditService?m_auditService->scheduler():nullptr,m_session.can("task.cancel"));
    m_eventCenter=new EventCenterPage(m_eventRepository,m_auditService?m_auditService->scheduler():nullptr);
    m_adminSecurity=new AdminSecurityPage(m_authRepository,m_eventRepository,m_session);
    m_stack->addWidget(m_dashboard); m_stack->addWidget(m_network); m_stack->addWidget(m_web);
    m_stack->addWidget(m_dns); m_stack->addWidget(m_results); m_stack->addWidget(m_history); m_stack->addWidget(m_projectsPage); m_stack->addWidget(m_taskCenter); m_stack->addWidget(m_eventCenter); m_stack->addWidget(m_adminSecurity);
    const QStringList icons={"▦","⌁","◎","⌕","▤","◷","▣","≡","♧","⚙"};
    const QStringList names={"Vue générale","Audit réseau","Sécurité Web","DNS & domaines","Constats","Historique","Projets & périmètres","Centre des tâches","Événements & alertes","Sécurité administrative"};
    for(int i=0;i<names.size();++i){auto *b=navButton(icons[i],names[i],i,sidebar);if(i==9&&!m_session.can("admin.manage")){b->setEnabled(false);b->setToolTip("Réservé aux administrateurs.");}side->addWidget(b);connect(b,&QPushButton::clicked,this,[this,i,sidebar]{if(i==9&&!m_session.can("admin.manage"))return;m_stack->setCurrentIndex(i);if(i==9&&m_adminSecurity)m_adminSecurity->refresh();for(auto *w:sidebar->findChildren<QPushButton*>("NavButton"))w->setChecked(w->property("navIndex").toInt()==i);});}
    side->addStretch();
    auto *scope=new QLabel("PÉRIMÈTRE AUTORISÉ\nLes analyses doivent être réalisées uniquement sur des systèmes pour lesquels vous disposez d'une autorisation explicite.",sidebar);
    scope->setObjectName("ScopeNotice"); scope->setWordWrap(true); side->addWidget(scope);

    auto *content=new QWidget(central); auto *contentLayout=new QVBoxLayout(content); contentLayout->setContentsMargins(0,0,0,0); contentLayout->setSpacing(0);
    auto *topbar=new QFrame(content); topbar->setObjectName("Topbar"); topbar->setFixedHeight(72);
    auto *top=new QHBoxLayout(topbar); top->setContentsMargins(24,10,24,10); top->setSpacing(12);
    auto *context=new QLabel("Centre de supervision",topbar); context->setObjectName("PageContext");
    m_globalSearch=new QLineEdit(topbar); m_globalSearch->setObjectName("GlobalSearch"); m_globalSearch->setPlaceholderText("Rechercher dans les constats…"); m_globalSearch->setClearButtonEnabled(true); m_globalSearch->setMaximumWidth(330);
    auto *notify=new QToolButton(topbar); notify->setText("♧"); notify->setToolTip("Notifications"); notify->setObjectName("TopTool");
    auto *theme=new QPushButton("☾  Thème",topbar); theme->setObjectName("TopAction");
    auto *language=new QComboBox(topbar); language->addItems({"FR","EN"}); language->setToolTip("Langue de l'interface"); language->setObjectName("LanguageSelect");
    auto *profile=new QPushButton(QString("●  %1 · %2").arg(m_session.username,m_session.role),topbar); profile->setObjectName("ProfileLabel"); profile->setEnabled(m_session.role=="ADMIN");
    top->addWidget(context); top->addStretch(); top->addWidget(m_globalSearch); top->addWidget(notify); top->addWidget(theme); top->addWidget(language); top->addWidget(profile);
    contentLayout->addWidget(topbar); contentLayout->addWidget(m_stack,1);
    root->addWidget(sidebar); root->addWidget(content,1); setCentralWidget(central);
    for(auto *w:sidebar->findChildren<QPushButton*>("NavButton"))w->setChecked(w->property("navIndex").toInt()==0);
    connect(theme,&QPushButton::clicked,this,[this,theme]{m_darkTheme=!m_darkTheme;applyTheme();theme->setText(m_darkTheme?"☾  Thème":"☀  Thème");});
    connect(language,qOverload<int>(&QComboBox::currentIndexChanged),this,[this](int i){statusBar()->showMessage(i==0?"Langue sélectionnée : français":"Language selected: English — traduction complète en cours d'intégration",4500);});
    connect(m_globalSearch,&QLineEdit::textChanged,this,&MainWindow::filterResults);
    connect(notify,&QToolButton::clicked,this,[this]{m_stack->setCurrentWidget(m_eventCenter);if(m_eventCenter)m_eventCenter->refresh();});
    connect(profile,&QPushButton::clicked,this,&MainWindow::manageUsers);
    m_status=new QLabel("Prêt",this); m_serviceState=new QLabel("●  Services locaux prêts",this);
    statusBar()->addWidget(m_serviceState); statusBar()->addPermanentWidget(m_status);
    connect(m_network,&NetworkPage::startRequested,this,&MainWindow::startScan);
    connect(m_network,&NetworkPage::cancelRequested,this,&MainWindow::cancelScan);
    connect(m_dns->resolveButton(),&QPushButton::clicked,this,&MainWindow::resolveDns);
    connect(m_web->auditButton(),&QPushButton::clicked,this,&MainWindow::runWebAudit);
    connect(m_web->cancelButton(),&QPushButton::clicked,this,&MainWindow::cancelWebAudit);
    connect(m_web->apiAuditButton(),&QPushButton::clicked,this,&MainWindow::runApiAudit);
    m_results->exportButton()->setText("Exporter un rapport");
    connect(m_results->exportButton(),&QPushButton::clicked,this,&MainWindow::exportJson);
    connect(m_results->manageButton(),&QPushButton::clicked,this,&MainWindow::manageSelectedFinding);
    connect(m_history->verifyEvidenceJournalButton(),&QPushButton::clicked,this,&MainWindow::verifyEvidenceJournal);
    const bool canAudit=m_session.can("audit.execute");
    m_network->startButton()->setEnabled(canAudit);m_dns->resolveButton()->setEnabled(canAudit);
    m_web->auditButton()->setEnabled(canAudit);m_web->apiAuditButton()->setEnabled(canAudit);
    m_results->manageButton()->setEnabled(m_session.can("finding.manage"));m_results->exportButton()->setEnabled(m_session.can("report.export"));m_history->snapshotButton()->setEnabled(m_session.can("report.export"));
    connect(m_history->snapshotButton(),&QPushButton::clicked,this,[this]{QString label=QInputDialog::getText(this,"Instantané de rapport","Nom de cet instantané :",QLineEdit::Normal,"Audit ARGUS");if(label.isNull())return;QString error;qint64 id=0;auto fs=m_repository->latest(10000,&error);if(!error.isEmpty()||!m_reportHistoryRepository->saveSnapshot(label,fs,&id,&error)){QMessageBox::critical(this,"Instantané",error);return;}QMessageBox::information(this,"Instantané",QString("Instantané #%1 enregistré avec %2 constat(s).").arg(id).arg(fs.size()));});
    auto refreshArtifactIntegrity=[this](bool verifyNow){
        if(!m_reportHistoryRepository||!m_history)return;
        QString error;QList<QStringList> display;
        const auto recentRuns=m_reportHistoryRepository->runs(50,&error);
        if(!error.isEmpty()){statusBar()->showMessage("Historique des rapports : "+error,7000);return;}
        for(const auto&run:recentRuns){
            const auto records=m_reportHistoryRepository->artifacts(run.id,&error);
            if(!error.isEmpty()){statusBar()->showMessage("Artefacts : "+error,7000);return;}
            for(const auto&artifact:records){
                QString state="Non vérifié";QString detail="Cliquez sur Vérifier pour contrôler ce fichier.";
                if(verifyNow){
                    const auto result=m_reportHistoryRepository->verifyArtifact(artifact);
                    switch(result.status){
                    case ArtifactIntegrityStatus::Verified: state="INTÈGRE"; break;
                    case ArtifactIntegrityStatus::ReportMissing: state="RAPPORT ABSENT"; break;
                    case ArtifactIntegrityStatus::ManifestMissing: state="MANIFESTE ABSENT"; break;
                    case ArtifactIntegrityStatus::UnsafePath: state="CHEMIN REFUSÉ"; break;
                    case ArtifactIntegrityStatus::SizeMismatch: state="TAILLE MODIFIÉE"; break;
                    case ArtifactIntegrityStatus::HashMismatch: state="EMPREINTE MODIFIÉE"; break;
                    case ArtifactIntegrityStatus::ManifestInvalid: state="MANIFESTE INVALIDE"; break;
                    case ArtifactIntegrityStatus::ReadError: state="ERREUR DE LECTURE"; break;
                    }
                    detail=result.detail;
                }
                display.append({QString("#%1 — %2").arg(run.id).arg(run.label),artifact.format,QFileInfo(artifact.filePath).fileName(),state,detail});
            }
        }
        m_history->displayArtifacts(display);
        statusBar()->showMessage(verifyNow?QString("Contrôle terminé : %1 rapport(s) examiné(s).").arg(display.size()):QString("%1 rapport(s) dans l’historique.").arg(display.size()),6000);
    };
    connect(m_history->verifyArtifactsButton(),&QPushButton::clicked,this,[refreshArtifactIntegrity]{refreshArtifactIntegrity(true);});
    refreshArtifactIntegrity(false);
    connect(m_history->compareButton(),&QPushButton::clicked,this,[this]{
 QString error;const auto runs=m_reportHistoryRepository->runs(2,&error);
 if(!error.isEmpty()||runs.size()<2){QMessageBox::information(this,"Comparaison",error.isEmpty()?"Il faut au moins deux instantanés enregistrés.":error);return;}
 ReportDelta d;if(!m_reportHistoryRepository->compare(runs[1].id,runs[0].id,&d,&error)){QMessageBox::critical(this,"Comparaison",error);return;}
 QList<QStringList> rows;
 for(const auto&f:d.newFindings)rows.append({"NOUVEAU",f.severity,f.target,f.title});
 for(const auto&f:d.resolvedFindings)rows.append({"ABSENT DU NOUVEL AUDIT",f.severity,f.target,f.title});
 for(const auto&change:d.severityChanges)rows.append({"GRAVITÉ MODIFIÉE",change.previous.severity+" → "+change.current.severity,change.current.target,change.current.title});
 const QString summary=QString("Nouveaux : %1  |  Absents du nouvel audit : %2  |  Persistants : %3  |  Changements de gravité : %4\nAttention : une absence ne prouve pas à elle seule la correction d'une vulnérabilité.")
  .arg(d.newFindings.size()).arg(d.resolvedFindings.size()).arg(d.persistentFindings.size()).arg(d.severityChanges.size());
 m_history->displayComparison(QString("%1 → %2").arg(runs[1].label,runs[0].label),summary,rows);
 statusBar()->showMessage("Comparaison des deux derniers instantanés affichée.",5000);
});
    connect(m_results->table(),&QTableWidget::cellDoubleClicked,this,[this](int r,int){auto*t=m_results->table();QString details;for(int c=0;c<t->columnCount();++c)details+=t->horizontalHeaderItem(c)->text()+":\n"+(t->item(r,c)?t->item(r,c)->text():QString())+"\n\n";QMessageBox::information(this,"Détail du constat",details);});
    applyTheme(); refreshHistory();
    qApp->installEventFilter(this);
    m_idleTimer=new QTimer(this);m_idleTimer->setSingleShot(true);
    connect(m_idleTimer,&QTimer::timeout,this,[this]{recordSecurityEvent("SESSION_IDLE_TIMEOUT","WARNING","Session expirée",m_session.username+" — déconnexion après 15 minutes d’inactivité.");statusBar()->showMessage("Session expirée pour inactivité.");close();});
    resetIdleTimeout();
    recordSecurityEvent("SESSION_STARTED","INFO","Session ouverte",m_session.username+" — rôle "+m_session.role);

}
MainWindow::~MainWindow(){recordSecurityEvent("SESSION_ENDED","INFO","Session fermée",m_session.username);if(qApp)qApp->removeEventFilter(this);delete m_authRepository; delete m_auditService; delete m_eventRepository; delete m_vulnerabilityIntelligence; delete m_reportHistoryRepository; delete m_evidenceRepository; delete m_workflowRepository; delete m_projectAssets; delete m_repository;}
bool MainWindow::eventFilter(QObject *watched,QEvent *event){
 Q_UNUSED(watched);
 switch(event->type()){
 case QEvent::MouseButtonPress:case QEvent::MouseButtonRelease:case QEvent::KeyPress:case QEvent::KeyRelease:case QEvent::Wheel:case QEvent::TouchBegin:case QEvent::TouchUpdate: resetIdleTimeout();break;
 default:break;
 }
 return QMainWindow::eventFilter(watched,event);
}
void MainWindow::resetIdleTimeout(){if(m_idleTimer)m_idleTimer->start(15*60*1000);}
bool MainWindow::recordEvidenceJournalEvent(const QString &action, const QString &sha256, const QString &actor) {
    if (!m_repository || sha256.size() != 64) return false;
    const QString journalPath = m_repository->path() + QStringLiteral(".evidence-journal");
    argus::evidence::EvidenceAccessJournal journal(journalPath.toStdString());
    const QString effectiveActor = actor.isEmpty() ? m_session.username : actor;
    const auto result = journal.append(effectiveActor.toStdString(), action.toStdString(), sha256.toLower().toStdString());
    if (!result) {
        if (m_status) m_status->setText(QStringLiteral("Journal du coffre : ") + QString::fromStdString(result.error));
        recordSecurityEvent(QStringLiteral("EVIDENCE_JOURNAL_FAILURE"), QStringLiteral("WARNING"),
                            QStringLiteral("Échec du journal de preuves"), QString::fromStdString(result.error));
        return false;
    }
    return true;
}

void MainWindow::verifyEvidenceJournal() {
    if (!m_session.can("finding.manage")) {
        QMessageBox::warning(this, QStringLiteral("Permission refusée"),
                             QStringLiteral("Votre rôle ne permet pas de vérifier le coffre de preuves."));
        return;
    }
    if (!m_repository) return;
    argus::evidence::EvidenceAccessJournal journal((m_repository->path() + QStringLiteral(".evidence-journal")).toStdString());
    const auto result = journal.verify();
    const QString message = result
        ? QStringLiteral("Journal intègre.\nÉvénements vérifiés : %1\nEmpreinte de tête : %2")
              .arg(static_cast<qulonglong>(result.verifiedRecords))
              .arg(QString::fromStdString(result.headHash))
        : QStringLiteral("ÉCHEC D'INTÉGRITÉ DU JOURNAL\nÉvénements vérifiés avant erreur : %1\nDétail : %2")
              .arg(static_cast<qulonglong>(result.verifiedRecords))
              .arg(QString::fromStdString(result.error));
    if (m_status) m_status->setText(result ? QStringLiteral("Journal du coffre vérifié") : QStringLiteral("ALERTE : journal du coffre invalide"));
    QMessageBox::information(this, QStringLiteral("Intégrité du coffre de preuves"), message);
}

void MainWindow::recordSecurityEvent(const QString&type,const QString&severity,const QString&title,const QString&message){
 if(!m_eventRepository)return;AuditEvent event;event.eventKey=type+":"+m_session.username+":"+QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);event.eventType=type;event.severity=severity;event.title=title;event.message=message;m_eventRepository->append(event,nullptr);
}

void MainWindow::applyTheme(){
    const QString dark=R"(QWidget#AppRoot{background:#0b1220;color:#e5eaf3;font-family:'Inter','Segoe UI',sans-serif;font-size:10pt;} QFrame#Sidebar{background:#101a2b;border-right:1px solid #26344a;} QLabel#Brand{font-size:23pt;font-weight:800;color:#f4f7fb;} QLabel#BrandSub{font-size:8pt;letter-spacing:2px;color:#7f91ad;} QLabel#NavSection{font-size:8pt;font-weight:700;color:#70829e;padding:8px 7px;} QPushButton#NavButton{color:#aab8cc;text-align:left;border:0;border-radius:8px;padding:8px 12px;background:transparent;font-weight:600;} QPushButton#NavButton:hover{background:#1b2a40;color:#fff;} QPushButton#NavButton:checked{background:#173b61;color:#76bdff;border-left:3px solid #39a5ff;} QLabel#ScopeNotice{background:#17263a;border:1px solid #2c405a;border-radius:8px;color:#9fb0c7;padding:12px;font-size:8pt;} QFrame#Topbar{background:#101a2b;border-bottom:1px solid #26344a;} QLabel#PageContext{font-size:15pt;font-weight:700;color:#f1f5fb;} QLineEdit#GlobalSearch{background:#17243a;border:1px solid #30415a;border-radius:8px;padding:9px 12px;color:#e7edf7;} QPushButton#TopAction,QToolButton#TopTool,QComboBox#LanguageSelect{background:#1a2940;color:#dce7f6;border:1px solid #30415a;border-radius:7px;padding:8px 11px;} QLabel#ProfileLabel{color:#cbd6e6;font-weight:600;padding-left:8px;} QStatusBar{background:#101a2b;color:#9aabc2;border-top:1px solid #26344a;} QTableWidget{background:#111c2e;alternate-background-color:#16243a;color:#dce6f4;gridline-color:#283a53;border:1px solid #293b55;border-radius:8px;selection-background-color:#204d78;} QHeaderView::section{background:#1a2940;color:#aebed3;border:0;border-bottom:1px solid #30415a;padding:9px;font-weight:700;} QLineEdit,QPlainTextEdit,QSpinBox{background:#142138;color:#e5edf8;border:1px solid #30415a;border-radius:6px;padding:7px;} QPushButton{background:#1c5b91;color:white;border:0;border-radius:7px;padding:9px 14px;font-weight:600;} QPushButton:hover{background:#2474b5;} QGroupBox{border:1px solid #30415a;border-radius:8px;margin-top:12px;padding:12px;color:#dce6f4;font-weight:700;} QGroupBox::title{subcontrol-origin:margin;left:12px;padding:0 5px;} QLabel{color:inherit;} )";
    const QString light=R"(QWidget#AppRoot{background:#f3f6fb;color:#1d2939;font-family:'Inter','Segoe UI',sans-serif;font-size:10pt;} QFrame#Sidebar{background:#fff;border-right:1px solid #dce3ed;} QLabel#Brand{font-size:23pt;font-weight:800;color:#14243a;} QLabel#BrandSub{font-size:8pt;letter-spacing:2px;color:#718096;} QLabel#NavSection{font-size:8pt;font-weight:700;color:#8492a6;padding:8px 7px;} QPushButton#NavButton{color:#526176;text-align:left;border:0;border-radius:8px;padding:8px 12px;background:transparent;font-weight:600;} QPushButton#NavButton:hover{background:#edf3fa;color:#172b46;} QPushButton#NavButton:checked{background:#e5f2ff;color:#1263a3;border-left:3px solid #2387d1;} QLabel#ScopeNotice{background:#f0f5fb;border:1px solid #d9e3ef;border-radius:8px;color:#53657c;padding:12px;font-size:8pt;} QFrame#Topbar{background:#fff;border-bottom:1px solid #dce3ed;} QLabel#PageContext{font-size:15pt;font-weight:700;color:#14243a;} QLineEdit#GlobalSearch{background:#f6f8fb;border:1px solid #d7e0eb;border-radius:8px;padding:9px 12px;color:#26364b;} QPushButton#TopAction,QToolButton#TopTool,QComboBox#LanguageSelect{background:#f5f7fa;color:#334155;border:1px solid #d8e1eb;border-radius:7px;padding:8px 11px;} QLabel#ProfileLabel{color:#40516a;font-weight:600;padding-left:8px;} QStatusBar{background:#fff;color:#64748b;border-top:1px solid #dce3ed;} QTableWidget{background:#fff;alternate-background-color:#f7f9fc;color:#26364b;gridline-color:#e4eaf1;border:1px solid #dce3ed;border-radius:8px;selection-background-color:#dceeff;} QHeaderView::section{background:#edf2f7;color:#42536a;border:0;border-bottom:1px solid #dce3ed;padding:9px;font-weight:700;} QLineEdit,QPlainTextEdit,QSpinBox{background:#fff;color:#26364b;border:1px solid #d4deea;border-radius:6px;padding:7px;} QPushButton{background:#1769a6;color:white;border:0;border-radius:7px;padding:9px 14px;font-weight:600;} QPushButton:hover{background:#0f568e;} QGroupBox{border:1px solid #d7e0eb;border-radius:8px;margin-top:12px;padding:12px;color:#334155;font-weight:700;} QGroupBox::title{subcontrol-origin:margin;left:12px;padding:0 5px;} QLabel{color:inherit;} )";
    qApp->setStyleSheet(m_darkTheme?dark:light);
}
void MainWindow::filterResults(const QString &query){auto*t=m_results->table();const QString q=query.trimmed();for(int r=0;r<t->rowCount();++r){bool match=q.isEmpty();for(int c=0;c<t->columnCount()&&!match;++c)if(t->item(r,c)&&t->item(r,c)->text().contains(q,Qt::CaseInsensitive))match=true;t->setRowHidden(r,!match);}}
void MainWindow::setBusy(bool busy){m_network->startButton()->setEnabled(!busy && m_session.can("audit.execute"));m_network->cancelButton()->setEnabled(busy);m_serviceState->setText(busy?"●  Analyse en cours":"●  Services locaux prêts");}
void MainWindow::startScan(){
    if(!m_session.can("audit.execute")){QMessageBox::warning(this,"Permission refusée","Votre rôle ne permet pas de lancer un audit.");return;}
    if(!m_activeTaskId.isEmpty()){QMessageBox::information(this,"Scan","Une tâche d’audit est déjà active dans l’interface.");return;}
    if(!m_network->authorization()->isChecked()){QMessageBox::warning(this,"Autorisation requise","Confirmez l'autorisation avant le scan.");return;}
    QHostAddress target;if(!target.setAddress(m_network->target()->text().trimmed())){QMessageBox::warning(this,"Cible invalide","Saisissez une adresse IP unique (IPv4/IPv6), pas un nom DNS ni un CIDR.");return;}
    const QString projectId=m_projectsPage?m_projectsPage->selectedProjectId():QString();
    if(projectId.isEmpty()){QMessageBox::warning(this,"Projet requis","Sélectionnez un projet actif avant de lancer un scan.");return;}
    const auto tcp=parsePorts(m_network->tcpPorts()->text()),udp=parsePorts(m_network->udpPorts()->text());
    if(tcp.isEmpty()&&udp.isEmpty()){QMessageBox::warning(this,"Ports invalides","Saisissez au moins un port valide.");return;}
    QString error; m_activeTaskId=m_auditService?m_auditService->submitNetwork(projectId,target.toString(),tcp,udp,m_network->timeout()->value(),m_network->delay()->value(),&error):QString();
    if(m_activeTaskId.isEmpty()){QMessageBox::warning(this,"Tâche refusée",error.isEmpty()?"Le moteur central est indisponible.":error);return;}
    setBusy(true);m_status->setText("Audit réseau accepté par le contrôle central — en attente d’exécution…");
}
void MainWindow::cancelScan(){cancelWebAudit();}
void MainWindow::appendFindings(const QList<Finding>&items){for(const auto&f:items)addFinding(f);}
void MainWindow::addFinding(const Finding&f){
    m_sessionFindings.append(f);auto*t=m_results->table();t->setSortingEnabled(false);const int row=t->rowCount();t->insertRow(row);
    const QStringList values{f.timestamp,f.target,f.category,f.title,f.severity,f.state,f.evidence};
    for(int c=0;c<values.size();++c)t->setItem(row,c,new QTableWidgetItem(values[c]));
    QString workflowError; const FindingWorkflow workflow=m_workflowRepository?m_workflowRepository->get(f,&workflowError):FindingWorkflow{};
    auto *statusItem=new QTableWidgetItem(workflow.status); statusItem->setData(Qt::UserRole,FindingWorkflowRepository::fingerprint(f)); t->setItem(row,7,statusItem);
    t->setItem(row,8,new QTableWidgetItem(workflow.confidence));
    t->setSortingEnabled(true);filterResults(m_globalSearch?m_globalSearch->text():QString());
    QString err;if(!m_repository->save(f,&err))m_status->setText("Erreur SQLite : "+err);
    refreshHistory();
}
void MainWindow::manageSelectedFinding(){
    if(!m_session.can("finding.manage")){QMessageBox::warning(this,"Permission refusée","Votre rôle ne permet pas de modifier les constats.");return;}
    auto *table=m_results->table(); const int row=table->currentRow();
    if(row<0||!table->item(row,7)){QMessageBox::information(this,"Gestion des constats","Sélectionnez d'abord un constat.");return;}
    const QString fp=table->item(row,7)->data(Qt::UserRole).toString(); Finding selected; bool found=false;
    for(const auto &f:m_sessionFindings) if(FindingWorkflowRepository::fingerprint(f)==fp){selected=f;found=true;break;}
    if(!found){QMessageBox::warning(this,"Constat introuvable","Le constat sélectionné n'est plus disponible dans cette session.");return;}
    QString error; const auto current=m_workflowRepository->get(selected,&error);
    if(!error.isEmpty()){QMessageBox::warning(this,"SQLite",error);return;}
    const QStringList statuses{"OPEN","IN_PROGRESS","ACCEPTED","RESOLVED","FALSE_POSITIVE"};
    const QStringList confidences{"UNVERIFIED","SUSPECTED","CONFIRMED"};
    bool ok=false;
    const QString status=QInputDialog::getItem(this,"Cycle de vie du constat","Statut :",statuses,statuses.indexOf(current.status),false,&ok);if(!ok)return;
    const QString confidence=QInputDialog::getItem(this,"Qualification du constat","Niveau de confiance :",confidences,confidences.indexOf(current.confidence),false,&ok);if(!ok)return;
    const QString note=QInputDialog::getMultiLineText(this,"Note d'analyse","Note analyste (max. 8000 caractères) :",current.analystNote,&ok);if(!ok)return;
    if(!m_workflowRepository->update(selected,status,confidence,note,m_session.username,&error)){QMessageBox::warning(this,"Enregistrement impossible",error);return;}
    table->item(row,7)->setText(status);table->item(row,8)->setText(confidence);
    if(m_vulnerabilityIntelligence && QMessageBox::question(this,"Intelligence vulnérabilités","Ajouter ou mettre à jour les références CVE, CWE et le score CVSS de ce constat ?")==QMessageBox::Yes){
        const auto existing=m_vulnerabilityIntelligence->get(selected,&error);
        const QString cve=QInputDialog::getText(this,"Référence CVE","CVE (ex. CVE-2024-12345) :",QLineEdit::Normal,existing.cve,&ok);if(ok){
            const QString cwe=QInputDialog::getText(this,"Référence CWE","CWE (ex. CWE-79) :",QLineEdit::Normal,existing.cwe,&ok);if(ok){
                const QString cvss=QInputDialog::getText(this,"Score CVSS","Score numérique 0.0 à 10.0 (laisser vide si inconnu) :",QLineEdit::Normal,existing.cvss,&ok);if(ok){
                    VulnerabilityMetadata metadata;
                    if(!m_vulnerabilityIntelligence->save(selected,cve,cwe,cvss,confidence,status,&metadata,&error)) QMessageBox::warning(this,"Métadonnées non enregistrées",error);
                    else QMessageBox::information(this,"Priorisation ARGUS",QString("Métadonnées enregistrées.\nPriorité : %1\n%2\n\nLe score CVSS est fourni par l'analyste et n'est pas recalculé par ARGUS.").arg(metadata.priority,metadata.rationale));
                }
            }
        }
    }
    const int events=m_workflowRepository->historyCount(selected,&error);
    const int existingEvidence=m_evidenceRepository?m_evidenceRepository->count(selected,&error):0;
    m_status->setText(QString("Suivi enregistré — %1 événement(s), %2 preuve(s).").arg(events).arg(existingEvidence));
    if(QMessageBox::question(this,"Preuves techniques",QString("Ce constat possède %1 preuve(s). Voulez-vous en ajouter une ?").arg(existingEvidence))!=QMessageBox::Yes){
        if(existingEvidence>0){const auto records=m_evidenceRepository->list(selected,100,&error);QString summary;for(const auto &e:records){const bool intact=m_evidenceRepository->verifyIntegrity(e);recordEvidenceJournalEvent(intact?QStringLiteral("VERIFY"):QStringLiteral("VERIFY_FAILED"),e.sha256);recordEvidenceJournalEvent(QStringLiteral("VIEW"),e.sha256);summary+=QString("[%1] %2\nIntégrité : %3\nSHA-256 : %4\nHorodatage : %5\n\n").arg(e.evidenceType,e.summary,intact?"VÉRIFIÉE":"ÉCHEC — contenu modifié",e.sha256,e.capturedAt);}QMessageBox::information(this,"Preuves enregistrées",summary);}
        return;
    }
    const QStringList types{"HTTP_RESPONSE","TLS_CERTIFICATE","DNS_RESPONSE","NETWORK_OBSERVATION","SCREENSHOT_REFERENCE","LOG_EXCERPT","MANUAL"};
    const QString type=QInputDialog::getItem(this,"Type de preuve","Catégorie :",types,0,false,&ok);if(!ok)return;
    const QString summary=QInputDialog::getText(this,"Résumé de la preuve","Résumé court (max. 512 caractères) :",QLineEdit::Normal,QString(),&ok);if(!ok)return;
    const QString body=QInputDialog::getMultiLineText(this,"Contenu probant","Extrait technique ou observation (max. 32 768 caractères) :",QString(),&ok);if(!ok)return;
    const QString steps=QInputDialog::getMultiLineText(this,"Reproduction","Étapes reproductibles (max. 12 000 caractères) :",QString(),&ok);if(!ok)return;
    const QString fix=QInputDialog::getMultiLineText(this,"Remédiation","Recommandation de correction (max. 8 000 caractères) :",selected.remediation,&ok);if(!ok)return;
    QString digest;
    if(!m_evidenceRepository||!m_evidenceRepository->add(selected,type,summary,body,steps,fix,m_session.username,&digest,&error)){QMessageBox::warning(this,"Enregistrement de preuve impossible",error);return;}
    if(!recordEvidenceJournalEvent(QStringLiteral("CAPTURE"),digest))
        m_status->setText("Preuve ajoutée, mais journalisation impossible — vérifier le journal du coffre.");
    else
        m_status->setText("Preuve ajoutée et journalisée — SHA-256 "+digest.left(16)+"…");
    QMessageBox::information(this,"Preuve enregistrée","La preuve est liée au constat et son empreinte SHA-256 a été calculée.\n\n"+digest+"\n\nCette empreinte garantit l'intégrité du texte enregistré, pas l'authenticité de la source.");
}

void MainWindow::resolveDns(){
    if(!m_session.can("audit.execute")){QMessageBox::warning(this,"Permission refusée","Votre rôle ne permet pas d’effectuer cette opération.");return;}
    const QString host=m_dns->hostname()->text().trimmed();if(host.isEmpty())return;
    const QString projectId=m_projectsPage?m_projectsPage->selectedProjectId():QString();
    if(projectId.isEmpty()){QMessageBox::warning(this,"Projet requis","Sélectionnez un projet actif et autorisez explicitement ce nom d'hôte dans son périmètre.");return;}
    QString dbError; bool active=false;
    for(const auto &project:m_projectAssets->projects(10000,&dbError))if(project.id==projectId&&project.status.compare("ACTIVE",Qt::CaseInsensitive)==0){active=true;break;}
    QString reason; const auto decision=m_projectAssets->authorizeTarget(projectId,host,&reason,&dbError);
    if(!dbError.isEmpty()||!active||decision!=Argus::ScopeDecision::Allowed){QMessageBox::warning(this,"Cible DNS hors périmètre",!dbError.isEmpty()?dbError:(!active?"Projet inactif.":(reason.isEmpty()?"Nom d'hôte non explicitement autorisé.":reason)));return;}
    m_dns->output()->setPlainText("Résolution autorisée en cours : "+host);
    QHostInfo::lookupHost(host,this,[this,host,projectId](const QHostInfo&info){
        QString recheckError; bool stillActive=false;
        for(const auto &project:m_projectAssets->projects(10000,&recheckError))
            if(project.id==projectId&&project.status.compare("ACTIVE",Qt::CaseInsensitive)==0){stillActive=true;break;}
        QString recheckReason;
        const auto recheck=m_projectAssets->authorizeTarget(projectId,host,&recheckReason,&recheckError);
        if(!recheckError.isEmpty()||!stillActive||recheck!=Argus::ScopeDecision::Allowed){
            m_dns->output()->appendPlainText("Résultat DNS ignoré : autorisation retirée ou contrôle impossible.");
            return;
        }
        if(info.error()!=QHostInfo::NoError){m_dns->output()->appendPlainText("Erreur : "+info.errorString());addFinding(makeFinding(host,"DNS","Résolution système","Info","ERROR",info.errorString()));return;}
        for(const auto&a:info.addresses()){m_dns->output()->appendPlainText(a.toString());addFinding(makeFinding(host,"DNS","Adresse résolue","Info","RESOLVED",a.toString()));}
    });
}

void MainWindow::persistAutomaticEvidence(const Finding &finding, const QString &engine) {
    if (!m_evidenceRepository) return;
    // Never persist scope-denial/revocation or cancellation notices as audit evidence.
    if (finding.state.startsWith(QStringLiteral("SCOPE_"))
        || finding.state == QStringLiteral("CANCELLED")) return;
    QJsonObject record;
    record.insert(QStringLiteral("schema"), QStringLiteral("argus.audit-observation.v1"));
    record.insert(QStringLiteral("engine"), engine);
    record.insert(QStringLiteral("observed_at_utc"), finding.timestamp);
    record.insert(QStringLiteral("target"), finding.target);
    record.insert(QStringLiteral("category"), finding.category);
    record.insert(QStringLiteral("title"), finding.title);
    record.insert(QStringLiteral("severity"), finding.severity);
    record.insert(QStringLiteral("state"), finding.state);
    record.insert(QStringLiteral("observation"), finding.evidence);
    record.insert(QStringLiteral("remediation"), finding.remediation);
    const QString body = QString::fromUtf8(QJsonDocument(record).toJson(QJsonDocument::Indented));
    const QString steps = engine == QStringLiteral("WEB")
        ? QStringLiteral("Collecte automatique depuis le résultat de l'audit HTTP/TLS en lecture seule. Aucun endpoint supplémentaire n'est appelé.")
        : QStringLiteral("Collecte automatique depuis l'analyse du document de spécification OpenAPI. Aucun endpoint API n'est appelé.");
    QString digest, error;
    if (!m_evidenceRepository->add(finding, QStringLiteral("AUDIT_OBSERVATION"),
            finding.title.left(512), body, steps, finding.remediation,
            QStringLiteral("argus-engine"), &digest, &error)) {
        m_status->setText(QStringLiteral("Constat conservé, mais preuve automatique non enregistrée : ") + error);
        return;
    }
    if(!recordEvidenceJournalEvent(QStringLiteral("CAPTURE"),digest,QStringLiteral("argus-engine"))) {
        m_status->setText(QStringLiteral("Preuve automatique enregistrée, mais journalisation impossible."));
        return;
    }
    m_status->setText(QStringLiteral("Preuve d'audit enregistrée et journalisée — SHA-256 : ") + digest.left(16) + QStringLiteral("…"));
}

void MainWindow::runWebAudit(){
    if(!m_session.can("audit.execute")){QMessageBox::warning(this,"Permission refusée","Votre rôle ne permet pas de lancer un audit.");return;}
    if(!m_activeTaskId.isEmpty()) return;
    const QUrl url(m_web->url()->text().trimmed(),QUrl::StrictMode);
    if(!url.isValid()||url.host().isEmpty()||(url.scheme()!="http"&&url.scheme()!="https")||!url.userInfo().isEmpty()){
        QMessageBox::warning(this,"URL invalide","Saisissez une URL HTTP/HTTPS valide, sans identifiants intégrés.");return;
    }
    const QString projectId=m_projectsPage?m_projectsPage->selectedProjectId():QString();
    if(projectId.isEmpty()){QMessageBox::warning(this,"Projet requis","Sélectionnez un projet actif et autorisez explicitement le nom d'hôte.");return;}
    QString error;m_activeTaskId=m_auditService?m_auditService->submitWeb(projectId,url,5000,&error):QString();
    if(m_activeTaskId.isEmpty()){QMessageBox::warning(this,"Audit Web refusé",error.isEmpty()?"Moteur central indisponible.":error);return;}
    setBusy(true);m_web->auditButton()->setEnabled(false);m_web->apiAuditButton()->setEnabled(false);m_web->cancelButton()->setEnabled(true);
    m_web->output()->setPlainText("Audit HTTP non destructif soumis au moteur central — périmètre contrôlé à la soumission et à l’exécution.");
    m_status->setText("Audit Web en attente…");
}

void MainWindow::runApiAudit(){
    if(!m_session.can("audit.execute")){QMessageBox::warning(this,"Permission refusée","Votre rôle ne permet pas de lancer un audit.");return;}
    if(!m_activeTaskId.isEmpty()) return;
    const QUrl url(m_web->apiSpecUrl()->text().trimmed(),QUrl::StrictMode);
    if(!url.isValid()||url.host().isEmpty()||!url.userInfo().isEmpty()||(url.scheme()!="http"&&url.scheme()!="https")){
        QMessageBox::warning(this,"URL invalide","Saisissez une URL HTTP/HTTPS valide vers un document OpenAPI JSON, sans identifiants.");return;
    }
    const QString projectId=m_projectsPage?m_projectsPage->selectedProjectId():QString();
    if(projectId.isEmpty()){QMessageBox::warning(this,"Projet requis","Sélectionnez un projet actif et autorisez explicitement le nom d'hôte.");return;}
    QString error;m_activeTaskId=m_auditService?m_auditService->submitOpenApi(projectId,url,6000,&error):QString();
    if(m_activeTaskId.isEmpty()){QMessageBox::warning(this,"Audit OpenAPI refusé",error.isEmpty()?"Moteur central indisponible.":error);return;}
    setBusy(true);m_web->apiAuditButton()->setEnabled(false);m_web->auditButton()->setEnabled(false);m_web->cancelButton()->setEnabled(true);
    m_web->output()->setPlainText("Analyse de la spécification OpenAPI JSON soumise au moteur central. Aucun endpoint API ne sera appelé.");
    m_status->setText("Audit OpenAPI en attente…");
}

void MainWindow::cancelWebAudit(){
    if(!m_session.can("task.cancel")){QMessageBox::warning(this,"Permission refusée","Votre rôle ne permet pas d’annuler les tâches.");return;}
    if(m_activeTaskId.isEmpty()||!m_auditService)return;
    QString error;
    if(!m_auditService->cancel(m_activeTaskId,&error)&&!error.isEmpty())m_status->setText("Annulation impossible : "+error);
    else {m_status->setText("Annulation demandée au moteur central…");m_web->output()->appendPlainText("\nAnnulation demandée…");}
}

void MainWindow::handleAuditTaskCompleted(const Argus::TaskRecord &task){
    if(m_eventRepository){
        AuditEvent event; event.eventKey="task_finished:"+task.id; event.eventType="TASK_FINISHED";
        event.severity=task.status==Argus::TaskStatus::Failed?"ERROR":(task.status==Argus::TaskStatus::Cancelled?"WARNING":"INFO");
        event.projectId=task.payload.value("projectId").toString(); event.taskId=task.id; event.target=task.payload.value("target").toString();
        event.title=task.status==Argus::TaskStatus::Failed?"Audit échoué":(task.status==Argus::TaskStatus::Cancelled?"Audit annulé":"Audit terminé");
        event.message=task.error.isEmpty()?task.message:task.error; m_eventRepository->appendOnce(event,nullptr);
    }
    statusBar()->showMessage(task.status==Argus::TaskStatus::Failed?"Alerte ARGUS : un audit a échoué":"Un audit vient de se terminer — consulter le journal des événements",10000);
    if(m_eventCenter)m_eventCenter->refresh();

    if(task.id!=m_activeTaskId)return;
    const QJsonDocument doc=QJsonDocument::fromJson(task.resultJson.toUtf8());
    QList<Finding> findings;
    if(doc.isArray())for(const auto &value:doc.array()){
        const auto o=value.toObject();
        findings.append({o.value("timestamp").toString(),o.value("target").toString(),o.value("category").toString(),o.value("title").toString(),o.value("severity").toString(),o.value("state").toString(),o.value("evidence").toString(),o.value("remediation").toString()});
    }
    const QString engine=task.type==Argus::AuditTaskService::NetworkAudit?QStringLiteral("NETWORK"):(task.type==Argus::AuditTaskService::WebAudit?QStringLiteral("WEB"):QStringLiteral("OPENAPI"));
    for(const auto &f:findings){addFinding(f);if(engine!="NETWORK")persistAutomaticEvidence(f,engine);if(engine!="NETWORK")m_web->output()->appendPlainText(QString("[%1] %2 — %3\nPreuve : %4\nCorrection : %5\n").arg(f.severity,f.title,f.state,f.evidence,f.remediation));}
    const bool failed=task.status==Argus::TaskStatus::Failed;
    const bool cancelled=task.status==Argus::TaskStatus::Cancelled;
    m_status->setText(failed?QString("Échec de la tâche : %1").arg(task.error):(cancelled?QString("%1 annulé : %2 constat(s) partiel(s) conservé(s).").arg(engine).arg(findings.size()):QString("%1 terminé : %2 constat(s).").arg(engine).arg(findings.size())));
    m_activeTaskId.clear();setBusy(false);
    m_web->auditButton()->setEnabled(m_session.can("audit.execute"));m_web->apiAuditButton()->setEnabled(m_session.can("audit.execute"));m_web->cancelButton()->setEnabled(false);
    if(engine=="NETWORK")m_stack->setCurrentWidget(m_results);
}

void MainWindow::refreshHistory(){if(!m_repository||!m_history)return;QString error;const auto rows=m_repository->latest(500,&error);auto*t=m_history->table();t->setSortingEnabled(false);t->setRowCount(0);int high=0,medium=0;for(const auto&f:rows){const int r=t->rowCount();t->insertRow(r);const QStringList v{f.timestamp,f.target,f.category,f.title,f.severity,f.state};for(int c=0;c<v.size();++c)t->setItem(r,c,new QTableWidgetItem(v[c]));if(f.severity.compare("High",Qt::CaseInsensitive)==0)++high;else if(f.severity.compare("Medium",Qt::CaseInsensitive)==0)++medium;}t->setSortingEnabled(true);m_dashboard->setSummary(rows.size(),high,medium);if(!error.isEmpty())m_status->setText("Historique : "+error);}
void MainWindow::exportJson(){
    if(!m_session.can("report.export")){QMessageBox::warning(this,"Permission refusée","Votre rôle ne permet pas d’exporter les rapports.");return;}
    const QStringList filters{"Rapport PDF (*.pdf)","Rapport HTML (*.html)","Données JSON (*.json)"};
    QString selected=filters.first();
    QString path=QFileDialog::getSaveFileName(this,"Exporter un rapport ARGUS","argus-audit-report.pdf",filters.join(";;"),&selected);
    if(path.isEmpty())return;
    const QString ext=selected.contains("HTML")?"html":(selected.contains("JSON")?"json":"pdf");
    if(!path.endsWith("."+ext,Qt::CaseInsensitive))path+="."+ext;
    QString error;
    const auto findings=m_repository->latest(10000,&error);
    if(!error.isEmpty()){QMessageBox::critical(this,"Rapport ARGUS",error);return;}
    ReportExporter exporter(m_workflowRepository,m_evidenceRepository);
    ReportDelta comparison;
    bool hasComparison=false;
    if(m_reportHistoryRepository) {
        QString comparisonError;
        const auto previousRuns=m_reportHistoryRepository->runs(1,&comparisonError);
        if(comparisonError.isEmpty() && !previousRuns.isEmpty()) {
            // Compare the most recent saved snapshot with the current findings before
            // the current export is added to history.
            qint64 temporaryCurrentId=0;
            if(m_reportHistoryRepository->saveSnapshot("Comparaison temporaire avant export",findings,&temporaryCurrentId,&comparisonError)) {
                hasComparison=m_reportHistoryRepository->compare(previousRuns.first().id,temporaryCurrentId,&comparison,&comparisonError);
                // The temporary snapshot is retained as the report's current audit snapshot.
            }
        }
    }
    if(hasComparison) exporter.setComparison(&comparison);
    bool ok=false;
    if(ext=="html")ok=exporter.exportHtml(findings,path,&error);
    else if(ext=="json")ok=exporter.exportJson(findings,path,&error);
    else ok=exporter.exportPdf(findings,path,&error);
    if(!ok){QMessageBox::critical(this,"Rapport ARGUS",error.isEmpty()?"La génération du rapport a échoué.":error);return;}
    qint64 snapshotId=0; QString historyError;
    if(hasComparison) {
        const auto latestRuns=m_reportHistoryRepository->runs(1,&historyError);
        if(!latestRuns.isEmpty()) snapshotId=latestRuns.first().id;
    } else if(m_reportHistoryRepository && !m_reportHistoryRepository->saveSnapshot(QString("Export %1").arg(QDateTime::currentDateTimeUtc().toString("yyyy-MM-dd HH:mm:ss")),findings,&snapshotId,&historyError)) {
        m_status->setText("Rapport exporté ; instantané non enregistré : "+historyError);
    }
    if(historyError.isEmpty() && snapshotId>0 && m_reportHistoryRepository) {
        if(!m_reportHistoryRepository->recordArtifact(snapshotId,ext.toUpper(),path,path+".manifest",&historyError))
            m_status->setText("Rapport exporté, mais association à l’historique impossible : "+historyError);
        else {
            m_status->setText(QString("Rapport %1 exporté, enregistré et associé à l’instantané #%2.").arg(ext.toUpper()).arg(snapshotId));
            if(m_history && m_history->verifyArtifactsButton()) m_history->verifyArtifactsButton()->click();
        }
    } else if(historyError.isEmpty()) {
        m_status->setText(QString("Rapport %1 exporté (%2 constats), sans instantané associé.").arg(ext.toUpper()).arg(findings.size()));
    } else {
        m_status->setText("Rapport exporté ; historique incomplet : "+historyError);
    }
    QMessageBox::information(this,"Rapport ARGUS",QString("Rapport créé :\n%1\n\nConstats inclus : %2\nManifeste : %3").arg(path).arg(findings.size()).arg(path+".manifest"));
}

void MainWindow::manageUsers(){
    if(!m_session.can("user.manage")||!m_authRepository)return;
    const QStringList actions{"Créer un compte","Modifier le rôle","Activer / désactiver un compte","Changer un mot de passe","Afficher les comptes","Historique des connexions"};
    bool ok=false;const QString action=QInputDialog::getItem(this,"Administration des comptes","Action :",actions,0,false,&ok);if(!ok)return;
    QString error;
    if(action==actions[0]){
        const QString username=QInputDialog::getText(this,"Nouveau compte","Nom d'utilisateur :",QLineEdit::Normal,{},&ok);if(!ok||username.isEmpty())return;
        const QString password=QInputDialog::getText(this,"Nouveau compte","Mot de passe (12 caractères minimum, majuscule, minuscule et chiffre) :",QLineEdit::Password,{},&ok);if(!ok)return;
        const QString role=QInputDialog::getItem(this,"Nouveau compte","Rôle :",{"ANALYST","VIEWER","ADMIN"},0,false,&ok);if(!ok)return;
        if(!m_authRepository->createUser(m_session,username,password,role,&error))QMessageBox::warning(this,"Création impossible",error);else {recordSecurityEvent("USER_CREATED","WARNING","Compte créé",m_session.username+" a créé "+username+" — "+role);QMessageBox::information(this,"Compte créé","Le compte a été créé.");}
    }else if(action==actions[1]||action==actions[2]||action==actions[3]){
        const auto users=m_authRepository->users(&error);QStringList names;for(const auto&u:users)if(u.username!=m_session.username)names<<u.username;
        if(names.isEmpty()){QMessageBox::information(this,"Comptes","Aucun autre compte à administrer.");return;}
        const QString username=QInputDialog::getItem(this,"Administration","Compte :",names,0,false,&ok);if(!ok)return;
        bool success=false;
        if(action==actions[1]){const QString role=QInputDialog::getItem(this,"Rôle","Nouveau rôle :",{"ANALYST","VIEWER","ADMIN"},0,false,&ok);if(!ok)return;success=m_authRepository->setRole(m_session,username,role,&error);}
        else if(action==actions[2]){const auto u=std::find_if(users.begin(),users.end(),[&](const Argus::AuthUser&x){return x.username==username;});const bool enabled=u==users.end()?false:!u->enabled;success=m_authRepository->setEnabled(m_session,username,enabled,&error);}
        else {const QString password=QInputDialog::getText(this,"Mot de passe","Nouveau mot de passe :",QLineEdit::Password,{},&ok);if(!ok)return;success=m_authRepository->changePassword(m_session,username,password,&error);}
        if(!success)QMessageBox::warning(this,"Modification impossible",error);else {recordSecurityEvent("USER_ADMIN_CHANGED","WARNING","Compte modifié",m_session.username+" a modifié le compte "+username+" — "+action);QMessageBox::information(this,"Administration","Modification enregistrée. Elle s'appliquera à la prochaine connexion de l'utilisateur.");}
    }else if(action==actions[5]){
        const auto records=m_authRepository->authEvents(200,&error);QString details;
        for(const auto &record:records)details+=QString("%1 — %2 — %3\n").arg(record.createdAtUtc,record.username,record.event);
        QMessageBox::information(this,"Historique des connexions",details.isEmpty()?(error.isEmpty()?"Aucun événement enregistré.":error):details);
    }else{
        const auto users=m_authRepository->users(&error);QString details;for(const auto&u:users)details+=QString("%1 — %2 — %3 — créé %4\n").arg(u.username,u.role,u.enabled?"ACTIF":"DÉSACTIVÉ",u.createdAtUtc);QMessageBox::information(this,"Comptes ARGUS",details.isEmpty()?error:details);
    }
}
QMainWindow *createMainWindow(const Argus::AuthSession &session){return new MainWindow(session);}
