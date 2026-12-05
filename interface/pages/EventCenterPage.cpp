#include "EventCenterPage.h"
#include "../../database/EventRepository.h"
#include "../../core/tasks/TaskScheduler.h"
#include <QComboBox>
#include <QAbstractItemView>
#include <QFont>
#include <QLineEdit>
#include <QDateTime>
#include <QFile>
#include <QFileDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QTableWidget>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QVBoxLayout>
#include <QTimer>

EventCenterPage::EventCenterPage(EventRepository *repo,Argus::TaskScheduler *scheduler,QWidget *parent)
 :QWidget(parent),m_repository(repo),m_scheduler(scheduler){
 auto *root=new QVBoxLayout(this);auto *title=new QLabel(QStringLiteral("Centre des événements et notifications"),this);QFont f=title->font();f.setPointSize(17);f.setBold(true);title->setFont(f);root->addWidget(title);
 m_summary=new QLabel(QStringLiteral("Journal d'audit persistant"),this);root->addWidget(m_summary);
 auto *bar=new QHBoxLayout;m_severity=new QComboBox(this);m_severity->addItem("Toutes les sévérités","");m_severity->addItem("Information","INFO");m_severity->addItem("Avertissement","WARNING");m_severity->addItem("Erreur","ERROR");
 m_period=new QComboBox(this);m_period->addItem("Toute période",0);m_period->addItem("24 dernières heures",1);m_period->addItem("7 derniers jours",7);m_period->addItem("30 derniers jours",30);
 m_project=new QLineEdit(this);m_project->setPlaceholderText("Filtrer par identifiant de projet");m_project->setMaximumWidth(240);auto *refreshButton=new QPushButton("Actualiser",this);auto *exportButton=new QPushButton("Exporter JSON",this);bar->addWidget(m_severity);bar->addWidget(m_period);bar->addWidget(m_project);bar->addStretch();bar->addWidget(refreshButton);bar->addWidget(exportButton);root->addLayout(bar);
 m_table=new QTableWidget(this);m_table->setColumnCount(7);m_table->setHorizontalHeaderLabels({"Date (UTC)","Sévérité","Événement","Projet","Cible","Message","Tâche"});m_table->setSelectionBehavior(QAbstractItemView::SelectRows);m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);m_table->setAlternatingRowColors(true);m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);m_table->horizontalHeader()->setSectionResizeMode(5,QHeaderView::Stretch);root->addWidget(m_table,1);
 connect(refreshButton,&QPushButton::clicked,this,&EventCenterPage::refresh);connect(exportButton,&QPushButton::clicked,this,&EventCenterPage::exportJson);connect(m_severity,qOverload<int>(&QComboBox::currentIndexChanged),this,&EventCenterPage::refresh);connect(m_period,qOverload<int>(&QComboBox::currentIndexChanged),this,&EventCenterPage::refresh);connect(m_project,&QLineEdit::textChanged,this,&EventCenterPage::refresh);
 if(m_scheduler){connect(m_scheduler,&Argus::TaskScheduler::taskChanged,this,[this](const Argus::TaskRecord &){checkStalledTasks();});connect(m_scheduler,&Argus::TaskScheduler::taskCompleted,this,[this](const Argus::TaskRecord &){refresh();});}
 m_watchdog=new QTimer(this);m_watchdog->setInterval(60000);connect(m_watchdog,&QTimer::timeout,this,&EventCenterPage::checkStalledTasks);m_watchdog->start();refresh();
}
void EventCenterPage::refresh(){if(!m_repository){m_summary->setText("Dépôt d'événements indisponible.");return;}QString error;QDateTime since;const int days=m_period->currentData().toInt();if(days>0)since=QDateTime::currentDateTimeUtc().addDays(-days);const auto events=m_repository->list(m_severity->currentData().toString(),m_project->text().trimmed(),since,3000,&error);if(!error.isEmpty()){m_summary->setText("Erreur SQLite : "+error);return;}m_summary->setText(QString("%1 événement(s) affiché(s) · journal conservé dans SQLite").arg(events.size()));m_table->setRowCount(0);for(const auto &e:events){int r=m_table->rowCount();m_table->insertRow(r);QStringList v{e.createdAtUtc.toString(Qt::ISODate),e.severity,e.title,e.projectId,e.target,e.message,e.taskId};for(int c=0;c<v.size();++c)m_table->setItem(r,c,new QTableWidgetItem(v[c]));}}
void EventCenterPage::exportJson(){if(!m_repository)return;QString path=QFileDialog::getSaveFileName(this,"Exporter le journal", "argus-events.json","JSON (*.json)");if(path.isEmpty())return;QString error;const auto events=m_repository->list(QString(),QString(),{},10000,&error);if(!error.isEmpty()){QMessageBox::critical(this,"Export JSON",error);return;}QJsonArray array;for(const auto &e:events){QJsonObject o;o["id"]=static_cast<double>(e.id);o["event_key"]=e.eventKey;o["event_type"]=e.eventType;o["severity"]=e.severity;o["project_id"]=e.projectId;o["task_id"]=e.taskId;o["target"]=e.target;o["title"]=e.title;o["message"]=e.message;o["created_at_utc"]=e.createdAtUtc.toString(Qt::ISODateWithMs);array.append(o);}QJsonObject root;root["format"]="argus.audit-events.v1";root["exported_at_utc"]=QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);root["events"]=array;QFile file(path);if(!file.open(QIODevice::WriteOnly)||file.write(QJsonDocument(root).toJson(QJsonDocument::Indented))<0){QMessageBox::critical(this,"Export JSON",file.errorString());return;}QMessageBox::information(this,"Export JSON",QString("%1 événements exportés.").arg(events.size()));}
void EventCenterPage::checkStalledTasks(){if(!m_scheduler||!m_repository)return;QString error;const auto tasks=m_scheduler->tasks(1000,&error);if(!error.isEmpty())return;const auto now=QDateTime::currentDateTimeUtc();for(const auto &t:tasks){if(t.status!=Argus::TaskStatus::Running||!t.updatedAtUtc.isValid()||t.updatedAtUtc.secsTo(now)<600)continue;AuditEvent e;e.eventKey="task_stalled:"+t.id;e.eventType="TASK_STALLED";e.severity="WARNING";e.projectId=t.payload.value("projectId").toString();e.taskId=t.id;e.target=t.payload.value("target").toString();e.title="Tâche potentiellement bloquée";e.message=QString("Aucune mise à jour depuis au moins 10 minutes. Dernier état : %1").arg(t.message);if(m_repository->appendOnce(e,nullptr)){refresh();}}}
