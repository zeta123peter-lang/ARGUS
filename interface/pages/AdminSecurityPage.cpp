#include "AdminSecurityPage.h"
#include "../../core/security/AuthRepository.h"
#include "../../database/EventRepository.h"
#include <QComboBox>
#include <QHash>
#include <QAbstractItemView>
#include <QFont>
#include <QInputDialog>
#include <QDateTime>
#include <QFile>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QTableWidget>
#include <QStringList>
#include <utility>
#include <QTabWidget>
#include <QVBoxLayout>

AdminSecurityPage::AdminSecurityPage(Argus::AuthRepository *auth,EventRepository *events,Argus::AuthSession session,QWidget *parent)
 :QWidget(parent),m_auth(auth),m_events(events),m_session(std::move(session)) {
 auto *root=new QVBoxLayout(this);auto *title=new QLabel("Centre de sécurité administratif",this);QFont f=title->font();f.setPointSize(17);f.setBold(true);title->setFont(f);root->addWidget(title);
 m_summary=new QLabel("Gestion des comptes, rôles et journaux de sécurité",this);root->addWidget(m_summary);
 auto *tabs=new QTabWidget(this);
 auto *accounts=new QWidget(tabs);auto *accountLayout=new QVBoxLayout(accounts);m_users=new QTableWidget(accounts);m_users->setColumnCount(5);m_users->setHorizontalHeaderLabels({"Identifiant","Utilisateur","Rôle","État","Création UTC"});m_users->setSelectionBehavior(QAbstractItemView::SelectRows);m_users->setSelectionMode(QAbstractItemView::SingleSelection);m_users->setEditTriggers(QAbstractItemView::NoEditTriggers);m_users->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);accountLayout->addWidget(m_users,1);
 auto *actions=new QHBoxLayout;auto *role=new QPushButton("Modifier le rôle",accounts);auto *enabled=new QPushButton("Activer / désactiver",accounts);auto *reload=new QPushButton("Actualiser",accounts);actions->addWidget(role);actions->addWidget(enabled);actions->addStretch();actions->addWidget(reload);accountLayout->addLayout(actions);tabs->addTab(accounts,"Comptes utilisateurs");
 auto *matrix=new QWidget(tabs);auto *matrixLayout=new QVBoxLayout(matrix);
 const QStringList permissions=Argus::AuthRepository::knownPermissions();
 auto *matrixTable=new QTableWidget(3,permissions.size()+1,matrix);
 QStringList headers={"Rôle"};
 const QHash<QString,QString> labels={{"data.read","Lire données"},{"audit.execute","Exécuter audit"},
  {"task.cancel","Annuler tâche"},{"finding.manage","Gérer constats"},{"report.export","Exporter rapport"},
  {"evidence.view","Consulter preuves"},{"evidence.manage","Gérer preuves"},
  {"security.log.export","Exporter journaux"},{"user.manage","Gérer utilisateurs"},{"admin.manage","Administration"},
  {"account.password.change","Changer son mot de passe"}};
 for(const auto &permission:permissions)headers<<labels.value(permission,permission);
 matrixTable->setHorizontalHeaderLabels(headers);
 const QStringList roles={"ADMIN","ANALYST","VIEWER"};
 for(int r=0;r<roles.size();++r){matrixTable->setItem(r,0,new QTableWidgetItem(roles[r]));
  const auto granted=Argus::AuthRepository::permissionsForRole(roles[r]);
  for(int c=0;c<permissions.size();++c){auto *item=new QTableWidgetItem(granted.contains(permissions[c])?"Oui":"Non");
   item->setFlags(item->flags()&~Qt::ItemIsEditable);matrixTable->setItem(r,c+1,item);}}
 matrixTable->setAlternatingRowColors(true);matrixTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
 matrixTable->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
 matrixLayout->addWidget(matrixTable);
 auto *hint=new QLabel("Matrice générée directement depuis le référentiel AuthRepository. Toute permission inconnue est refusée par défaut.",matrix);
 hint->setWordWrap(true);matrixLayout->addWidget(hint);tabs->addTab(matrix,"Matrice des permissions");
 auto *logs=new QWidget(tabs);auto *logLayout=new QVBoxLayout(logs);m_authEvents=new QTableWidget(logs);m_authEvents->setColumnCount(3);m_authEvents->setHorizontalHeaderLabels({"Date UTC","Utilisateur","Événement"});m_authEvents->setEditTriggers(QAbstractItemView::NoEditTriggers);m_authEvents->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);logLayout->addWidget(m_authEvents,1);auto *exportButton=new QPushButton("Exporter les journaux JSON",logs);logLayout->addWidget(exportButton,0,Qt::AlignRight);tabs->addTab(logs,"Journaux de sécurité");root->addWidget(tabs,1);
 connect(reload,&QPushButton::clicked,this,&AdminSecurityPage::refresh);connect(role,&QPushButton::clicked,this,&AdminSecurityPage::changeRole);connect(enabled,&QPushButton::clicked,this,&AdminSecurityPage::toggleEnabled);connect(exportButton,&QPushButton::clicked,this,&AdminSecurityPage::exportSecurityLog);refresh();
}
void AdminSecurityPage::refresh(){if(!m_auth)return;QString error;const auto users=m_auth->users(&error);if(!error.isEmpty()){m_summary->setText("Erreur de lecture des comptes : "+error);return;}m_users->setRowCount(0);int active=0,admins=0;for(const auto &u:users){int r=m_users->rowCount();m_users->insertRow(r);QStringList v{QString::number(u.id),u.username,u.role,u.enabled?"ACTIF":"DÉSACTIVÉ",u.createdAtUtc};for(int c=0;c<v.size();++c)m_users->setItem(r,c,new QTableWidgetItem(v[c]));if(u.enabled)++active;if(u.enabled&&u.role=="ADMIN")++admins;}const auto auth=m_auth->authEvents(200,&error);m_authEvents->setRowCount(0);for(const auto &e:auth){int r=m_authEvents->rowCount();m_authEvents->insertRow(r);QStringList v{e.createdAtUtc,e.username,e.event};for(int c=0;c<v.size();++c)m_authEvents->setItem(r,c,new QTableWidgetItem(v[c]));}m_summary->setText(QString("%1 compte(s) · %2 actif(s) · %3 administrateur(s) actif(s) · %4 événements de connexion récents").arg(users.size()).arg(active).arg(admins).arg(auth.size()));}
void AdminSecurityPage::changeRole(){const int row=m_users->currentRow();if(row<0){QMessageBox::information(this,"Rôle","Sélectionnez un compte.");return;}const QString username=m_users->item(row,1)->text();if(username==m_session.username){QMessageBox::warning(this,"Protection du compte","Vous ne pouvez pas modifier votre propre rôle depuis cette session.");return;}bool ok=false;const QString current=m_users->item(row,2)->text();const QStringList roles={"ADMIN","ANALYST","VIEWER"};const QString role=QInputDialog::getItem(this,"Modifier le rôle",username,roles,roles.indexOf(current),false,&ok);if(!ok)return;QString error;if(!m_auth->setRole(m_session,username,role,&error)){QMessageBox::warning(this,"Modification refusée",error);return;}if(m_events){AuditEvent e;e.eventKey="admin_role_change:"+username+":"+QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);e.eventType="USER_ROLE_CHANGED";e.severity="WARNING";e.title="Rôle utilisateur modifié";e.message=m_session.username+" a attribué le rôle "+role+" à "+username;m_events->append(e,nullptr);}refresh();}
void AdminSecurityPage::toggleEnabled(){const int row=m_users->currentRow();if(row<0){QMessageBox::information(this,"Compte","Sélectionnez un compte.");return;}const QString username=m_users->item(row,1)->text();if(username==m_session.username){QMessageBox::warning(this,"Protection du compte","Vous ne pouvez pas désactiver votre propre compte depuis cette session.");return;}const bool enable=m_users->item(row,3)->text()=="DÉSACTIVÉ";if(QMessageBox::question(this,"Confirmer",QString("%1 le compte %2 ?").arg(enable?"Activer":"Désactiver",username))!=QMessageBox::Yes)return;QString error;if(!m_auth->setEnabled(m_session,username,enable,&error)){QMessageBox::warning(this,"Opération refusée",error);return;}if(m_events){AuditEvent e;e.eventKey="admin_account_state:"+username+":"+QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);e.eventType=enable?"USER_ENABLED":"USER_DISABLED";e.severity="WARNING";e.title="État du compte modifié";e.message=m_session.username+" a "+(enable?QString("activé "):QString("désactivé "))+username;m_events->append(e,nullptr);}refresh();}
void AdminSecurityPage::exportSecurityLog(){if(!m_session.can("security.log.export")){QMessageBox::warning(this,"Permission refusée","Votre rôle ne permet pas d’exporter les journaux de sécurité.");return;}if(!m_auth)return;const QString path=QFileDialog::getSaveFileName(this,"Exporter les journaux de sécurité","argus-security-log.json","JSON (*.json)");if(path.isEmpty())return;QString error;const auto auth=m_auth->authEvents(2000,&error);if(!error.isEmpty()){QMessageBox::critical(this,"Export",error);return;}QJsonArray authArray;for(const auto &e:auth){QJsonObject o;o["username"]=e.username;o["event"]=e.event;o["created_at_utc"]=e.createdAtUtc;authArray.append(o);}QJsonArray auditArray;if(m_events){const auto events=m_events->list(QString(),QString(),{},5000,&error);if(!error.isEmpty()){QMessageBox::critical(this,"Export",error);return;}for(const auto &e:events){QJsonObject o;o["event_type"]=e.eventType;o["severity"]=e.severity;o["title"]=e.title;o["message"]=e.message;o["created_at_utc"]=e.createdAtUtc.toString(Qt::ISODateWithMs);auditArray.append(o);}}QJsonObject root;root["format"]="argus.security-log.v1";root["exported_at_utc"]=QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);root["authentication_events"]=authArray;root["administrative_events"]=auditArray;QFile file(path);if(!file.open(QIODevice::WriteOnly)||file.write(QJsonDocument(root).toJson(QJsonDocument::Indented))<0){QMessageBox::critical(this,"Export",file.errorString());return;}QMessageBox::information(this,"Export",QString("%1 événements de connexion et %2 événements administratifs exportés.").arg(authArray.size()).arg(auditArray.size()));}
