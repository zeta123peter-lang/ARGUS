#include "ProjectsScopePage.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFormLayout>
#include <QGroupBox>
#include <QInputDialog>
#include <QMessageBox>
#include <QHeaderView>
#include <QLabel>
#include <QFont>
#include <QLineEdit>
#include <QUuid>

static QTableWidget *projectTable(const QStringList &headers, QWidget *parent)
{
    auto *table=new QTableWidget(0,headers.size(),parent); table->setHorizontalHeaderLabels(headers);
    table->setSelectionBehavior(QAbstractItemView::SelectRows); table->setSelectionMode(QAbstractItemView::SingleSelection);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers); table->setAlternatingRowColors(true);
    table->verticalHeader()->hide(); table->horizontalHeader()->setStretchLastSection(true); return table;
}

ProjectsScopePage::ProjectsScopePage(ProjectAssetRepository *repository,QWidget *parent)
    : QWidget(parent),m_repository(repository)
{
    auto *layout=new QVBoxLayout(this); layout->setContentsMargins(28,24,28,24); layout->setSpacing(14);
    auto *heading=new QLabel("Projets, actifs et périmètres autorisés"); QFont font=heading->font();font.setPointSize(18);font.setBold(true);heading->setFont(font);layout->addWidget(heading);
    auto *projectRow=new QHBoxLayout; projectRow->addWidget(new QLabel("Projet actif :"));m_projects=new QComboBox;projectRow->addWidget(m_projects,1);
    auto *newProject=new QPushButton("Créer un projet");projectRow->addWidget(newProject);layout->addLayout(projectRow);
    auto *assetsBox=new QGroupBox("Actifs enregistrés");auto *assetsLayout=new QVBoxLayout(assetsBox);m_assets=projectTable({"Nom","Cible exacte","Type","Environnement"},assetsBox);assetsLayout->addWidget(m_assets);
    auto *assetActions=new QHBoxLayout;auto *add=new QPushButton("Ajouter un actif");auto *remove=new QPushButton("Supprimer l'actif sélectionné");assetActions->addWidget(add);assetActions->addWidget(remove);assetActions->addStretch();assetsLayout->addLayout(assetActions);layout->addWidget(assetsBox,1);
    auto *scopeBox=new QGroupBox("Règles d'autorisation — correspondance exacte");auto *scopeLayout=new QVBoxLayout(scopeBox);m_scope=projectTable({"Cible","Décision","Motif"},scopeBox);scopeLayout->addWidget(m_scope);
    auto *scopeActions=new QHBoxLayout;auto *allow=new QPushButton("Autoriser une cible");auto *deny=new QPushButton("Refuser une cible");scopeActions->addWidget(allow);scopeActions->addWidget(deny);scopeActions->addStretch();scopeLayout->addLayout(scopeActions);layout->addWidget(scopeBox,1);
    auto *note=new QLabel("Sécurité : refus par défaut. Seules les adresses IP ou les noms d'hôte explicitement enregistrés sont pris en compte. Les CIDR, jokers, URL et plages ne sont pas acceptés dans cette version.");note->setWordWrap(true);note->setObjectName("DashboardNote");layout->addWidget(note);
    connect(newProject,&QPushButton::clicked,this,&ProjectsScopePage::createProject);
    connect(add,&QPushButton::clicked,this,&ProjectsScopePage::addAsset);connect(remove,&QPushButton::clicked,this,&ProjectsScopePage::removeAsset);
    connect(allow,&QPushButton::clicked,this,[this]{setScope(true);});connect(deny,&QPushButton::clicked,this,[this]{setScope(false);});
    connect(m_projects,qOverload<int>(&QComboBox::currentIndexChanged),this,[this]{refreshAssets();refreshScope();emit projectSelectionChanged(selectedProjectId());});
    refresh();
}
QString ProjectsScopePage::selectedProjectId()const{return m_projects->currentData().toString();}
void ProjectsScopePage::refresh(){if(!m_repository)return;QString error;const QString previous=selectedProjectId();const auto projects=m_repository->projects(1000,&error);m_projects->blockSignals(true);m_projects->clear();for(const auto&p:projects)m_projects->addItem(p.name+"  ·  "+p.status,p.id);int index=m_projects->findData(previous);if(index<0&&m_projects->count()>0)index=0;if(index>=0)m_projects->setCurrentIndex(index);m_projects->blockSignals(false);if(!error.isEmpty())QMessageBox::warning(this,"Projets",error);refreshAssets();refreshScope();}
void ProjectsScopePage::refreshAssets(){m_assets->setRowCount(0);if(selectedProjectId().isEmpty())return;QString error;for(const auto&a:m_repository->assets(selectedProjectId(),2000,&error)){int r=m_assets->rowCount();m_assets->insertRow(r);m_assets->setItem(r,0,new QTableWidgetItem(a.name));m_assets->setItem(r,1,new QTableWidgetItem(a.target));m_assets->setItem(r,2,new QTableWidgetItem(a.assetType));m_assets->setItem(r,3,new QTableWidgetItem(a.environment));m_assets->item(r,0)->setData(Qt::UserRole,a.id);}if(!error.isEmpty())QMessageBox::warning(this,"Actifs",error);}
void ProjectsScopePage::refreshScope(){m_scope->setRowCount(0);if(selectedProjectId().isEmpty())return;QString error;for(const auto&e:m_repository->scopeEntries(selectedProjectId(),2000,&error)){int r=m_scope->rowCount();m_scope->insertRow(r);m_scope->setItem(r,0,new QTableWidgetItem(e.target));m_scope->setItem(r,1,new QTableWidgetItem(e.allowed?"AUTORISÉ":"REFUSÉ"));m_scope->setItem(r,2,new QTableWidgetItem(e.reason));}if(!error.isEmpty())QMessageBox::warning(this,"Périmètre",error);}
void ProjectsScopePage::createProject(){bool ok=false;QString name=QInputDialog::getText(this,"Nouveau projet","Nom du projet :",QLineEdit::Normal,{},&ok).trimmed();if(!ok||name.isEmpty())return;Argus::Project p;p.id=QUuid::createUuid().toString(QUuid::WithoutBraces);p.name=name;p.owner="Analyste local";QString error;if(!m_repository->createProject(p,&error))QMessageBox::warning(this,"Création impossible",error);else refresh();}
void ProjectsScopePage::addAsset(){if(selectedProjectId().isEmpty()){QMessageBox::information(this,"Projet requis","Créez ou sélectionnez un projet.");return;}bool ok=false;QString name=QInputDialog::getText(this,"Nouvel actif","Nom de l'actif :",QLineEdit::Normal,{},&ok).trimmed();if(!ok||name.isEmpty())return;QString target=QInputDialog::getText(this,"Nouvel actif","Adresse IP ou nom d'hôte exact :",QLineEdit::Normal,{},&ok).trimmed();if(!ok||target.isEmpty())return;Argus::Asset a;a.id=QUuid::createUuid().toString(QUuid::WithoutBraces);a.projectId=selectedProjectId();a.name=name;a.target=target;QString error;if(!m_repository->addAsset(a,&error))QMessageBox::warning(this,"Actif refusé",error);else refreshAssets();}
void ProjectsScopePage::removeAsset(){auto *item=m_assets->item(m_assets->currentRow(),0);if(!item)return;QString error;if(!m_repository->removeAsset(selectedProjectId(),item->data(Qt::UserRole).toString(),&error))QMessageBox::warning(this,"Suppression",error);else refreshAssets();}
void ProjectsScopePage::setScope(bool allowed){if(selectedProjectId().isEmpty()){QMessageBox::information(this,"Projet requis","Créez ou sélectionnez un projet.");return;}bool ok=false;QString target=QInputDialog::getText(this,allowed?"Autoriser une cible":"Refuser une cible","IP ou nom d'hôte exact :",QLineEdit::Normal,{},&ok).trimmed();if(!ok||target.isEmpty())return;QString reason=QInputDialog::getText(this,"Motif","Motif / référence d'autorisation :",QLineEdit::Normal,{},&ok).trimmed();if(!ok)return;QString error;if(!m_repository->setScopeEntry(selectedProjectId(),target,allowed,reason,&error))QMessageBox::warning(this,"Règle refusée",error);else refreshScope();}
