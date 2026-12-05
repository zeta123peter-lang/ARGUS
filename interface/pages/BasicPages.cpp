#include "BasicPages.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFormLayout>
#include <QGroupBox>
#include <QHeaderView>
#include <QFont>
#include <QProgressBar>
#include <QFrame>
static QTableWidget *makeTable(int cols, const QStringList &headers, QWidget *parent) { auto *t=new QTableWidget(0,cols,parent); t->setHorizontalHeaderLabels(headers); t->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents); t->horizontalHeader()->setStretchLastSection(true); t->setEditTriggers(QAbstractItemView::NoEditTriggers); t->setAlternatingRowColors(true); t->setSortingEnabled(true); t->setSelectionBehavior(QAbstractItemView::SelectRows); t->setSelectionMode(QAbstractItemView::SingleSelection); t->verticalHeader()->setVisible(false); t->horizontalHeader()->setMinimumSectionSize(90); return t; }
DashboardPage::DashboardPage(QWidget *p):QWidget(p) {
    auto *l=new QVBoxLayout(this); l->setContentsMargins(28,26,28,24); l->setSpacing(16);
    auto *title=new QLabel("Vue générale du SOC"); QFont f=title->font(); f.setPointSize(20); f.setBold(true); title->setFont(f);
    auto *subtitle=new QLabel("État des analyses et constats réellement enregistrés dans ARGUS"); subtitle->setObjectName("DashboardSubtitle");
    l->addWidget(title); l->addWidget(subtitle);
    auto *cards=new QHBoxLayout; cards->setSpacing(14);
    auto makeCard=[&](const QString &caption,const QString &value,const QString &object){auto *card=new QFrame;card->setObjectName("MetricCard");auto *v=new QVBoxLayout(card);auto *c=new QLabel(caption);c->setObjectName("MetricCaption");auto *n=new QLabel(value);n->setObjectName(object);QFont nf=n->font();nf.setPointSize(24);nf.setBold(true);n->setFont(nf);v->addWidget(c);v->addWidget(n);cards->addWidget(card);return n;};
    m_total=makeCard("OBSERVATIONS", "0", "MetricValue");m_high=makeCard("SÉVÉRITÉ ÉLEVÉE","0","MetricHigh");m_medium=makeCard("SÉVÉRITÉ MOYENNE","0","MetricMedium");
    l->addLayout(cards);
    auto *panel=new QFrame;panel->setObjectName("DashboardPanel");auto *pv=new QVBoxLayout(panel);
    auto *pt=new QLabel("Répartition des sévérités");QFont pf=pt->font();pf.setBold(true);pf.setPointSize(12);pt->setFont(pf);pv->addWidget(pt);
    auto addBar=[&](const QString &name,QProgressBar **bar){auto *row=new QHBoxLayout;auto *label=new QLabel(name);label->setMinimumWidth(100);*bar=new QProgressBar;(*bar)->setRange(0,100);(*bar)->setValue(0);(*bar)->setTextVisible(false);(*bar)->setFixedHeight(13);row->addWidget(label);row->addWidget(*bar,1);pv->addLayout(row);};
    addBar("Élevée",&m_highBar);addBar("Moyenne",&m_mediumBar);addBar("Autres",&m_otherBar);
    l->addWidget(panel);
    auto *note=new QLabel("Les graphiques restent à zéro tant qu'aucun résultat n'est enregistré. Les données sont issues du dépôt local SQLite.");note->setWordWrap(true);note->setObjectName("DashboardNote");l->addWidget(note);l->addStretch();
}
void DashboardPage::setSummary(int total,int high,int medium){
    const int other=qMax(0,total-high-medium);m_total->setText(QString::number(total));m_high->setText(QString::number(high));m_medium->setText(QString::number(medium));
    const int denominator=qMax(1,total);m_highBar->setValue(high*100/denominator);m_mediumBar->setValue(medium*100/denominator);m_otherBar->setValue(other*100/denominator);
}
NetworkPage::NetworkPage(QWidget *p):QWidget(p) { auto *l=new QVBoxLayout(this); auto *box=new QGroupBox("Périmètre autorisé"); auto *form=new QFormLayout(box); m_target=new QLineEdit("127.0.0.1"); m_tcp=new QLineEdit("22,80,443,389,445,3389,8080"); m_udp=new QLineEdit("53,123,161"); m_timeout=new QSpinBox; m_timeout->setRange(100,10000); m_timeout->setValue(1200); m_timeout->setSuffix(" ms"); m_delay=new QSpinBox; m_delay->setRange(0,5000); m_delay->setValue(50); m_delay->setSuffix(" ms"); m_authorized=new QCheckBox("Je confirme être autorisé à analyser cette cible."); form->addRow("IP / hôte unique",m_target); form->addRow("Ports TCP",m_tcp); form->addRow("Ports UDP",m_udp); form->addRow("Timeout",m_timeout); form->addRow("Pause",m_delay); form->addRow(m_authorized); l->addWidget(box); auto *row=new QHBoxLayout; m_start=new QPushButton("Démarrer le scan"); m_cancel=new QPushButton("Annuler"); m_cancel->setEnabled(false); row->addWidget(m_start); row->addWidget(m_cancel); row->addStretch(); l->addLayout(row); l->addWidget(new QLabel("Scan actif limité à une cible IP explicite. Les échanges SMB/RDP sont pré-authentification, sans identifiants ni opérations d'écriture.")); l->addStretch(); connect(m_start,&QPushButton::clicked,this,&NetworkPage::startRequested); connect(m_cancel,&QPushButton::clicked,this,&NetworkPage::cancelRequested); }
QLineEdit *NetworkPage::target()const{return m_target;} QLineEdit *NetworkPage::tcpPorts()const{return m_tcp;} QLineEdit *NetworkPage::udpPorts()const{return m_udp;} QSpinBox *NetworkPage::timeout()const{return m_timeout;} QSpinBox *NetworkPage::delay()const{return m_delay;} QCheckBox *NetworkPage::authorization()const{return m_authorized;} QPushButton *NetworkPage::startButton()const{return m_start;} QPushButton *NetworkPage::cancelButton()const{return m_cancel;}
WebPage::WebPage(QWidget *p):QWidget(p){
    auto*l=new QVBoxLayout(this); l->setContentsMargins(28,26,28,24); l->setSpacing(12);
    auto *title=new QLabel("Audit de sécurité Web / API"); QFont f=title->font(); f.setPointSize(19); f.setBold(true); title->setFont(f); l->addWidget(title);
    auto *note=new QLabel("Audit HTTP/TLS non destructif et analyse documentaire OpenAPI JSON. L’analyse API inventorie les routes déclarées sans appeler les endpoints. Les redirections ne sont jamais suivies automatiquement."); note->setWordWrap(true); l->addWidget(note);
    auto *row=new QHBoxLayout; m_url=new QLineEdit("https://localhost/"); m_url->setPlaceholderText("https://hote-explicitement-autorise/"); m_audit=new QPushButton("Lancer l'audit Web"); m_cancel=new QPushButton("Annuler"); m_cancel->setEnabled(false); row->addWidget(m_url,1); row->addWidget(m_audit); row->addWidget(m_cancel); l->addLayout(row);
    auto *apiRow=new QHBoxLayout; m_apiSpecUrl=new QLineEdit("https://localhost/openapi.json"); m_apiSpecUrl->setPlaceholderText("URL explicite du document OpenAPI JSON"); m_apiAudit=new QPushButton("Analyser la spécification API"); apiRow->addWidget(m_apiSpecUrl,1); apiRow->addWidget(m_apiAudit); l->addLayout(apiRow);
    m_output=new QPlainTextEdit; m_output->setReadOnly(true); m_output->setPlaceholderText("Les constats Web apparaîtront ici et seront enregistrés dans SQLite."); l->addWidget(m_output,1);
}
QLineEdit*WebPage::url()const{return m_url;} QLineEdit*WebPage::apiSpecUrl()const{return m_apiSpecUrl;} QPushButton*WebPage::auditButton()const{return m_audit;} QPushButton*WebPage::cancelButton()const{return m_cancel;} QPushButton*WebPage::apiAuditButton()const{return m_apiAudit;} QPlainTextEdit*WebPage::output()const{return m_output;}
DnsPage::DnsPage(QWidget*p):QWidget(p){auto*l=new QVBoxLayout(this);auto*r=new QHBoxLayout;m_host=new QLineEdit("localhost");m_resolve=new QPushButton("Résoudre");r->addWidget(m_host);r->addWidget(m_resolve);l->addLayout(r);m_output=new QPlainTextEdit;m_output->setReadOnly(true);l->addWidget(m_output);} QLineEdit*DnsPage::hostname()const{return m_host;} QPlainTextEdit*DnsPage::output()const{return m_output;} QPushButton*DnsPage::resolveButton()const{return m_resolve;}
HistoryPage::HistoryPage(QWidget*p):QWidget(p){
 auto*l=new QVBoxLayout(this);l->setContentsMargins(28,26,28,24);l->setSpacing(12);
 auto*title=new QLabel("Historique et évolution des audits");QFont f=title->font();f.setPointSize(19);f.setBold(true);title->setFont(f);l->addWidget(title);
 auto*r=new QHBoxLayout;m_snapshot=new QPushButton("Enregistrer un instantané");m_compare=new QPushButton("Comparer les deux derniers");r->addWidget(m_snapshot);r->addWidget(m_compare);r->addStretch();l->addLayout(r);
 m_table=makeTable(6,{"Date UTC","Cible","Catégorie","Contrôle","Sévérité","État"},this);l->addWidget(m_table,2);
 auto*comparisonTitle=new QLabel("Résultat de comparaison");QFont cf=comparisonTitle->font();cf.setBold(true);cf.setPointSize(12);comparisonTitle->setFont(cf);l->addWidget(comparisonTitle);
 m_comparisonSummary=new QLabel("Aucune comparaison exécutée. Enregistrez deux instantanés puis lancez la comparaison.");m_comparisonSummary->setWordWrap(true);m_comparisonSummary->setObjectName("DashboardSubtitle");l->addWidget(m_comparisonSummary);
 m_comparisonTable=makeTable(4,{"Évolution","Sévérité","Cible","Constat"},this);m_comparisonTable->setMinimumHeight(150);l->addWidget(m_comparisonTable,1);
 auto*artifactTitle=new QLabel("Intégrité des rapports exportés");QFont af=artifactTitle->font();af.setBold(true);af.setPointSize(12);artifactTitle->setFont(af);l->addWidget(artifactTitle);
 auto*artifactActions=new QHBoxLayout;m_verifyArtifacts=new QPushButton("Vérifier les rapports enregistrés");m_verifyEvidenceJournal=new QPushButton("Vérifier le journal du coffre de preuves");artifactActions->addWidget(m_verifyArtifacts);artifactActions->addWidget(m_verifyEvidenceJournal);artifactActions->addStretch();l->addLayout(artifactActions);
 m_artifactTable=makeTable(5,{"Instantané","Format","Fichier","État d’intégrité","Détail"},this);m_artifactTable->setMinimumHeight(160);l->addWidget(m_artifactTable,1);
}
QTableWidget*HistoryPage::table()const{return m_table;}
QTableWidget*HistoryPage::comparisonTable()const{return m_comparisonTable;}
QTableWidget*HistoryPage::artifactTable()const{return m_artifactTable;}
QLabel*HistoryPage::comparisonSummary()const{return m_comparisonSummary;}
void HistoryPage::displayArtifacts(const QList<QStringList>&rows){m_artifactTable->setSortingEnabled(false);m_artifactTable->setRowCount(0);for(const auto&values:rows){const int r=m_artifactTable->rowCount();m_artifactTable->insertRow(r);for(int c=0;c<values.size()&&c<m_artifactTable->columnCount();++c)m_artifactTable->setItem(r,c,new QTableWidgetItem(values[c]));}m_artifactTable->setSortingEnabled(true);}
void HistoryPage::displayComparison(const QString&heading,const QString&summary,const QList<QStringList>&rows){
 m_comparisonSummary->setText(heading+"\n"+summary);m_comparisonTable->setSortingEnabled(false);m_comparisonTable->setRowCount(0);
 for(const auto&values:rows){int r=m_comparisonTable->rowCount();m_comparisonTable->insertRow(r);for(int c=0;c<values.size()&&c<m_comparisonTable->columnCount();++c)m_comparisonTable->setItem(r,c,new QTableWidgetItem(values[c]));}
 m_comparisonTable->setSortingEnabled(true);
}
QPushButton*HistoryPage::snapshotButton()const{return m_snapshot;}
QPushButton*HistoryPage::compareButton()const{return m_compare;}
QPushButton*HistoryPage::verifyArtifactsButton()const{return m_verifyArtifacts;}
QPushButton*HistoryPage::verifyEvidenceJournalButton()const{return m_verifyEvidenceJournal;}
ResultsPage::ResultsPage(QWidget*p):QWidget(p){auto*l=new QVBoxLayout(this);auto*r=new QHBoxLayout;m_export=new QPushButton("Exporter un rapport");m_manage=new QPushButton("Gérer le constat sélectionné");r->addWidget(m_export);r->addWidget(m_manage);r->addStretch();l->addLayout(r);m_table=makeTable(9,{"Date UTC","Cible","Catégorie","Contrôle","Sévérité","État technique","Preuve","Suivi","Confiance"},this);l->addWidget(m_table);} QTableWidget*ResultsPage::table()const{return m_table;} QPushButton*ResultsPage::exportButton()const{return m_export;} QPushButton*ResultsPage::manageButton()const{return m_manage;}
