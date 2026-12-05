#pragma once
#include <QWidget>
#include <QTableWidget>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QCheckBox>
#include <QProgressBar>

class DashboardPage final : public QWidget {
    Q_OBJECT
public: explicit DashboardPage(QWidget *p=nullptr); void setSummary(int total, int high, int medium); private: QLabel *m_total=nullptr,*m_high=nullptr,*m_medium=nullptr; QProgressBar *m_highBar=nullptr,*m_mediumBar=nullptr,*m_otherBar=nullptr; };
class NetworkPage final : public QWidget {
    Q_OBJECT
public: explicit NetworkPage(QWidget *p=nullptr); QLineEdit *target() const; QLineEdit *tcpPorts() const; QLineEdit *udpPorts() const; QSpinBox *timeout() const; QSpinBox *delay() const; QCheckBox *authorization() const; QPushButton *startButton() const; QPushButton *cancelButton() const; signals: void startRequested(); void cancelRequested(); private: QLineEdit *m_target,*m_tcp,*m_udp; QSpinBox *m_timeout,*m_delay; QCheckBox *m_authorized; QPushButton *m_start,*m_cancel; };
class WebPage final : public QWidget {
    Q_OBJECT
public: explicit WebPage(QWidget *p=nullptr); QLineEdit *url() const; QLineEdit *apiSpecUrl() const; QPushButton *auditButton() const; QPushButton *cancelButton() const; QPushButton *apiAuditButton() const; QPlainTextEdit *output() const; private: QLineEdit *m_url; QLineEdit *m_apiSpecUrl; QPushButton *m_audit; QPushButton *m_cancel; QPushButton *m_apiAudit; QPlainTextEdit *m_output; };
class DnsPage final : public QWidget {
    Q_OBJECT
public: explicit DnsPage(QWidget *p=nullptr); QLineEdit *hostname() const; QPlainTextEdit *output() const; QPushButton *resolveButton() const; private: QLineEdit *m_host; QPlainTextEdit *m_output; QPushButton *m_resolve; };
class HistoryPage final : public QWidget {
    Q_OBJECT
public: explicit HistoryPage(QWidget *p=nullptr); QTableWidget *table() const; QTableWidget *comparisonTable() const; QTableWidget *artifactTable() const; QLabel *comparisonSummary() const; void displayComparison(const QString &heading,const QString &summary,const QList<QStringList> &rows); void displayArtifacts(const QList<QStringList> &rows); QPushButton *snapshotButton() const; QPushButton *compareButton() const; QPushButton *verifyArtifactsButton() const; QPushButton *verifyEvidenceJournalButton() const; private: QTableWidget *m_table; QTableWidget *m_comparisonTable; QTableWidget *m_artifactTable; QLabel *m_comparisonSummary; QPushButton *m_snapshot; QPushButton *m_compare; QPushButton *m_verifyArtifacts; QPushButton *m_verifyEvidenceJournal; };
class ResultsPage final : public QWidget {
    Q_OBJECT
public: explicit ResultsPage(QWidget *p=nullptr); QTableWidget *table() const; QPushButton *exportButton() const; QPushButton *manageButton() const; private: QTableWidget *m_table; QPushButton *m_export; QPushButton *m_manage; };
