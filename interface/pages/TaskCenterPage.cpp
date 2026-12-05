#include "TaskCenterPage.h"

#include "../../core/tasks/TaskScheduler.h"
#include <QComboBox>
#include <QAbstractItemView>
#include <QFont>
#include <QDateTime>
#include <QHBoxLayout>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QTableWidget>
#include <QHeaderView>
#include <QVBoxLayout>

namespace {
QString taskTypeLabel(const QString &type)
{
    if (type == QLatin1String("audit.network.v1")) return QStringLiteral("Réseau");
    if (type == QLatin1String("audit.web.v1")) return QStringLiteral("Web");
    if (type == QLatin1String("audit.openapi.v1")) return QStringLiteral("OpenAPI");
    return type;
}
QString taskStatusLabel(Argus::TaskStatus status)
{
    switch (status) {
    case Argus::TaskStatus::Queued: return QStringLiteral("En attente");
    case Argus::TaskStatus::Running: return QStringLiteral("En cours");
    case Argus::TaskStatus::Succeeded: return QStringLiteral("Réussie");
    case Argus::TaskStatus::Failed: return QStringLiteral("Échouée");
    case Argus::TaskStatus::Cancelled: return QStringLiteral("Annulée");
    case Argus::TaskStatus::Interrupted: return QStringLiteral("Interrompue");
    }
    return QStringLiteral("Inconnue");
}
bool isActive(Argus::TaskStatus status)
{
    return status == Argus::TaskStatus::Queued || status == Argus::TaskStatus::Running;
}
}

TaskCenterPage::TaskCenterPage(Argus::TaskScheduler *scheduler, bool canCancel, QWidget *parent)
     : QWidget(parent), m_scheduler(scheduler), m_canCancel(canCancel)
{
    auto *root = new QVBoxLayout(this);
    auto *heading = new QLabel(QStringLiteral("Centre des tâches d’audit"), this);
    QFont headingFont = heading->font(); headingFont.setPointSize(17); headingFont.setBold(true); heading->setFont(headingFont);
    root->addWidget(heading);
    m_summary = new QLabel(QStringLiteral("Chargement de l’historique…"), this);
    root->addWidget(m_summary);

    auto *toolbar = new QHBoxLayout;
    m_filter = new QComboBox(this);
    m_filter->addItem(QStringLiteral("Toutes les tâches"), QStringLiteral("ALL"));
    m_filter->addItem(QStringLiteral("Actives"), QStringLiteral("ACTIVE"));
    m_filter->addItem(QStringLiteral("Terminées"), QStringLiteral("DONE"));
    m_filter->addItem(QStringLiteral("Interrompues"), QStringLiteral("INTERRUPTED"));
    auto *refreshButton = new QPushButton(QStringLiteral("Actualiser"), this);
    auto *cancelButton = new QPushButton(QStringLiteral("Annuler la tâche sélectionnée"), this);
    cancelButton->setEnabled(m_canCancel);
    auto *detailsButton = new QPushButton(QStringLiteral("Détails / résultats"), this);
    toolbar->addWidget(m_filter); toolbar->addStretch(); toolbar->addWidget(refreshButton);
    toolbar->addWidget(detailsButton); toolbar->addWidget(cancelButton);
    root->addLayout(toolbar);

    m_table = new QTableWidget(this);
    m_table->setColumnCount(8);
    m_table->setHorizontalHeaderLabels({QStringLiteral("Créée (UTC)"), QStringLiteral("Type"),
        QStringLiteral("Cible"), QStringLiteral("État"), QStringLiteral("Progression"),
        QStringLiteral("Message"), QStringLiteral("Erreur"), QStringLiteral("Identifiant")});
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setAlternatingRowColors(true);
    m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(5, QHeaderView::Stretch);
    m_table->setSortingEnabled(true);
    root->addWidget(m_table, 1);

    connect(refreshButton, &QPushButton::clicked, this, &TaskCenterPage::refresh);
    connect(cancelButton, &QPushButton::clicked, this, &TaskCenterPage::cancelSelected);
    connect(detailsButton, &QPushButton::clicked, this, &TaskCenterPage::showSelectedDetails);
    connect(m_filter, qOverload<int>(&QComboBox::currentIndexChanged), this, &TaskCenterPage::refresh);
    if (m_scheduler) {
        connect(m_scheduler, &Argus::TaskScheduler::taskChanged, this, [this](const Argus::TaskRecord &) { refresh(); });
        connect(m_scheduler, &Argus::TaskScheduler::taskCompleted, this, [this](const Argus::TaskRecord &) { refresh(); });
    }
    refresh();
}

void TaskCenterPage::refresh()
{
    if (!m_scheduler) { m_summary->setText(QStringLiteral("Ordonnanceur indisponible.")); return; }
    QString error;
    const auto records = m_scheduler->tasks(1000, &error);
    if (!error.isEmpty()) { m_summary->setText(QStringLiteral("Erreur de lecture SQLite : %1").arg(error)); return; }
    int active = 0, failed = 0, interrupted = 0, succeeded = 0, cancelled = 0;
    for (const auto &record : records) {
        if (isActive(record.status)) ++active;
        else if (record.status == Argus::TaskStatus::Failed) ++failed;
        else if (record.status == Argus::TaskStatus::Interrupted) ++interrupted;
        else if (record.status == Argus::TaskStatus::Succeeded) ++succeeded;
        else if (record.status == Argus::TaskStatus::Cancelled) ++cancelled;
    }
    m_summary->setText(QStringLiteral("%1 tâches · %2 actives · %3 réussies · %4 échouées · %5 annulées · %6 interrompues")
        .arg(records.size()).arg(active).arg(succeeded).arg(failed).arg(cancelled).arg(interrupted));
    const QString filter = m_filter->currentData().toString();
    m_table->setSortingEnabled(false); m_table->setRowCount(0);
    for (const auto &record : records) {
        const bool done = !isActive(record.status);
        if (filter == QLatin1String("ACTIVE") && !isActive(record.status)) continue;
        if (filter == QLatin1String("DONE") && !done) continue;
        if (filter == QLatin1String("INTERRUPTED") && record.status != Argus::TaskStatus::Interrupted) continue;
        const int row = m_table->rowCount(); m_table->insertRow(row);
        const QString target = record.payload.value(QStringLiteral("target")).toString();
        const QStringList values{record.createdAtUtc.toUTC().toString(Qt::ISODate), taskTypeLabel(record.type), target,
            taskStatusLabel(record.status), QStringLiteral("%1 %").arg(record.progress), record.message,
            record.error, record.id};
        for (int col = 0; col < values.size(); ++col) {
            auto *item = new QTableWidgetItem(values[col]);
            if (col == 4) item->setData(Qt::UserRole, record.progress);
            m_table->setItem(row, col, item);
        }
    }
    m_table->setSortingEnabled(true);
}

void TaskCenterPage::cancelSelected()
{
    if (!m_canCancel) { QMessageBox::warning(this, QStringLiteral("Permission refusée"), QStringLiteral("Votre rôle ne permet pas d’annuler les tâches.")); return; }
    const int row = m_table->currentRow();
    if (row < 0 || !m_scheduler) return;
    const QString id = m_table->item(row, 7)->text();
    QString error;
    if (!m_scheduler->cancel(id, &error)) QMessageBox::warning(this, QStringLiteral("Annulation"), error);
    else refresh();
}

void TaskCenterPage::showSelectedDetails()
{
    const int row = m_table->currentRow();
    if (row < 0 || !m_scheduler) return;
    const auto record = m_scheduler->task(m_table->item(row, 7)->text());
    QString details = QStringLiteral("Type : %1\nÉtat : %2\nProgression : %3 %\nCréée : %4\nDernière mise à jour : %5\n\nMessage : %6\nErreur : %7\n\nParamètres :\n%8\n\nRésultats structurés :\n%9")
        .arg(taskTypeLabel(record.type), taskStatusLabel(record.status)).arg(record.progress)
        .arg(record.createdAtUtc.toUTC().toString(Qt::ISODate), record.updatedAtUtc.toUTC().toString(Qt::ISODate),
             record.message, record.error,
             QString::fromUtf8(QJsonDocument(record.payload).toJson(QJsonDocument::Indented)),
             record.resultJson.isEmpty() ? QStringLiteral("Aucun résultat enregistré.") : record.resultJson);
    QMessageBox box(this); box.setWindowTitle(QStringLiteral("Détails de la tâche"));
    box.setText(details); box.setTextInteractionFlags(Qt::TextSelectableByMouse); box.setStandardButtons(QMessageBox::Ok);
    box.exec();
}
