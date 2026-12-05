#pragma once
#include <QWidget>
class EventRepository;
class ArgusTaskSchedulerPlaceholder;
namespace Argus { class TaskScheduler; }
class QTableWidget; class QComboBox; class QLabel; class QTimer; class QLineEdit;
class EventCenterPage final : public QWidget {
    Q_OBJECT
public:
    explicit EventCenterPage(EventRepository *repository, Argus::TaskScheduler *scheduler, QWidget *parent=nullptr);
    void refresh();
private slots:
    void exportJson();
    void checkStalledTasks();
private:
    EventRepository *m_repository=nullptr;
    Argus::TaskScheduler *m_scheduler=nullptr;
    QTableWidget *m_table=nullptr; QComboBox *m_severity=nullptr; QComboBox *m_period=nullptr; QLineEdit *m_project=nullptr; QLabel *m_summary=nullptr;
    QTimer *m_watchdog=nullptr;
};
