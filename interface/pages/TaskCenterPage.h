#pragma once

#include <QWidget>

namespace Argus { class TaskScheduler; struct TaskRecord; }
class QTableWidget;
class QComboBox;
class QLabel;

class TaskCenterPage final : public QWidget {
    Q_OBJECT
public:
    explicit TaskCenterPage(Argus::TaskScheduler *scheduler, bool canCancel = true, QWidget *parent = nullptr);
    void refresh();
private slots:
    void cancelSelected();
    void showSelectedDetails();
private:
    Argus::TaskScheduler *m_scheduler = nullptr;
    bool m_canCancel = true;
    QTableWidget *m_table = nullptr;
    QComboBox *m_filter = nullptr;
    QLabel *m_summary = nullptr;
};
