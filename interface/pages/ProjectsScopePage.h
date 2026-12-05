#pragma once
#include <QWidget>
#include <QComboBox>
#include <QTableWidget>
#include <QPushButton>
#include "../../database/ProjectAssetRepository.h"

class ProjectsScopePage final : public QWidget {
    Q_OBJECT
public:
    explicit ProjectsScopePage(ProjectAssetRepository *repository, QWidget *parent=nullptr);
    QString selectedProjectId() const;
    void refresh();
signals:
    void projectSelectionChanged(const QString &projectId);
private:
    void refreshAssets();
    void refreshScope();
    void createProject();
    void addAsset();
    void removeAsset();
    void setScope(bool allowed);
    ProjectAssetRepository *m_repository;
    QComboBox *m_projects=nullptr;
    QTableWidget *m_assets=nullptr;
    QTableWidget *m_scope=nullptr;
};
