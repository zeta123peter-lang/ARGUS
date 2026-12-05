#pragma once
#include <QWidget>
#include "../../core/security/AuthRepository.h"
class QTableWidget;
class QLabel;
class ArgusAuthRepositoryPlaceholder;
namespace Argus { class AuthRepository; struct AuthSession; }
class EventRepository;
class AdminSecurityPage final : public QWidget {
    Q_OBJECT
public:
    AdminSecurityPage(Argus::AuthRepository *auth, EventRepository *events, Argus::AuthSession session, QWidget *parent=nullptr);
    void refresh();
private slots:
    void changeRole();
    void toggleEnabled();
    void exportSecurityLog();
private:
    Argus::AuthRepository *m_auth=nullptr;
    EventRepository *m_events=nullptr;
    Argus::AuthSession m_session;
    QTableWidget *m_users=nullptr;
    QTableWidget *m_authEvents=nullptr;
    QLabel *m_summary=nullptr;
};
