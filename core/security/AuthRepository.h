#pragma once
#include <QString>
#include <QList>
#include <QStringList>

namespace Argus {
struct AuthUser { qint64 id=0; QString username, role, createdAtUtc; bool enabled=false; };
struct AuthSession {
 qint64 userId=0; QString username, role;
 bool can(const QString &permission) const;
 QStringList permissions() const;
};
struct AuthEventRecord { QString username, event, createdAtUtc; };
class AuthRepository final {
public:
 explicit AuthRepository(QString databasePath);
 bool initialize(QString *error=nullptr) const;
 int userCount(QString *error=nullptr) const;
 bool createUser(const AuthSession &actor,const QString &username,const QString &password,const QString &role,QString *error=nullptr) const;
 bool authenticate(const QString &username,const QString &password,AuthSession *session,QString *error=nullptr) const;
 bool setRole(const AuthSession &actor,const QString &username,const QString &role,QString *error=nullptr) const;
 bool setEnabled(const AuthSession &actor,const QString &username,bool enabled,QString *error=nullptr) const;
 bool changePassword(const AuthSession &actor,const QString &username,const QString &password,QString *error=nullptr) const;
 QList<AuthUser> users(QString *error=nullptr) const;
 QList<AuthEventRecord> authEvents(int limit=200,QString *error=nullptr) const;
 static bool validRole(const QString &role);
 static QStringList knownPermissions();
 static QStringList permissionsForRole(const QString &role);
 bool authorizeActor(const AuthSession &actor,const QString &permission,QString *error=nullptr) const;
private: QString m_path;
};
}
