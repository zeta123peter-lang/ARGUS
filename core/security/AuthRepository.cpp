#include "AuthRepository.h"
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QDateTime>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QUuid>
#include <QVariant>

namespace Argus { namespace {
constexpr int kIterations=210000;
QString connectionName(){return QStringLiteral("argus_auth_")+QUuid::createUuid().toString(QUuid::WithoutBraces);}
QByteArray hmacSha256(const QByteArray &key,const QByteArray &message){
 QByteArray k=key; if(k.size()>64)k=QCryptographicHash::hash(k,QCryptographicHash::Sha256); if(k.size()<64)k.append(QByteArray(64-k.size(),char(0)));
 QByteArray inner(64,char(0x36)),outer(64,char(0x5c)); for(int i=0;i<64;++i){inner[i]=char(inner[i]^k[i]);outer[i]=char(outer[i]^k[i]);}
 return QCryptographicHash::hash(outer+QCryptographicHash::hash(inner+message,QCryptographicHash::Sha256),QCryptographicHash::Sha256);
}
QByteArray pbkdf2(const QByteArray &password,const QByteArray &salt){
 QByteArray block=salt; block.append(char(0));block.append(char(0));block.append(char(0));block.append(char(1));
 QByteArray u=hmacSha256(password,block),out=u; for(int i=1;i<kIterations;++i){u=hmacSha256(password,u);for(int j=0;j<out.size();++j)out[j]=char(out[j]^u[j]);} return out.toHex();
}
bool constantEqual(const QByteArray&a,const QByteArray&b){if(a.size()!=b.size())return false;unsigned char d=0;for(int i=0;i<a.size();++i)d|=static_cast<unsigned char>(a[i]^b[i]);return d==0;}
bool openDb(const QString &path,const QString &name,QSqlDatabase *db,QString *error){*db=QSqlDatabase::addDatabase("QSQLITE",name);db->setDatabaseName(path);if(db->open()){QSqlQuery p(*db);p.exec("PRAGMA busy_timeout=5000");return true;}if(error)*error=db->lastError().text();return false;}
void closeDb(QSqlDatabase &db,const QString &name){db.close();db=QSqlDatabase();QSqlDatabase::removeDatabase(name);}
bool validPassword(const QString&p){return p.size()>=12&&p.size()<=256&&p.contains(QRegularExpression("[A-Z]"))&&p.contains(QRegularExpression("[a-z]"))&&p.contains(QRegularExpression("[0-9]"));}
bool restrictDatabasePermissions(const QString &path, QString *error){
 const auto permissions = QFileDevice::ReadOwner | QFileDevice::WriteOwner;
 if(!QFile::setPermissions(path, permissions)){
  if(error)*error="Impossible de restreindre les permissions du fichier de sécurité.";
  return false;
 }
 const auto actual=QFileInfo(path).permissions();
 const auto publicBits=QFileDevice::ReadGroup|QFileDevice::WriteGroup|QFileDevice::ReadOther|QFileDevice::WriteOther;
 if(actual.testAnyFlags(publicBits)){
  if(error)*error="Le fichier de sécurité reste accessible à d’autres utilisateurs.";
  return false;
 }
 return true;
}
}
AuthRepository::AuthRepository(QString p):m_path(std::move(p)){}
bool AuthRepository::validRole(const QString&r){return r=="ADMIN"||r=="ANALYST"||r=="VIEWER";}
QStringList AuthRepository::knownPermissions(){
 return {"data.read","audit.execute","task.cancel","finding.manage","report.export",
         "evidence.view","evidence.manage","security.log.export","user.manage","admin.manage","account.password.change"};
}
QStringList AuthRepository::permissionsForRole(const QString &role){
 if(!validRole(role)) return {};
 if(role=="ADMIN") return knownPermissions();
 if(role=="ANALYST") return {"data.read","audit.execute","task.cancel","finding.manage",
                              "report.export","evidence.view","account.password.change"};
 return {"data.read","evidence.view","account.password.change"};
}
QStringList AuthSession::permissions()const{return AuthRepository::permissionsForRole(role);}
bool AuthSession::can(const QString&p)const{
 // Unknown permission identifiers fail closed, including for administrators.
 return AuthRepository::knownPermissions().contains(p) && permissions().contains(p);
}
bool AuthRepository::authorizeActor(const AuthSession &actor,const QString &permission,QString *error)const{
 if(actor.userId<=0 || !actor.can(permission)){if(error)*error="Permission refusée.";return false;}
 QString name=connectionName();QSqlDatabase db;
 if(!openDb(m_path,name,&db,error)){closeDb(db,name);return false;}
 QSqlQuery q(db);q.prepare("SELECT username,role,enabled FROM argus_users WHERE id=?");q.addBindValue(actor.userId);
 const bool found=q.exec()&&q.next();
 const bool valid=found && q.value(0).toString().compare(actor.username,Qt::CaseInsensitive)==0
   && q.value(1).toString()==actor.role && q.value(2).toInt()==1;
 if(!valid && error)*error="Session invalide, expirée ou compte désactivé. Reconnectez-vous.";
 q=QSqlQuery();closeDb(db,name);return valid;
}
bool AuthRepository::initialize(QString*error)const{QFileInfo i(m_path);if(!QDir().mkpath(i.absolutePath())){if(error)*error="Impossible de créer le dossier de sécurité.";return false;}QString n=connectionName();QSqlDatabase db;if(!openDb(m_path,n,&db,error)){closeDb(db,n);return false;}QSqlQuery q(db);bool ok=q.exec("CREATE TABLE IF NOT EXISTS argus_users(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT NOT NULL UNIQUE COLLATE NOCASE,salt TEXT NOT NULL,password_hash TEXT NOT NULL,iterations INTEGER NOT NULL,role TEXT NOT NULL CHECK(role IN ('ADMIN','ANALYST','VIEWER')),enabled INTEGER NOT NULL DEFAULT 1,created_at_utc TEXT NOT NULL)")&&q.exec("CREATE TABLE IF NOT EXISTS argus_auth_events(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT NOT NULL,event TEXT NOT NULL,created_at_utc TEXT NOT NULL)")&&q.exec("CREATE TABLE IF NOT EXISTS argus_login_throttle(username TEXT PRIMARY KEY COLLATE NOCASE,failures INTEGER NOT NULL DEFAULT 0,locked_until_utc TEXT NOT NULL DEFAULT '')");if(!ok&&error)*error=q.lastError().text();q=QSqlQuery();closeDb(db,n);if(!ok)return false;return restrictDatabasePermissions(m_path,error);}
int AuthRepository::userCount(QString*error)const{QString n=connectionName();QSqlDatabase db;if(!openDb(m_path,n,&db,error)){closeDb(db,n);return -1;}QSqlQuery q(db);int count=-1;if(q.exec("SELECT COUNT(*) FROM argus_users")&&q.next())count=q.value(0).toInt();else if(error)*error=q.lastError().text();q=QSqlQuery();closeDb(db,n);return count;}
bool AuthRepository::createUser(const AuthSession&actor,const QString&u,const QString&p,const QString&r,QString*error)const{const bool bootstrap=actor.userId==0 && userCount(nullptr)==0; if(!bootstrap && !authorizeActor(actor,"user.manage",error))return false; if(bootstrap && r!="ADMIN"){if(error)*error="Le premier compte doit être un administrateur.";return false;} const QString name=u.trimmed();if(name.size()<3||name.size()>64||!QRegularExpression("^[A-Za-z0-9_.-]+$").match(name).hasMatch()){if(error)*error="Nom d'utilisateur invalide (3–64 caractères : lettres, chiffres, point, tiret, souligné).";return false;}if(!validPassword(p)){if(error)*error="Mot de passe requis : 12 caractères minimum, avec majuscule, minuscule et chiffre.";return false;}if(!validRole(r)){if(error)*error="Rôle invalide.";return false;}QByteArray salt(24,char(0));for(int i=0;i<salt.size();i+=4){quint32 v=QRandomGenerator::system()->generate();for(int j=0;j<4&&i+j<salt.size();++j)salt[i+j]=char((v>>(j*8))&0xff);}QString n=connectionName();QSqlDatabase db;if(!openDb(m_path,n,&db,error)){closeDb(db,n);return false;}QSqlQuery q(db);q.prepare("INSERT INTO argus_users(username,salt,password_hash,iterations,role,enabled,created_at_utc) VALUES(?,?,?,?,?,1,?)");q.addBindValue(name);q.addBindValue(QString::fromLatin1(salt.toHex()));q.addBindValue(QString::fromLatin1(pbkdf2(p.toUtf8(),salt)));q.addBindValue(kIterations);q.addBindValue(r);q.addBindValue(QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs));bool ok=q.exec();if(!ok&&error)*error=q.lastError().text();q=QSqlQuery();closeDb(db,n);return ok;}
bool AuthRepository::authenticate(const QString&u,const QString&p,AuthSession*s,QString*error)const{
 if(!s){if(error)*error="Session absente.";return false;}
 *s=AuthSession{};
 const QString username=u.trimmed(); const QString now=QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
 QString n=connectionName();QSqlDatabase db;if(!openDb(m_path,n,&db,error)){closeDb(db,n);return false;}
 QSqlQuery throttle(db);throttle.prepare("SELECT failures,locked_until_utc FROM argus_login_throttle WHERE username=? COLLATE NOCASE");throttle.addBindValue(username);
 if(throttle.exec()&&throttle.next()){
  const QString until=throttle.value(1).toString();
  if(!until.isEmpty()&&until>now){QSqlQuery auditLocked(db);auditLocked.prepare("INSERT INTO argus_auth_events(username,event,created_at_utc) VALUES(?,?,?)");auditLocked.addBindValue(username);auditLocked.addBindValue("LOGIN_BLOCKED");auditLocked.addBindValue(now);auditLocked.exec();auditLocked=QSqlQuery();if(error)*error="Compte temporairement verrouillé après plusieurs échecs. Réessayez après "+until+" UTC.";throttle=QSqlQuery();closeDb(db,n);return false;}
 }
 throttle=QSqlQuery();QSqlQuery q(db);q.prepare("SELECT id,username,salt,password_hash,role,enabled,iterations FROM argus_users WHERE username=? COLLATE NOCASE");q.addBindValue(username);
 bool ok=false;if(q.exec()&&q.next()){
  QByteArray salt=QByteArray::fromHex(q.value(2).toString().toLatin1());QByteArray expected=q.value(3).toString().toLatin1();const int iterations=q.value(6).toInt();const QByteArray actual=iterations==kIterations?pbkdf2(p.toUtf8(),salt):QByteArray();
  if(q.value(5).toInt()==1&&constantEqual(actual,expected)){s->userId=q.value(0).toLongLong();s->username=q.value(1).toString();s->role=q.value(4).toString();ok=true;}
 }
 q=QSqlQuery();
 if(ok){QSqlQuery reset(db);reset.prepare("DELETE FROM argus_login_throttle WHERE username=? COLLATE NOCASE");reset.addBindValue(username);reset.exec();}
 else {
  QSqlQuery upd(db);upd.prepare("INSERT INTO argus_login_throttle(username,failures,locked_until_utc) VALUES(?,1,'') ON CONFLICT(username) DO UPDATE SET failures=failures+1,locked_until_utc=CASE WHEN failures+1>=5 THEN ? ELSE '' END");upd.addBindValue(username);upd.addBindValue(QDateTime::currentDateTimeUtc().addSecs(15*60).toString(Qt::ISODateWithMs));upd.exec();
  QSqlQuery count(db);count.prepare("SELECT failures FROM argus_login_throttle WHERE username=? COLLATE NOCASE");count.addBindValue(username);if(count.exec()&&count.next()&&count.value(0).toInt()>=5){QSqlQuery lock(db);lock.prepare("UPDATE argus_login_throttle SET locked_until_utc=? WHERE username=? COLLATE NOCASE");lock.addBindValue(QDateTime::currentDateTimeUtc().addSecs(15*60).toString(Qt::ISODateWithMs));lock.addBindValue(username);lock.exec();}
  if(error)*error="Identifiants invalides ou compte désactivé.";
 }
 QSqlQuery audit(db);audit.prepare("INSERT INTO argus_auth_events(username,event,created_at_utc) VALUES(?,?,?)");audit.addBindValue(username);audit.addBindValue(ok?"LOGIN_SUCCESS":"LOGIN_FAILURE");audit.addBindValue(now);audit.exec();audit=QSqlQuery();closeDb(db,n);return ok;
}

bool AuthRepository::setRole(const AuthSession&actor,const QString&u,const QString&r,QString*error)const{if(!authorizeActor(actor,"user.manage",error))return false;if(!validRole(r)){if(error)*error="Rôle invalide.";return false;}QString n=connectionName();QSqlDatabase db;if(!openDb(m_path,n,&db,error)){closeDb(db,n);return false;}QSqlQuery guard(db);guard.prepare("SELECT COUNT(*) FROM argus_users WHERE role='ADMIN' AND enabled=1 AND username=? COLLATE NOCASE");guard.addBindValue(u);bool isAdmin=guard.exec()&&guard.next()&&guard.value(0).toInt()==1;guard=QSqlQuery();if(isAdmin&&r!="ADMIN"){QSqlQuery count(db);count.exec("SELECT COUNT(*) FROM argus_users WHERE role='ADMIN' AND enabled=1");count.next();if(count.value(0).toInt()<=1){if(error)*error="Impossible de retirer le dernier administrateur actif.";closeDb(db,n);return false;}}QSqlQuery q(db);q.prepare("UPDATE argus_users SET role=? WHERE username=? COLLATE NOCASE");q.addBindValue(r);q.addBindValue(u);bool ok=q.exec()&&q.numRowsAffected()==1;if(!ok&&error)*error=q.lastError().text().isEmpty()?"Utilisateur introuvable.":q.lastError().text();q=QSqlQuery();closeDb(db,n);return ok;}
bool AuthRepository::setEnabled(const AuthSession&actor,const QString&u,bool enabled,QString*error)const{if(!authorizeActor(actor,"user.manage",error))return false;QString n=connectionName();QSqlDatabase db;if(!openDb(m_path,n,&db,error)){closeDb(db,n);return false;}if(!enabled){QSqlQuery guard(db);guard.prepare("SELECT COUNT(*) FROM argus_users WHERE role='ADMIN' AND enabled=1 AND username=? COLLATE NOCASE");guard.addBindValue(u);bool isAdmin=guard.exec()&&guard.next()&&guard.value(0).toInt()==1;guard=QSqlQuery();if(isAdmin){QSqlQuery count(db);count.exec("SELECT COUNT(*) FROM argus_users WHERE role='ADMIN' AND enabled=1");count.next();if(count.value(0).toInt()<=1){if(error)*error="Impossible de désactiver le dernier administrateur actif.";closeDb(db,n);return false;}}}QSqlQuery q(db);q.prepare("UPDATE argus_users SET enabled=? WHERE username=? COLLATE NOCASE");q.addBindValue(enabled?1:0);q.addBindValue(u);bool ok=q.exec()&&q.numRowsAffected()==1;if(!ok&&error)*error=q.lastError().text().isEmpty()?"Utilisateur introuvable.":q.lastError().text();q=QSqlQuery();closeDb(db,n);return ok;}
bool AuthRepository::changePassword(const AuthSession&actor,const QString&u,const QString&p,QString*error)const{if(!authorizeActor(actor,"account.password.change",error))return false;if(!actor.can("user.manage")&&actor.username.compare(u,Qt::CaseInsensitive)!=0){if(error)*error="Permission refusée : vous ne pouvez modifier que votre propre mot de passe.";return false;}if(!validPassword(p)){if(error)*error="Mot de passe requis : 12 caractères minimum, avec majuscule, minuscule et chiffre.";return false;}QByteArray salt(24,char(0));for(int i=0;i<salt.size();i+=4){quint32 v=QRandomGenerator::system()->generate();for(int j=0;j<4&&i+j<salt.size();++j)salt[i+j]=char((v>>(j*8))&0xff);}QString n=connectionName();QSqlDatabase db;if(!openDb(m_path,n,&db,error)){closeDb(db,n);return false;}QSqlQuery q(db);q.prepare("UPDATE argus_users SET salt=?,password_hash=?,iterations=? WHERE username=? COLLATE NOCASE");q.addBindValue(QString::fromLatin1(salt.toHex()));q.addBindValue(QString::fromLatin1(pbkdf2(p.toUtf8(),salt)));q.addBindValue(kIterations);q.addBindValue(u);bool ok=q.exec()&&q.numRowsAffected()==1;if(!ok&&error)*error=q.lastError().text().isEmpty()?"Utilisateur introuvable.":q.lastError().text();q=QSqlQuery();closeDb(db,n);return ok;}
QList<AuthUser> AuthRepository::users(QString*error)const{QList<AuthUser>out;QString n=connectionName();QSqlDatabase db;if(!openDb(m_path,n,&db,error)){closeDb(db,n);return out;}QSqlQuery q(db);if(q.exec("SELECT id,username,role,enabled,created_at_utc FROM argus_users ORDER BY username"))while(q.next())out.append({q.value(0).toLongLong(),q.value(1).toString(),q.value(2).toString(),q.value(4).toString(),q.value(3).toInt()==1});else if(error)*error=q.lastError().text();q=QSqlQuery();closeDb(db,n);return out;}
QList<AuthEventRecord> AuthRepository::authEvents(int limit,QString*error)const{
 QList<AuthEventRecord> out;QString n=connectionName();QSqlDatabase db;if(!openDb(m_path,n,&db,error)){closeDb(db,n);return out;}
 QSqlQuery q(db);q.prepare("SELECT username,event,created_at_utc FROM argus_auth_events ORDER BY id DESC LIMIT ?");q.addBindValue(qBound(1,limit,2000));
 if(q.exec())while(q.next())out.append({q.value(0).toString(),q.value(1).toString(),q.value(2).toString()});else if(error)*error=q.lastError().text();
 q=QSqlQuery();closeDb(db,n);return out;
}
}

