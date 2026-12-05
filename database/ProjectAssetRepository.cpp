#include "ProjectAssetRepository.h"

#include <QDir>
#include <QDateTime>
#include <QHostAddress>
#include <QUrl>
#include <QStringList>
#include <QFileInfo>
#include <QHostAddress>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QUuid>
#include <QVariant>

#include <utility>

namespace {
QString connectionName()
{
    return QStringLiteral("argus_projects_") + QUuid::createUuid().toString(QUuid::WithoutBraces);
}

bool openDb(const QString &path, const QString &name, QSqlDatabase *db, QString *error)
{
    *db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), name);
    db->setDatabaseName(path);
    if (db->open()) {
        QSqlQuery pragma(*db);
        pragma.exec(QStringLiteral("PRAGMA busy_timeout=5000"));
        pragma.exec(QStringLiteral("PRAGMA foreign_keys=ON"));
        return true;
    }
    if (error) *error = db->lastError().text();
    return false;
}

void closeDb(QSqlDatabase &db, const QString &name)
{
    db.close();
    db = QSqlDatabase();
    QSqlDatabase::removeDatabase(name);
}

QString normalizedTarget(const QString &raw)
{
    const QString value = raw.trimmed().toLower();
    if (value.isEmpty() || value.contains(QLatin1Char('/')) || value.contains(QLatin1Char('*'))
        || value.contains(QLatin1Char(' ')) || value.contains(QLatin1Char('\t')))
        return {};
    QHostAddress address;
    if (address.setAddress(value)) return address.toString().toLower();
    // Conservative hostname validation; intentionally rejects URLs, ports and wildcard domains.
    if (value.size() > 253 || value.startsWith(QLatin1Char('.')) || value.endsWith(QLatin1Char('.')))
        return {};
    const QStringList labels = value.split(QLatin1Char('.'));
    if (labels.size() < 2) return {};
    for (const QString &label : labels) {
        if (label.isEmpty() || label.size() > 63 || label.startsWith(QLatin1Char('-'))
            || label.endsWith(QLatin1Char('-'))) return {};
        for (const QChar ch : label) {
            if (!(ch.isLetterOrNumber() || ch == QLatin1Char('-'))) return {};
        }
    }
    return value;
}


QString normalizedScopeTarget(const QString &raw)
{
    const QString value = raw.trimmed();
    if (value.isEmpty() || value.contains(QChar::Null)
        || value.contains(QLatin1Char('*')))
        return {};

    for (const QChar ch : value) {
        if (ch.isSpace() || ch == QLatin1Char('\n')
            || ch == QLatin1Char('\r') || ch == QLatin1Char('\t'))
            return {};
    }

    // Les hôtes/IP restent acceptés sous leur forme habituelle.
    if (!value.contains(QStringLiteral("://")))
        return normalizedTarget(value);

    QUrl url(value, QUrl::StrictMode);
    const QString scheme = url.scheme().toLower();

    if (!url.isValid()
        || (scheme != QStringLiteral("http")
            && scheme != QStringLiteral("https"))
        || url.host().isEmpty()
        || !url.userInfo().isEmpty()
        || url.hasQuery()
        || url.hasFragment())
        return {};

    url.setScheme(scheme);
    url.setHost(url.host().toLower());

    // Les ports par défaut ont une représentation canonique.
    if ((scheme == QStringLiteral("http") && url.port(-1) == 80)
        || (scheme == QStringLiteral("https") && url.port(-1) == 443))
        url.setPort(-1);

    // https://host et https://host/ désignent la même URL racine.
    if (url.path().isEmpty())
        url.setPath(QStringLiteral("/"));

    return url.toString(QUrl::FullyEncoded);
}

QString nowUtc() { return QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs); }
}

ProjectAssetRepository::ProjectAssetRepository(QString databasePath) : m_path(std::move(databasePath))
{
    if (m_path.isEmpty()) m_path = QDir::homePath() + QStringLiteral("/.argus-professional/argus.sqlite3");
}

bool ProjectAssetRepository::initialize(QString *error) const
{
    const QFileInfo info(m_path);
    if (!QDir().mkpath(info.absolutePath())) {
        if (error) *error = QStringLiteral("Impossible de créer le dossier de la base ARGUS.");
        return false;
    }
    const QString name = connectionName(); QSqlDatabase db;
    if (!openDb(m_path, name, &db, error)) { closeDb(db, name); return false; }
    QSqlQuery q(db);
    const bool ok = q.exec(QStringLiteral("PRAGMA journal_mode=WAL"))
        && q.exec(QStringLiteral("PRAGMA foreign_keys=ON"))
        && q.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS projects (id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'ACTIVE', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)"))
        && q.exec(QStringLiteral("CREATE UNIQUE INDEX IF NOT EXISTS idx_projects_name ON projects(name COLLATE NOCASE)"))
        && q.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS assets (id TEXT PRIMARY KEY, project_id TEXT NOT NULL, name TEXT NOT NULL, target TEXT NOT NULL, asset_type TEXT NOT NULL, environment TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL, FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE, UNIQUE(project_id,target))"))
        && q.exec(QStringLiteral("CREATE INDEX IF NOT EXISTS idx_assets_project ON assets(project_id)"))
        && q.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS scope_entries (id INTEGER PRIMARY KEY AUTOINCREMENT, project_id TEXT NOT NULL, target TEXT NOT NULL, allowed INTEGER NOT NULL CHECK(allowed IN (0,1)), reason TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, UNIQUE(project_id,target), FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE)"))
        && q.exec(QStringLiteral("CREATE INDEX IF NOT EXISTS idx_scope_project_target ON scope_entries(project_id,target)"));
    if (!ok && error) *error = q.lastError().text();
    q = QSqlQuery(); closeDb(db, name); return ok;
}

bool ProjectAssetRepository::createProject(const Argus::Project &p, QString *error) const
{
    if (p.id.trimmed().isEmpty() || p.name.trimmed().isEmpty()) { if (error) *error = QStringLiteral("Identifiant et nom du projet obligatoires."); return false; }
    const QString name = connectionName(); QSqlDatabase db;
    if (!openDb(m_path, name, &db, error)) { closeDb(db,name); return false; }
    QSqlQuery q(db); q.prepare(QStringLiteral("INSERT INTO projects(id,name,description,owner,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?)"));
    const QString now = nowUtc(); q.addBindValue(p.id); q.addBindValue(p.name.trimmed()); q.addBindValue(p.description); q.addBindValue(p.owner); q.addBindValue(p.status); q.addBindValue(p.createdAtUtc.isValid() ? p.createdAtUtc.toUTC().toString(Qt::ISODateWithMs) : now); q.addBindValue(now);
    const bool ok=q.exec(); if(!ok && error) *error=q.lastError().text(); q=QSqlQuery(); closeDb(db,name); return ok;
}

bool ProjectAssetRepository::updateProject(const Argus::Project &p, QString *error) const
{
    if (p.id.trimmed().isEmpty() || p.name.trimmed().isEmpty()) { if (error) *error=QStringLiteral("Identifiant et nom du projet obligatoires."); return false; }
    const QString name=connectionName(); QSqlDatabase db; if(!openDb(m_path,name,&db,error)){closeDb(db,name);return false;}
    QSqlQuery q(db); q.prepare(QStringLiteral("UPDATE projects SET name=?,description=?,owner=?,status=?,updated_at=? WHERE id=?")); q.addBindValue(p.name.trimmed());q.addBindValue(p.description);q.addBindValue(p.owner);q.addBindValue(p.status);q.addBindValue(nowUtc());q.addBindValue(p.id);
    const bool ok=q.exec() && q.numRowsAffected()==1; if(!ok && error)*error=q.lastError().text().isEmpty()?QStringLiteral("Projet introuvable."):q.lastError().text();q=QSqlQuery();closeDb(db,name);return ok;
}

QList<Argus::Project> ProjectAssetRepository::projects(int limit, QString *error) const
{
    QList<Argus::Project> out; const QString name=connectionName();QSqlDatabase db;if(!openDb(m_path,name,&db,error)){closeDb(db,name);return out;}
    QSqlQuery q(db);q.prepare(QStringLiteral("SELECT id,name,description,owner,status,created_at,updated_at FROM projects ORDER BY name COLLATE NOCASE LIMIT ?"));q.addBindValue(qBound(1,limit,10000));
    if(q.exec()) while(q.next()){Argus::Project p;p.id=q.value(0).toString();p.name=q.value(1).toString();p.description=q.value(2).toString();p.owner=q.value(3).toString();p.status=q.value(4).toString();p.createdAtUtc=QDateTime::fromString(q.value(5).toString(),Qt::ISODateWithMs).toUTC();p.updatedAtUtc=QDateTime::fromString(q.value(6).toString(),Qt::ISODateWithMs).toUTC();out.append(p);} else if(error)*error=q.lastError().text();
    q=QSqlQuery();closeDb(db,name);return out;
}

bool ProjectAssetRepository::addAsset(const Argus::Asset &a, QString *error) const
{
    const QString target=normalizedTarget(a.target);
    if(a.id.trimmed().isEmpty()||a.projectId.trimmed().isEmpty()||a.name.trimmed().isEmpty()||target.isEmpty()) {if(error)*error=QStringLiteral("Actif invalide : ID, projet, nom et hôte/IP valide sont requis. Les URL, ports, CIDR et jokers ne sont pas acceptés ici.");return false;}
    const QString name=connectionName();QSqlDatabase db;if(!openDb(m_path,name,&db,error)){closeDb(db,name);return false;}
    QSqlQuery q(db);q.prepare(QStringLiteral("INSERT INTO assets(id,project_id,name,target,asset_type,environment,notes,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)"));const QString now=nowUtc();q.addBindValue(a.id);q.addBindValue(a.projectId);q.addBindValue(a.name.trimmed());q.addBindValue(target);q.addBindValue(a.assetType);q.addBindValue(a.environment);q.addBindValue(a.notes);q.addBindValue(now);q.addBindValue(now);
    const bool ok=q.exec();if(!ok&&error)*error=q.lastError().text();q=QSqlQuery();closeDb(db,name);return ok;
}

bool ProjectAssetRepository::removeAsset(const QString &projectId,const QString &assetId,QString *error) const
{
    const QString name=connectionName();QSqlDatabase db;if(!openDb(m_path,name,&db,error)){closeDb(db,name);return false;}QSqlQuery q(db);q.prepare(QStringLiteral("DELETE FROM assets WHERE project_id=? AND id=?"));q.addBindValue(projectId);q.addBindValue(assetId);const bool ok=q.exec()&&q.numRowsAffected()==1;if(!ok&&error)*error=q.lastError().text().isEmpty()?QStringLiteral("Actif introuvable."):q.lastError().text();q=QSqlQuery();closeDb(db,name);return ok;
}

QList<Argus::Asset> ProjectAssetRepository::assets(const QString &projectId,int limit,QString *error) const
{
    QList<Argus::Asset> out;const QString name=connectionName();QSqlDatabase db;if(!openDb(m_path,name,&db,error)){closeDb(db,name);return out;}QSqlQuery q(db);q.prepare(QStringLiteral("SELECT id,project_id,name,target,asset_type,environment,notes,created_at,updated_at FROM assets WHERE project_id=? ORDER BY name COLLATE NOCASE LIMIT ?"));q.addBindValue(projectId);q.addBindValue(qBound(1,limit,20000));if(q.exec())while(q.next()){Argus::Asset a;a.id=q.value(0).toString();a.projectId=q.value(1).toString();a.name=q.value(2).toString();a.target=q.value(3).toString();a.assetType=q.value(4).toString();a.environment=q.value(5).toString();a.notes=q.value(6).toString();a.createdAtUtc=QDateTime::fromString(q.value(7).toString(),Qt::ISODateWithMs).toUTC();a.updatedAtUtc=QDateTime::fromString(q.value(8).toString(),Qt::ISODateWithMs).toUTC();out.append(a);}else if(error)*error=q.lastError().text();q=QSqlQuery();closeDb(db,name);return out;
}

bool ProjectAssetRepository::setScopeEntry(const QString &projectId,const QString &rawTarget,bool allowed,const QString &reason,QString *error) const
{
    const QString target=normalizedScopeTarget(rawTarget);if(projectId.trimmed().isEmpty()||target.isEmpty()){if(error)*error=QStringLiteral("Projet et cible exacte valides requis pour définir le périmètre.");return false;}
    const QString name=connectionName();QSqlDatabase db;if(!openDb(m_path,name,&db,error)){closeDb(db,name);return false;}QSqlQuery q(db);q.prepare(QStringLiteral("INSERT INTO scope_entries(project_id,target,allowed,reason,created_at) VALUES(?,?,?,?,?) ON CONFLICT(project_id,target) DO UPDATE SET allowed=excluded.allowed,reason=excluded.reason,created_at=excluded.created_at"));q.addBindValue(projectId);q.addBindValue(target);q.addBindValue(allowed?1:0);q.addBindValue(reason);q.addBindValue(nowUtc());const bool ok=q.exec();if(!ok&&error)*error=q.lastError().text();q=QSqlQuery();closeDb(db,name);return ok;
}

QList<Argus::ScopeEntry> ProjectAssetRepository::scopeEntries(const QString &projectId, int limit, QString *error) const
{
    QList<Argus::ScopeEntry> out;
    const QString name=connectionName(); QSqlDatabase db;
    if(!openDb(m_path,name,&db,error)){closeDb(db,name);return out;}
    QSqlQuery q(db); q.prepare(QStringLiteral("SELECT target,allowed,reason FROM scope_entries WHERE project_id=? ORDER BY target LIMIT ?"));
    q.addBindValue(projectId); q.addBindValue(qBound(1,limit,20000));
    if(q.exec()) while(q.next()){ Argus::ScopeEntry entry; entry.target=q.value(0).toString(); entry.allowed=q.value(1).toInt()==1; entry.reason=q.value(2).toString(); out.append(entry); }
    else if(error) *error=q.lastError().text();
    q=QSqlQuery(); closeDb(db,name); return out;
}

Argus::ScopeDecision ProjectAssetRepository::authorizeTarget(const QString &projectId,const QString &rawTarget,QString *reason,QString *error) const
{
    const QString target=normalizedScopeTarget(rawTarget);if(target.isEmpty()){if(reason)*reason=QStringLiteral("Cible mal formée ou format non pris en charge.");return Argus::ScopeDecision::InvalidTarget;}
    const QString name=connectionName();QSqlDatabase db;if(!openDb(m_path,name,&db,error)){closeDb(db,name);return Argus::ScopeDecision::NotConfigured;}
    QSqlQuery q(db);q.prepare(QStringLiteral("SELECT allowed,reason FROM scope_entries WHERE project_id=? AND target=?"));q.addBindValue(projectId);q.addBindValue(target);Argus::ScopeDecision result=Argus::ScopeDecision::NotConfigured;
    if(q.exec()&&q.next()){result=q.value(0).toInt()==1?Argus::ScopeDecision::Allowed:Argus::ScopeDecision::Denied;if(reason)*reason=q.value(1).toString();}else if(!q.lastError().text().isEmpty()&&error)*error=q.lastError().text();
    q=QSqlQuery();closeDb(db,name);return result;
}
