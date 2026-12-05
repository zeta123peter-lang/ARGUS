#include "../../database/FindingEvidenceRepository.h"
#include <QCoreApplication>
#include <QTemporaryDir>
#include <QCryptographicHash>
#include <QDebug>
#define CHECK(x) do{if(!(x)){qCritical()<<"CHECK FAILED:"<<#x<<"line"<<__LINE__;return 1;}}while(false)
int main(int argc,char**argv){
 QCoreApplication app(argc,argv);QTemporaryDir dir;CHECK(dir.isValid());QString error;
 Finding f=makeFinding("192.0.2.25","WEB","Header absent","Low","OBSERVED","X-Frame-Options missing","Set X-Frame-Options: DENY");
 FindingEvidenceRepository repo(dir.filePath("argus.sqlite3"));CHECK(repo.initialize(&error));CHECK(error.isEmpty());
 QString digest;const QString body="HTTP/1.1 200 OK\\r\\nX-Frame-Options: absent";
 CHECK(repo.add(f,"HTTP_RESPONSE","Réponse HTTP de test",body,"1. Envoyer une requête GET autorisée\\n2. Examiner les en-têtes","Ajouter X-Frame-Options: DENY","tester",&digest,&error));
 CHECK(error.isEmpty());CHECK(digest==QString::fromLatin1(QCryptographicHash::hash(body.toUtf8(),QCryptographicHash::Sha256).toHex()));
 CHECK(repo.count(f,&error)==1);auto rows=repo.list(f,10,&error);
 CHECK(FindingEvidenceRepository::validType("AUDIT_OBSERVATION"));
 const QString automaticBody="{\"schema\":\"argus.audit-observation.v1\",\"engine\":\"WEB\"}";
 CHECK(repo.add(f,"AUDIT_OBSERVATION","Observation automatique",automaticBody,
   "Collecte depuis le moteur Web en lecture seule","Examiner et corriger si nécessaire",
   "argus-engine",nullptr,&error));
 CHECK(repo.count(f,&error)==2); rows=repo.list(f,10,&error); CHECK(rows.size()==2);
 CHECK(repo.verifyIntegrity(rows[0])); CHECK(rows[0].evidenceType=="AUDIT_OBSERVATION");CHECK(rows[1].sha256==digest);CHECK(rows[1].reproductionSteps.contains("requête GET"));CHECK(repo.verifyIntegrity(rows[1]));rows[1].evidenceText += "tampered";CHECK(!repo.verifyIntegrity(rows[1]));
 CHECK(!repo.add(f,"UNKNOWN","x","y","","","tester",nullptr,&error));CHECK(!error.isEmpty());
 CHECK(!repo.add(f,"MANUAL","x",QString(32769,'x'),"","","tester",nullptr,&error));
 Finding other=f;other.target="192.0.2.26";CHECK(repo.count(other,&error)==0);
 qInfo()<<"finding evidence repository tests passed";return 0;
}
