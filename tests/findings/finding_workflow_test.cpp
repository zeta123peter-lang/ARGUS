#include "../../database/FindingWorkflowRepository.h"
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QTemporaryDir>
#include <QDebug>

#define CHECK(x) do { if(!(x)){qCritical()<<"CHECK FAILED:"<<#x<<"line"<<__LINE__;return 1;} } while(false)
int main(int argc,char**argv){
    QCoreApplication app(argc,argv); QTemporaryDir dir; CHECK(dir.isValid());
    const QString db=dir.filePath("argus.sqlite3"); FindingWorkflowRepository repo(db); QString error;
    CHECK(repo.initialize(&error)); CHECK(error.isEmpty());
    Finding f=makeFinding("192.0.2.10","WEB","HSTS absent","Low","OBSERVED","Strict-Transport-Security missing");
    const QString fp=FindingWorkflowRepository::fingerprint(f); CHECK(fp.size()==64);
    CHECK(fp==FindingWorkflowRepository::fingerprint(f));
    FindingWorkflow current=repo.get(f,&error); CHECK(error.isEmpty()); CHECK(current.status=="OPEN"); CHECK(current.confidence=="UNVERIFIED");
    CHECK(repo.update(f,"IN_PROGRESS","SUSPECTED","Reproduction à effectuer","tester",&error)); CHECK(error.isEmpty());
    current=repo.get(f,&error); CHECK(current.status=="IN_PROGRESS"); CHECK(current.confidence=="SUSPECTED"); CHECK(current.analystNote=="Reproduction à effectuer");
    CHECK(repo.historyCount(f,&error)==1); CHECK(error.isEmpty());
    CHECK(repo.update(f,"RESOLVED","CONFIRMED","Correction vérifiée","tester",&error));
    CHECK(repo.historyCount(f,&error)==2);
    CHECK(!repo.update(f,"UNKNOWN","CONFIRMED","","tester",&error)); CHECK(!error.isEmpty());
    CHECK(!repo.update(f,"OPEN","UNVERIFIED",QString(8001,'x'),"tester",&error));
    Finding other=f; other.target="192.0.2.11"; CHECK(fp!=FindingWorkflowRepository::fingerprint(other));
    qInfo()<<"finding workflow repository tests passed"; return 0;
}
