#include "../../engines/web/WebExposureScanner.h"
#include <QCoreApplication>
#include <QTcpServer>
#include <QTcpSocket>
#include <iostream>
static int failures=0;
static void check(bool ok,const char *label){ if(!ok){std::cerr<<"FAIL: "<<label<<'\n';++failures;}else std::cout<<"PASS: "<<label<<'\n'; }
int main(int argc,char **argv){
 QCoreApplication app(argc,argv); QTcpServer server;
 check(server.listen(QHostAddress::LocalHost,0),"local fixture listens");
 QObject::connect(&server,&QTcpServer::newConnection,&server,[&]{while(server.hasPendingConnections()){
  QTcpSocket *socket=server.nextPendingConnection();
  QObject::connect(socket,&QTcpSocket::readyRead,socket,[socket]{
   const QByteArray request=socket->readAll(); QByteArray body="not found"; int status=404;
   if(request.startsWith("GET /.git/HEAD ")){body="ref: refs/heads/main\n";status=200;}
   QByteArray response="HTTP/1.1 "+QByteArray::number(status)+(status==200?" OK\r\n":" Not Found\r\n");
   response+="Content-Type: text/plain\r\nContent-Length: "+QByteArray::number(body.size())+"\r\nConnection: close\r\n\r\n"+body;
   socket->write(response);socket->flush();socket->disconnectFromHost();
  });
 }});
 const QUrl base(QString("http://127.0.0.1:%1/").arg(server.serverPort())); int checks=0;
 auto results=WebExposureScanner().scan(base,[&](QString*){++checks;return true;},WebExposureScanner::Options{});
 bool found=false; for(const auto &f:results) if(f.state=="GIT_METADATA_EXPOSED" && f.severity=="High") found=true;
 check(found,"Git metadata exposure is recognized from content signature");
 check(checks>=2,"authorization revalidated around every probe");
 bool bodyLeaked=false; for(const auto &f:results) if(f.evidence.contains("refs/heads/main")) bodyLeaked=true;
 check(!bodyLeaked,"sensitive response body is not copied into evidence");
 auto denied=WebExposureScanner().scan(base,[](QString *e){if(e)*e="not authorized";return false;},WebExposureScanner::Options{});
 check(denied.size()==1 && denied.first().state=="SCOPE_REVOKED","scope denial stops exposure probing");
 return failures?1:0;
}
