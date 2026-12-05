#include <QCoreApplication>
#include <QTcpServer>
#include <QTcpSocket>
#include <QHostAddress>
#include <QByteArray>
#include <QDebug>
#include "../../engines/api/OpenApiAuditEngine.h"

static bool check(bool ok,const char *msg){if(!ok)qCritical()<<msg;return ok;}
int main(int argc,char **argv){
 QCoreApplication app(argc,argv); bool ok=true;
 QTcpServer server;
 ok &= check(server.listen(QHostAddress::LocalHost,0),"local fixture listen failed");
 const QByteArray payload=R"({"openapi":"3.0.3","info":{"title":"Fixture API","version":"1.0"},"security":[{"bearer":[],"ghostAuth":[]}],"paths":{"/items":{"get":{"summary":"List items"},"post":{"operationId":"createItem"}},"/public":{"get":{"security":[],"summary":"Public catalog"}},"/admin":{"delete":{"operationId":"deleteAdmin"}},"/accounts/{accountId}":{"get":{"operationId":"getAccount","parameters":[{"name":"accountId","in":"path","required":false,"schema":{"type":"string"}},{"name":"expand","in":"query"}],"requestBody":{"content":{"application/json":{"schema":{"type":"object"}}}}}},"/users/{userId}":{"get":{"operationId":"getUser"}}},"components":{"securitySchemes":{"bearer":{"type":"http","scheme":"bearer"}}},"servers":[{"url":"https://api.example.test"}],"components":{"schemas":{"Bad":{"type":"object","required":["id","ghost"],"properties":{"id":{"type":"string","minLength":8,"maxLength":2},"items":{"type":"array"}}}}}})";
 QObject::connect(&server,&QTcpServer::newConnection,&app,[&]{auto *s=server.nextPendingConnection();QObject::connect(s,&QTcpSocket::readyRead,s,[s,payload]{s->readAll();const QByteArray response="HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "+QByteArray::number(payload.size())+"\r\nConnection: close\r\n\r\n"+payload;s->write(response);s->disconnectFromHost();});});
 OpenApiAuditEngine engine; int guardCalls=0;
 ScopeGuard allow=[&](QString*){++guardCalls;return true;};
 const QUrl url(QString("http://127.0.0.1:%1/openapi.json").arg(server.serverPort()));
 const auto findings=engine.audit(url,allow);
 bool recognized=false,inventory=false,noSecurity=false,writeMethods=false;
 bool pathRequired=false,pathMissing=false,paramSchema=false,optionalBody=false,sensitiveRoutes=false,unresolvedSecurity=false; bool requiredSchema=false,boundsSchema=false,arrayItems=false,nestedSchema=false;
 for(const auto &f:findings){recognized|=f.state=="OPENAPI_VALID";inventory|=f.state=="API_INVENTORY";noSecurity|=f.state=="API_OPERATION_NO_SECURITY";writeMethods|=f.state=="API_WRITE_METHODS_DECLARED";pathRequired|=f.state=="API_PATH_PARAMETER_NOT_REQUIRED";pathMissing|=f.state=="API_PATH_PARAMETER_UNDECLARED";paramSchema|=f.state=="API_PARAMETER_SCHEMA_MISSING";optionalBody|=f.state=="API_REQUEST_BODY_OPTIONAL";sensitiveRoutes|=f.state=="API_SENSITIVE_ROUTE_INVENTORY";unresolvedSecurity|=f.state=="API_SECURITY_SCHEME_UNRESOLVED";requiredSchema|=f.state=="API_SCHEMA_REQUIRED_PROPERTY_MISSING";boundsSchema|=f.state=="API_SCHEMA_INVALID_BOUNDS";arrayItems|=f.state=="API_SCHEMA_ARRAY_ITEMS_MISSING";nestedSchema|=f.state=="API_SCHEMA_NESTED_OBJECTS";}
 ok &= check(recognized,"valid OpenAPI document was not recognized");
 ok &= check(inventory,"API inventory finding missing");
 ok &= check(noSecurity,"operation-level empty security override was not detected");
 ok &= check(writeMethods,"declared DELETE operation was not inventoried");
 ok &= check(pathRequired,"path parameter required=true constraint was not checked");
 ok &= check(pathMissing,"undeclared path template parameter was not detected");
 ok &= check(paramSchema,"parameter without schema was not detected");
 ok &= check(optionalBody,"optional request body was not inventoried");
 ok &= check(sensitiveRoutes,"sensitive route naming inventory missing");
 ok &= check(unresolvedSecurity,"undefined security scheme reference was not detected");
 ok &= check(requiredSchema,"required property mismatch was not detected");
 ok &= check(boundsSchema,"inconsistent schema bounds were not detected");
 ok &= check(arrayItems,"array without items was not detected");
 ok &= check(nestedSchema,"nested object schema inspection missing");
 ok &= check(guardCalls>=2,"scope was not rechecked after request");
 int deniedCalls=0; ScopeGuard deny=[&](QString*){++deniedCalls;return false;};
 const auto denied=engine.audit(url,deny);
 ok &= check(deniedCalls==1,"denied scope should stop before request");
 ok &= check(!denied.isEmpty() && denied.first().state=="SCOPE_DENIED","scope denial finding missing");
 return ok?0:1;
}
