#include "../../engines/web/WebInputScanner.h"
#include <QCoreApplication>
#include <QTcpServer>
#include <QTcpSocket>
#include <QUrlQuery>
#include <iostream>
static int failures = 0;
static void check(bool ok, const char *name) { if (!ok) { std::cerr << "FAIL: " << name << '\n'; ++failures; } else std::cout << "PASS: " << name << '\n'; }
int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    QTcpServer server;
    check(server.listen(QHostAddress::LocalHost, 0), "local HTTP fixture starts");
    QObject::connect(&server, &QTcpServer::newConnection, &server, [&] {
        while (server.hasPendingConnections()) {
            QTcpSocket *socket = server.nextPendingConnection();
            QObject::connect(socket, &QTcpSocket::readyRead, socket, [socket] {
                const QByteArray request = socket->readAll();
                                const QByteArray line = request.left(request.indexOf("\r\n"));
                const QList<QByteArray> parts = line.split(' ');
                QByteArray body = "<html>ok</html>";
                const QByteArray type = "text/html";
                
                if (parts.size() >= 2) {
                    const QUrl requestUrl(
                        QStringLiteral("http://127.0.0.1") +
                        QString::fromLatin1(parts.at(1)));
                    const QUrlQuery query(requestUrl);
                    const QString value =
                        query.queryItemValue(QStringLiteral("q"), QUrl::FullyDecoded);
                
                    if (value.contains(QLatin1Char('\''))) {
                        body = "<html>SQL syntax error near quote</html>";
                    } else if (value.startsWith(QStringLiteral("ARGUSREFLECT"))) {
                        body = "<html>value=" + value.toUtf8() + "</html>";
                    }
                }
                
                QByteArray response = "HTTP/1.1 200 OK\r\nContent-Type: " + type
                    + "\r\nContent-Length: " + QByteArray::number(body.size())
                    + "\r\nConnection: close\r\n\r\n" + body;
                socket->write(response); socket->flush(); socket->disconnectFromHost();
            });
        }
    });
    const QUrl url(QString("http://127.0.0.1:%1/search?q=normal").arg(server.serverPort()));
    int scopeChecks = 0;
    const auto results = WebInputScanner().scan(url, [&](QString *) { ++scopeChecks; return true; }, WebInputScanner::Options{});
    bool sql = false, reflected = false, bodyLeak = false;
    for (const Finding &f : results) {
        if (f.state == "SQL_ERROR_SIGNATURE") sql = true;
        if (f.state == "REFLECTED_INPUT_HTML") reflected = true;
        if (f.evidence.contains("SQL syntax error") || f.evidence.contains("ARGUSREFLECT")) bodyLeak = true;
    }
    check(sql, "SQL error signature is reported as an unconfirmed candidate");
    check(reflected, "raw reflected marker in HTML is reported as a candidate");
    check(!bodyLeak, "response bodies and marker values are not stored as evidence");
    check(scopeChecks >= 4, "scope is revalidated around baseline and probes");
    const auto denied = WebInputScanner().scan(url, [](QString *e) { if (e) *e = "denied"; return false; }, WebInputScanner::Options{});
    check(!denied.isEmpty() && denied.first().state == "SCOPE_DENIED", "denied scope prevents input probes");
    return failures ? 1 : 0;
}
