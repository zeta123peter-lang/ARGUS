#include "../../engines/web/WebAuditEngine.h"
#include <QCoreApplication>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTimer>
#include <iostream>

static int failures = 0;
static void check(bool value, const char *name) {
    if (!value) { std::cerr << "FAIL: " << name << '\n'; ++failures; }
    else std::cout << "PASS: " << name << '\n';
}

int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    WebAuditEngine engine;
    int guardCalls = 0;
    auto denied = engine.audit(QUrl(QStringLiteral("http://127.0.0.1:9/")),
        [&guardCalls](QString *reason) { ++guardCalls; if (reason) *reason = "fixture denied"; return false; });
    check(denied.size() == 1 && denied.first().state == "SCOPE_DENIED", "scope denial prevents request");
    check(guardCalls == 1, "scope checked before request");

    QTcpServer server;
    check(server.listen(QHostAddress::LocalHost, 0), "local HTTP fixture listens");
    QObject::connect(&server, &QTcpServer::newConnection, &server, [&server] {
        while (server.hasPendingConnections()) {
            QTcpSocket *socket = server.nextPendingConnection();
            QObject::connect(socket, &QTcpSocket::readyRead, socket, [socket] {
                socket->readAll();
                socket->write("HTTP/1.1 200 OK\r\nServer: fixture/1.0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                socket->flush(); socket->disconnectFromHost();
            });
        }
    });
    const QUrl url(QStringLiteral("http://127.0.0.1:%1/").arg(server.serverPort()));
    guardCalls = 0;
    WebAuditEngine::Options options; options.timeoutMs = 2000; options.inspectCertificate = false;
    auto results = engine.audit(url, [&guardCalls](QString *) { ++guardCalls; return true; }, options);
    bool sawStatus = false, sawServer = false;
    for (const auto &finding : results) {
        if (finding.state == "HTTP_RESPONSE" && finding.evidence.contains("200")) sawStatus = true;
        if (finding.state == "SERVER_HEADER_EXPOSED" && finding.evidence.contains("Bannière Server présente")) sawServer = true;
    }
    check(sawStatus, "HTTP HEAD status captured");
    check(sawServer, "server response header captured");
    check(guardCalls >= 2, "scope revalidated after request");

    guardCalls = 0;
    auto revoked = engine.audit(url, [&guardCalls](QString *reason) {
        ++guardCalls;
        if (guardCalls > 1) { if (reason) *reason = "revoked during request"; return false; }
        return true;
    }, options);
    check(revoked.size() == 1 && revoked.first().state == "SCOPE_REVOKED",
          "results discarded when scope is revoked during request");

    // Cancellation must abort a stalled local request rather than waiting for the full timeout.
    QTcpServer slowServer;
    check(slowServer.listen(QHostAddress::LocalHost, 0), "slow local fixture listens");
    QObject::connect(&slowServer, &QTcpServer::newConnection, &slowServer, [&slowServer] {
        while (slowServer.hasPendingConnections()) {
            QTcpSocket *socket = slowServer.nextPendingConnection();
            QObject::connect(socket, &QTcpSocket::readyRead, socket, [socket] { socket->readAll(); });
        }
    });
    auto cancellation = std::make_shared<CancellationToken>();
    QTimer::singleShot(100, [&cancellation] { cancellation->cancel(); });
    options.timeoutMs = 4000;
    auto cancelled = engine.audit(QUrl(QStringLiteral("http://127.0.0.1:%1/").arg(slowServer.serverPort())),
        [](QString *) { return true; }, options, cancellation);
    check(cancelled.size() == 1 && cancelled.first().state == "CANCELLED",
          "in-flight request is aborted on cancellation");

    return failures == 0 ? 0 : 1;
}
