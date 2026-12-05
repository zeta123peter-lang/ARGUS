#include "../../engines/protocols/ProtocolAuditor.h"
#include <QCoreApplication>
#include <QTcpServer>
#include <QTcpSocket>
#include <thread>
#include <atomic>
#include <iostream>

static bool smbLoopback() {
    QTcpServer server; if(!server.listen(QHostAddress::LocalHost,0)) return false;
    std::atomic<bool> clientOk{false};
    std::thread client([&]{ auto f=ProtocolAuditor::probeSmb2Endpoint(QHostAddress::LocalHost,server.serverPort(),1500); clientOk=(f.state=="NEGOTIATED" && f.evidence.contains("SMB 3.1.1")); });
    if(!server.waitForNewConnection(2000)){client.join();return false;}
    QTcpSocket *peer=server.nextPendingConnection(); if(!peer){client.join();return false;}
    if(!peer->waitForReadyRead(2000)){peer->deleteLater();client.join();return false;}
    const QByteArray request=peer->readAll();
    QByteArray response(72,0);
    response.replace(0,4,QByteArray("\xFE" "SMB",4));

    // En-tête SMB2 : StructureSize=64, réponse serveur.
    response[4] = char(64);
    response[5] = char(0);
    response[16] = char(0x01); // SERVER_TO_REDIR

    // Réponse SMB2 NEGOTIATE : StructureSize=65.
    response[64] = char(65);
    response[65] = char(0);

    // Dialecte SMB 3.1.1.
    response[68] = char(0x11);
    response[69] = char(0x03);
    QByteArray frame; frame.append(char(0)); frame.append(char(0)); frame.append(char(0)); frame.append(char(response.size())); frame+=response;
    peer->write(frame); peer->flush(); peer->disconnectFromHost(); client.join();
    return request.contains(QByteArray("\xFE" "SMB",4)) && request.size() >= 128 && clientOk.load();
}
static bool rdpLoopback() {
    QTcpServer server; if(!server.listen(QHostAddress::LocalHost,0)) return false;
    std::atomic<bool> clientOk{false};
    std::thread client([&]{ auto f=ProtocolAuditor::probeRdpEndpoint(QHostAddress::LocalHost,server.serverPort(),1500); clientOk=(f.state=="NEGOTIATED" && f.evidence.contains("RDP_NEG_RSP")); });
    if(!server.waitForNewConnection(2000)){client.join();return false;}
    QTcpSocket *peer=server.nextPendingConnection(); if(!peer){client.join();return false;}
    if(!peer->waitForReadyRead(2000)){peer->deleteLater();client.join();return false;}
    const QByteArray request=peer->readAll(); const QByteArray response=QByteArray::fromHex("030000130ed000000000000200080002000000"); peer->write(response);peer->flush();peer->disconnectFromHost();client.join();
    return request==QByteArray::fromHex("030000130ee000000000000100080003000000") && clientOk.load();
}
int main(int argc,char**argv){QCoreApplication app(argc,argv);if(!smbLoopback()){std::cerr<<"SMB loopback integration failed\n";return 1;}if(!rdpLoopback()){std::cerr<<"RDP loopback integration failed\n";return 2;}std::cout<<"SMB/RDP loopback integration passed\n";return 0;}
