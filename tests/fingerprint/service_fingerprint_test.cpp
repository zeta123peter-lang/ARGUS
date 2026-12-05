#include "../../engines/fingerprint/ServiceFingerprint.h"
#include <cstdlib>
#include <iostream>
#include <string>

using argus::fingerprint::Confidence;
using argus::fingerprint::identify;
using argus::fingerprint::summarize;

static void check(bool condition, const char *message) {
    if (!condition) { std::cerr << "FAIL: " << message << '\n'; std::exit(1); }
}
int main() {
    auto ssh = identify(22, "SSH-2.0-OpenSSH_9.6p1 Debian-2\r\n");
    check(ssh.service == "SSH", "SSH service mapping");
    check(ssh.product == "OpenSSH" && ssh.version == "9.6p1", "OpenSSH product/version");
    check(ssh.confidence == Confidence::High, "explicit product version confidence");

    auto mysql = identify(3306, std::string("\x2a\0\0\0\x0a" "8.0.36\0", 13));
    check(mysql.version == "8.0.36", "MySQL v10 greeting extraction");
    check(mysql.confidence == Confidence::High, "MySQL greeting confidence");

    auto generic = identify(25, "220 mail.example ESMTP 2.4.7 ready\r\n");
    check(generic.confidence == Confidence::Medium, "generic numeric candidate confidence");
    check(generic.version == "2.4.7", "generic version extraction");

    auto empty = identify(443, "\r\n\0\x01");
    check(empty.confidence == Confidence::None, "empty/control-only banner");
    check(empty.service == "HTTPS", "HTTPS service mapping");

    auto bounded = identify(8080, std::string(2000, 'A'));
    check(bounded.banner.size() <= 512, "banner length cap");
    check(bounded.confidence == Confidence::Low, "unversioned banner confidence");

    auto web = identify(443, "nginx/1.24.0");
    check(web.product == "nginx" && web.version == "1.24.0", "nginx product/version");
    check(web.confidence == Confidence::High, "nginx confidence");

    auto unknown = identify(49152, "custom-daemon release 4.2.1");
    check(unknown.service == "Unknown/TCP", "unknown port mapping");
    check(unknown.confidence == Confidence::Medium, "unknown service numeric candidate");
    check(summarize(ssh).find("VERSION_CONFIDENCE=HIGH") != std::string::npos, "summary exposes evidence confidence");

    auto invalidLowPort = identify(0, "SSH-2.0-OpenSSH_9.6");
    check(!invalidLowPort.inputValid && invalidLowPort.confidence == Confidence::None,
          "port zero rejected before parsing");
    auto invalidHighPort = identify(65536, "nginx/1.24.0");
    check(!invalidHighPort.inputValid, "port above TCP/UDP range rejected");
    auto oversized = identify(443, std::string(4097, 'X'));
    check(!oversized.inputValid && oversized.banner.empty(), "oversized raw input rejected");
    auto boundary = identify(65535, "custom service release 1.2.3");
    check(boundary.inputValid && boundary.confidence == Confidence::Medium,
          "highest valid port remains parseable");

    std::cout << "Service fingerprint tests: 12/12 passed\n";
    return 0;
}
