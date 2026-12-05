#pragma once
#include <string>

namespace argus {
namespace fingerprint {

enum class Confidence { None, Low, Medium, High };

struct ServiceFingerprint {
    int port = 0;
    std::string service;
    std::string product;
    std::string version;
    std::string banner;
    Confidence confidence = Confidence::None;
    bool versionObserved = false;
    bool inputValid = true;
};

// Parses only data already collected by an authorized, read-only protocol probe.
// It does not connect to targets, send packets, or infer vulnerability/CVE status.
ServiceFingerprint identify(int port, const std::string &banner);
const char *confidenceName(Confidence confidence) noexcept;
std::string summarize(const ServiceFingerprint &fingerprint);

} // namespace fingerprint
} // namespace argus
