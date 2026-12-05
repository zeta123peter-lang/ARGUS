#pragma once
#include <map>
#include <string>
#include <vector>

namespace argus::web {
struct HeaderFinding {
    std::string code;
    std::string severity;
    std::string evidence;
    std::string remediation;
};

// Passive analysis only: consumes headers already received by the HTTP client.
class WebResponseAnalyzer final {
public:
    using Headers = std::map<std::string, std::string>;
    static std::vector<HeaderFinding> analyze(const Headers &headers, bool https);
};
}
