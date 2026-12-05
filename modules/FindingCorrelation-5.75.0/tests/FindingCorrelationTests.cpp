#include <argus/correlation/FindingCorrelation.h>
#include <cassert>
#include <iostream>
using namespace argus;
static core::Finding make(std::string module, core::Severity severity=core::Severity::Low) {
    core::Finding f; f.title="SQL injection"; f.asset="HTTPS://Example.COM"; f.endpoint="/api/items?id=1";
    f.sourceModule=std::move(module); f.cwe="CWE-89"; f.severity=severity; f.confidence=core::Confidence::High;
    f.evidence.push_back({"http-response","response body","/evidence/one.txt",std::string(64,'a')});
    return f;
}
int main() {
    correlation::FindingCorrelation engine;
    auto a=make("web"); auto b=make("openapi",core::Severity::High);
    auto merged=engine.correlate({a,b});
    assert(merged.findings.size()==1);
    assert(merged.findings[0].mergedCount==2);
    assert(merged.findings[0].sourceModules.size()==2);
    assert(merged.findings[0].finding.severity==core::Severity::High);
    assert(merged.findings[0].finding.evidence.size()==1);
    assert(merged.lifecycle.size()==1 && merged.lifecycle[0].state==correlation::Lifecycle::New);

    auto prior=engine.correlate({a}).findings[0].finding;
    auto persistent=engine.correlate({b},{prior});
    assert(persistent.lifecycle[0].state==correlation::Lifecycle::Persistent);
    auto absent=engine.correlate({}, {prior});
    assert(absent.lifecycle.size()==1 && absent.lifecycle[0].state==correlation::Lifecycle::Resolved);
    auto reappeared=engine.correlate({b}, {}, {prior});
    assert(reappeared.lifecycle[0].state==correlation::Lifecycle::Reappeared);

    auto otherAsset=make("web"); otherAsset.asset="other.example";
    assert(engine.correlate({a,otherAsset}).findings.size()==2);
    auto otherEndpoint=make("web"); otherEndpoint.endpoint="/api/other";
    assert(engine.correlate({a,otherEndpoint}).findings.size()==2);
    auto differentCwe=make("web"); differentCwe.cwe="CWE-79";
    assert(engine.correlate({a,differentCwe}).findings.size()==2);
    assert(std::string(correlation::FindingCorrelation::toString(correlation::Lifecycle::Reappeared))=="REAPPEARED");
    std::cout << "FindingCorrelationTests: OK\n";
}
