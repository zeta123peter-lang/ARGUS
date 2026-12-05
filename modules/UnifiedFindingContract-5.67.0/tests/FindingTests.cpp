#include "argus/core/Finding.h"
#include <cassert>
#include <iostream>
using namespace argus::core;
int main() {
    Finding f; f.title="  Exposition de configuration  "; f.asset="example.test"; f.endpoint="/config"; f.sourceModule="web-exposure"; f.severity=Severity::High; f.confidence=Confidence::High; f.verification=Verification::Suspected; f.cvss=8.1;
    auto r=normalizeFinding(f); assert(r.accepted); assert(r.finding.title=="Exposition de configuration"); assert(r.finding.id.rfind("ARG-",0)==0);
    auto again=normalizeFinding(f); assert(again.finding.id==r.finding.id);
    Finding bad; bad.title=""; bad.asset="host"; bad.sourceModule="api"; bad.cvss=12.0;
    auto rejected=normalizeFinding(bad); assert(!rejected.accepted); assert(!rejected.finding.cvss.has_value());
    Finding warn; warn.title="X"; warn.asset="host"; warn.sourceModule="graphql"; warn.cwe="79";
    auto acceptedWithWarning=normalizeFinding(warn); assert(acceptedWithWarning.accepted); assert(!acceptedWithWarning.issues.empty());
    Finding bounded; bounded.title="X"; bounded.asset="host"; bounded.sourceModule="api"; bounded.evidence.resize(105);
    auto capped=normalizeFinding(bounded); assert(capped.accepted); assert(capped.finding.evidence.size()==100);
    assert(std::string(toString(Severity::Critical))=="CRITICAL");
    std::cout << "5 tests passed\n";
}
