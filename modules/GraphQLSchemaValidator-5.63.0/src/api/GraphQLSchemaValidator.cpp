#include "argus/api/GraphQLSchemaValidator.h"
#include <algorithm>
#include <cctype>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace argus::api {
namespace {
struct Token { std::string value; std::size_t line; bool name; };
std::vector<Token> lex(const std::string& s, std::size_t cap, bool& ok) {
    std::vector<Token> out; std::size_t i=0, line=1; ok=true;
    while (i<s.size()) {
        unsigned char c=static_cast<unsigned char>(s[i]);
        if (c=='\n') { ++line; ++i; continue; }
        if (std::isspace(c)) { ++i; continue; }
        if (s[i]=='#') { while(i<s.size() && s[i]!='\n') ++i; continue; }
        if (s[i]=='"') {
            const auto start=i++; bool closed=false;
            while(i<s.size()) { if(s[i]=='\\' && i+1<s.size()){i+=2;continue;} if(s[i]=='"'){++i;closed=true;break;} if(s[i]=='\n')++line; ++i; }
            if(!closed){ok=false;return out;} out.push_back({s.substr(start,i-start),line,false});
        } else if (std::isalpha(c) || s[i]=='_') {
            auto start=i++; while(i<s.size()) { unsigned char d=static_cast<unsigned char>(s[i]); if(!std::isalnum(d)&&s[i]!='_')break; ++i; }
            out.push_back({s.substr(start,i-start),line,true});
        } else { out.push_back({s.substr(i,1),line,false}); ++i; }
        if(out.size()>cap){ok=false;return out;}
    }
    return out;
}
bool isBuiltin(const std::string& n) { static const std::unordered_set<std::string> b={"Int","Float","String","Boolean","ID"}; return b.count(n)!=0; }
}
GraphQLSchemaValidator::GraphQLSchemaValidator(SchemaValidatorLimits limits):limits_(limits){}
SchemaValidationResult GraphQLSchemaValidator::validate(const std::string& sdl) const {
    SchemaValidationResult r;
    auto add=[&](std::string c,std::string m,std::size_t l){r.diagnostics.push_back({std::move(c),std::move(m),l});};
    if(sdl.size()>limits_.maxBytes){r.inputAccepted=false;add("GQL_SCHEMA_SIZE_LIMIT","SDL exceeds configured byte limit",1);return r;}
    bool lexOk=false; auto t=lex(sdl,limits_.maxTokens,lexOk);
    if(!lexOk){r.inputAccepted=false;add("GQL_SCHEMA_LEX_OR_TOKEN_LIMIT","Unterminated string or token limit exceeded",1);return r;}
    std::unordered_map<std::string,std::size_t> defs;
    const std::unordered_set<std::string> defKinds={"type","interface","input","enum","scalar","union"};
    for(std::size_t i=0;i+1<t.size();++i) {
        if(defKinds.count(t[i].value) && t[i+1].name) {
            auto [it,inserted]=defs.emplace(t[i+1].value,t[i+1].line);
            if(!inserted)add("GQL_SCHEMA_DUPLICATE_TYPE","Duplicate type definition: "+t[i+1].value,t[i+1].line);
            else ++r.definitions;
        }
    }
    // Structural delimiter balance with a hard nesting bound.
    std::vector<std::pair<std::string,std::size_t>> stack;
    for(const auto& x:t) {
        if(x.value=="{"||x.value=="("||x.value=="[") {
            stack.emplace_back(x.value,x.line);
            if(stack.size()>limits_.maxNesting){r.inputAccepted=false;add("GQL_SCHEMA_NESTING_LIMIT","SDL nesting limit exceeded",x.line);return r;}
        } else if(x.value=="}"||x.value==")"||x.value=="]") {
            const std::string expected=x.value=="}"?"{":(x.value==")"?"(":"[");
            if(stack.empty()||stack.back().first!=expected)add("GQL_SCHEMA_DELIMITER_MISMATCH","Mismatched closing delimiter",x.line);
            else stack.pop_back();
        }
    }
    for(const auto& open:stack)add("GQL_SCHEMA_UNCLOSED_DELIMITER","Unclosed delimiter",open.second);
    // Check named type references after ':' and '|' and 'implements'. This is deliberately conservative.
    for(std::size_t i=0;i+1<t.size();++i) {
        const bool refContext=t[i].value==":"||t[i].value=="|"||t[i].value=="implements";
        if(!refContext)continue;
        std::size_t j=i+1; while(j<t.size()&&(t[j].value=="["||t[j].value=="&"))++j;
        if(j<t.size()&&t[j].name) {
            const auto& name=t[j].value;
            if(!isBuiltin(name) && defs.find(name)==defs.end())add("GQL_SCHEMA_UNKNOWN_TYPE","Unknown referenced type: "+name,t[j].line);
            ++r.typeReferences;
        }
    }
    // Root operation declarations must reference an object type.
    for(std::size_t i=0;i+4<t.size();++i) {
        if(t[i].value=="schema"&&t[i+1].value=="{") {
            std::size_t j=i+2;
            while(j+2<t.size()&&t[j].value!="}") {
                if((t[j].value=="query"||t[j].value=="mutation"||t[j].value=="subscription")&&t[j+1].value==":"&&t[j+2].name) {
                    auto found=defs.find(t[j+2].value);
                    if(found==defs.end())add("GQL_SCHEMA_UNKNOWN_ROOT","Unknown root type: "+t[j+2].value,t[j+2].line);
                    else {
                        bool object=false;
                        for(std::size_t k=0;k+2<t.size();++k)if(t[k].value=="type"&&t[k+1].value==t[j+2].value)object=true;
                        if(!object)add("GQL_SCHEMA_ROOT_NOT_OBJECT","Operation root must be an object type: "+t[j+2].value,t[j+2].line);
                    }
                }
                ++j;
            }
        }
    }
    return r;
}
}
