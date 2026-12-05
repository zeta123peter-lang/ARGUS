#include "argus/api/GraphQLInterfaceUnionAnalyzer.h"
#include <algorithm>
#include <cctype>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace argus::api { namespace {
struct Token { std::string value; std::size_t line; };
bool nameStart(char c) { return std::isalpha(static_cast<unsigned char>(c)) || c == '_'; }
bool nameChar(char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_'; }
std::vector<Token> lex(const std::string& s, std::size_t limit, bool& truncated) {
    std::vector<Token> out; std::size_t i=0, line=1;
    while (i<s.size()) {
        char c=s[i];
        if (c=='\n') { ++line; ++i; continue; }
        if (std::isspace(static_cast<unsigned char>(c)) || c==',') { ++i; continue; }
        if (c=='#') { while(i<s.size() && s[i]!='\n') ++i; continue; }
        if (c=='"') { ++i; if(i<s.size() && s[i]=='"' && i+1<s.size() && s[i+1]=='"') { i+=2; while(i+2<s.size() && !(s[i]=='"'&&s[i+1]=='"'&&s[i+2]=='"')) { if(s[i]=='\n') ++line; ++i; } i=std::min(s.size(),i+3); } else { while(i<s.size()) { if(s[i]=='\\' && i+1<s.size()) { i+=2; continue; } if(s[i++]=='"') break; } } continue; }
        if (nameStart(c)) { auto b=i++; while(i<s.size() && nameChar(s[i])) ++i; out.push_back({s.substr(b,i-b),line}); }
        else if (c=='.' && i+2<s.size() && s.compare(i,3,"...")==0) { out.push_back({"...",line}); i+=3; }
        else { out.push_back({std::string(1,c),line}); ++i; }
        if(out.size()>limit) { truncated=true; break; }
    }
    return out;
}
struct Field { std::string name; std::string type; std::size_t line; };
struct TypeDef { std::string kind; std::vector<std::string> interfaces; std::vector<Field> fields; std::vector<std::string> members; std::size_t line; };
std::string baseType(std::string t) { t.erase(std::remove_if(t.begin(),t.end(),[](char c){return c=='['||c==']'||c=='!';}),t.end()); return t; }
// Consume exactly one GraphQL type reference (NamedType or nested ListType),
// including its optional non-null marker. Do not absorb the next field name.
bool consumeType(const std::vector<Token>& tokens, std::size_t& i, std::string& out) {
    if (i >= tokens.size()) return false;
    if (tokens[i].value == "[") {
        out += '['; ++i;
        if (!consumeType(tokens, i, out) || i >= tokens.size() || tokens[i].value != "]") return false;
        out += ']'; ++i;
    } else if (!tokens[i].value.empty() && nameStart(tokens[i].value.front())) {
        out += tokens[i].value; ++i;
    } else return false;
    if (i < tokens.size() && tokens[i].value == "!") { out += '!'; ++i; }
    return true;
}
}
GraphQLInterfaceUnionAnalyzer::GraphQLInterfaceUnionAnalyzer(GraphQLSchemaAnalyzerOptions o):options_(o){}
GraphQLSchemaAnalysis GraphQLInterfaceUnionAnalyzer::analyze(const std::string& sdl) const {
    GraphQLSchemaAnalysis r; if(sdl.size()>options_.maxBytes) { r.truncated=true; r.issues.push_back({"GQL_SCHEMA_SIZE_LIMIT","SDL exceeds configured byte limit",0}); return r; }
    auto t=lex(sdl,options_.maxTokens,r.truncated); if(r.truncated) r.issues.push_back({"GQL_SCHEMA_TOKEN_LIMIT","SDL exceeds configured token limit",0});
    std::unordered_map<std::string,TypeDef> defs;
    for(std::size_t i=0;i<t.size();) {
        if(t[i].value!="type" && t[i].value!="interface" && t[i].value!="union") { ++i; continue; }
        const auto kind=t[i].value; const auto line=t[i].line; if(i+1>=t.size()) break; const auto name=t[i+1].value; i+=2;
        TypeDef d; d.kind=kind; d.line=line;
        if(kind=="union") { if(i<t.size()&&t[i].value=="=") ++i; while(i<t.size() && t[i].value!="type"&&t[i].value!="interface"&&t[i].value!="union"&&t[i].value!="scalar"&&t[i].value!="enum"&&t[i].value!="input"&&t[i].value!="directive"&&t[i].value!="schema") { if(t[i].value!="|") d.members.push_back(t[i].value); ++i; } }
        else {
            if(i<t.size()&&t[i].value=="implements") { ++i; if(i<t.size()&&t[i].value=="&") ++i; while(i<t.size()&&t[i].value!="{") { if(t[i].value!="&") d.interfaces.push_back(t[i].value); ++i; } }
            if(i<t.size()&&t[i].value=="{") { ++i; while(i<t.size()&&t[i].value!="}") {
                if(i+1<t.size() && nameStart(t[i].value.empty()? '\0':t[i].value[0])) {
                    std::string field=t[i].value; auto fl=t[i].line; ++i;
                    int par=0; while(i<t.size()) { if(t[i].value=="(") ++par; if(t[i].value==")") --par; if(par==0 && (t[i].value==":"||t[i].value=="}")) break; ++i; }
                    if(i<t.size()&&t[i].value==":") { ++i; std::string ty; if (consumeType(t, i, ty)) d.fields.push_back({field,baseType(ty),fl}); }
                } else ++i;
            } if(i<t.size()) ++i; }
        }
        if(!defs.emplace(name,std::move(d)).second) r.issues.push_back({"GQL_SCHEMA_DUPLICATE_TYPE","Duplicate type definition: "+name,line});
    }
    for(const auto& [name,d]:defs) {
        if(d.kind=="interface") ++r.interfacesChecked;
        if(d.kind=="union") ++r.unionsChecked;
        if(d.kind=="union") { for(const auto& m:d.members) { auto it=defs.find(m); if(it==defs.end()||it->second.kind!="type") r.issues.push_back({"GQL_UNION_MEMBER_NOT_OBJECT","Union "+name+" member is not a defined object type: "+m,d.line}); } }
        if(d.kind=="interface") {
            for(const auto& parent:d.interfaces) { auto it=defs.find(parent); if(it==defs.end()||it->second.kind!="interface") r.issues.push_back({"GQL_INTERFACE_PARENT_INVALID","Interface "+name+" implements unknown/non-interface type: "+parent,d.line}); }
        }
        if(d.kind=="type") for(const auto& iname:d.interfaces) {
            auto it=defs.find(iname); if(it==defs.end()||it->second.kind!="interface") { r.issues.push_back({"GQL_INTERFACE_UNKNOWN","Type "+name+" implements unknown/non-interface: "+iname,d.line}); continue; }
            for(const auto& required:it->second.fields) {
                auto actual=std::find_if(d.fields.begin(),d.fields.end(),[&](const Field& f){return f.name==required.name;});
                if(actual==d.fields.end()) r.issues.push_back({"GQL_INTERFACE_FIELD_MISSING","Type "+name+" lacks interface field "+required.name,d.line});
                else if(actual->type!=required.type) r.issues.push_back({"GQL_INTERFACE_FIELD_TYPE_MISMATCH","Type "+name+" field "+required.name+" has incompatible return type",actual->line});
            }
        }
    }
    return r;
}
}
