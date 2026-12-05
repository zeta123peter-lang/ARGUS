#include "argus/api/GraphQLSchemaAnalyzer.h"
#include <algorithm>
#include <cctype>
#include <unordered_map>
#include <unordered_set>

namespace argus::api { namespace {
struct Tok { std::string s; std::size_t line; };
bool nameStart(char c){ return std::isalpha(static_cast<unsigned char>(c)) || c=='_'; }
bool nameChar(char c){ return nameStart(c) || std::isdigit(static_cast<unsigned char>(c)); }
std::vector<Tok> lex(const std::string& in, std::size_t cap, bool& ok) {
 std::vector<Tok> out; std::size_t i=0,line=1;
 while(i<in.size()) {
  char c=in[i]; if(c=='\n'){++line;++i;continue;} if(std::isspace(static_cast<unsigned char>(c))||c==','){++i;continue;}
  if(c=='#'){while(i<in.size()&&in[i]!='\n')++i;continue;}
  if(c=='"'){std::size_t start=i++; bool esc=false; while(i<in.size()){char q=in[i++];if(q=='\n')++line;if(esc){esc=false;continue;}if(q=='\\'){esc=true;continue;}if(q=='"')break;} if(i>in.size()||in[i-1]!='"'){ok=false;return out;} out.push_back({"<STRING>",line});(void)start;}
  else if(nameStart(c)){std::size_t b=i++;while(i<in.size()&&nameChar(in[i]))++i;out.push_back({in.substr(b,i-b),line});}
  else if(std::string("!$():=@[]{}|&").find(c)!=std::string::npos){out.push_back({std::string(1,c),line});++i;}
  else if(c=='.'&&i+2<in.size()&&in.compare(i,3,"...")==0){out.push_back({"...",line});i+=3;}
  else {++i;}
  if(out.size()>cap){ok=false;return out;}
 }
 return out;
}
struct Def { std::string name, kind; std::size_t line; std::vector<std::pair<std::string,std::size_t>> refs; };
}
GraphQLSchemaAnalyzer::GraphQLSchemaAnalyzer(GraphQLSchemaLimits l):limits_(l){}
GraphQLSchemaReport GraphQLSchemaAnalyzer::analyze(const std::string& sdl) const {
 GraphQLSchemaReport r; auto issue=[&](std::string c,std::string m,std::size_t l){r.issues.push_back({std::move(c),std::move(m),l});};
 if(sdl.size()>limits_.maxBytes){r.inputAccepted=false;issue("GQL_SCHEMA_SIZE_LIMIT","SDL exceeds configured byte limit",1);return r;}
 bool lexOk=true; auto t=lex(sdl,limits_.maxTokens,lexOk); if(!lexOk){r.inputAccepted=false;issue("GQL_SCHEMA_LEX_LIMIT_OR_STRING","Token limit exceeded or unterminated string",1);return r;}
 std::unordered_map<std::string,Def> defs; const std::unordered_set<std::string> builtins={"String","Int","Float","Boolean","ID"};
 std::size_t i=0; int depth=0;
 auto addRef=[&](Def& d,const std::string& n,std::size_t ln){if(!n.empty()&&n!="<STRING>")d.refs.push_back({n,ln});};
 while(i<t.size()){
  if(t[i].s=="{"){if(++depth>static_cast<int>(limits_.maxNesting)){r.inputAccepted=false;issue("GQL_SCHEMA_NESTING_LIMIT","Schema nesting limit exceeded",t[i].line);return r;}++i;continue;}
  if(t[i].s=="}"){depth=std::max(0,depth-1);++i;continue;}
  std::string kind=t[i].s;
  if(kind!="type"&&kind!="interface"&&kind!="input"&&kind!="enum"&&kind!="scalar"&&kind!="union"&&kind!="directive"){++i;continue;}
  std::size_t defLine=t[i].line;++i; if(i>=t.size()||t[i].s=="<STRING>"){issue("GQL_SCHEMA_NAME_MISSING","Definition name is missing",defLine);continue;}
  std::string name=t[i++].s; Def d{name,kind,defLine,{}};
  if(kind=="type"||kind=="interface"){
   while(i<t.size()&&t[i].s!="{"){if(t[i].s=="implements"){++i;while(i<t.size()&&t[i].s!="{"&&t[i].s!="="){if(t[i].s!="&")addRef(d,t[i].s,t[i].line);++i;}}else ++i;}
   if(i<t.size()&&t[i].s=="{"){++i;int local=1;while(i<t.size()&&local){if(t[i].s=="{"){++local;++i;continue;}if(t[i].s=="}"){--local;++i;continue;}if(local==1&&nameStart(t[i].s.empty()?0:t[i].s[0])){
      std::string field=t[i++].s;++r.fieldCount;
      while(i<t.size()&&t[i].s!="}"&&t[i].s!="{"){if(t[i].s==":"){++i;while(i<t.size()&&(t[i].s=="["||t[i].s=="!") )++i;if(i<t.size()){addRef(d,t[i].s,t[i].line);++i;}break;}++i;}
     }else ++i;}}
  } else if(kind=="input"){
   while(i<t.size()&&t[i].s!="{")++i;if(i<t.size()){++i;while(i<t.size()&&t[i].s!="}"){if(t[i].s==":"){++i;while(i<t.size()&&(t[i].s=="["||t[i].s=="!"))++i;if(i<t.size())addRef(d,t[i].s,t[i].line);}++i;}if(i<t.size())++i;}
  } else if(kind=="union"){
   while(i<t.size()&&t[i].s!="="&&t[i].s!="\n")++i;if(i<t.size()&&t[i].s=="="){++i;while(i<t.size()&&(t[i].s=="|"||nameStart(t[i].s.empty()?0:t[i].s[0]))){if(t[i].s!="|")addRef(d,t[i].s,t[i].line);++i;}}
  }
  if(defs.count(name))issue("GQL_SCHEMA_DUPLICATE_TYPE","Duplicate definition: "+name,defLine);else defs.emplace(name,std::move(d));
 }
 r.typeCount=defs.size();
 for(const auto& [name,d]:defs)for(const auto& [ref,ln]:d.refs){if(!builtins.count(ref)&&!defs.count(ref))issue("GQL_SCHEMA_UNKNOWN_TYPE","Unknown type or interface reference '"+ref+"' in "+name,ln);}
 return r;
}
}
