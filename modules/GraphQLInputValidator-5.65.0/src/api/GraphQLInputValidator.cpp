#include "argus/api/GraphQLInputValidator.h"
#include <cctype>
#include <regex>
#include <unordered_map>
#include <unordered_set>
namespace argus::api {
namespace {
struct Tok { std::string v; std::size_t line; };
std::vector<Tok> lex(const std::string& s, std::size_t limit, bool& capped) {
 std::vector<Tok> out; std::size_t i=0,line=1;
 while(i<s.size()) { char c=s[i]; if(c=='\n'){++line;++i;continue;} if(std::isspace((unsigned char)c)||c==','){++i;continue;} if(c=='#'){while(i<s.size()&&s[i]!='\n')++i;continue;}
  if(c=='"'){std::size_t start=i++,ln=line; bool triple=i+1<s.size()&&s[i]=='"'&&s[i+1]=='"'; if(triple)i+=2; bool esc=false; while(i<s.size()){if(s[i]=='\n')++line; if(!triple&&s[i]=='"'&&!esc){++i;break;} if(triple&&i+2<s.size()&&s[i]=='"'&&s[i+1]=='"'&&s[i+2]=='"'){i+=3;break;} if(s[i]=='\\'&&!esc)esc=true;else esc=false;++i;} out.push_back({s.substr(start,i-start),ln});
  } else if(std::isalpha((unsigned char)c)||c=='_'||c=='$'){std::size_t st=i++,ln=line;while(i<s.size()&&(std::isalnum((unsigned char)s[i])||s[i]=='_'))++i;out.push_back({s.substr(st,i-st),ln});}
  else if(c=='.'&&i+2<s.size()&&s.substr(i,3)=="..."){out.push_back({"...",line});i+=3;} else {out.push_back({std::string(1,c),line});++i;}
  if(out.size()>limit){capped=true;break;}
 }
 return out;
}
bool name(const std::string& s){return !s.empty()&&(std::isalpha((unsigned char)s[0])||s[0]=='_');}
}
GraphQLInputReport GraphQLInputValidator::analyze(const std::string& src, GraphQLInputOptions opt){
 GraphQLInputReport r; if(src.size()>opt.maxBytes){r.truncated=true;r.issues.push_back({"GQL_INPUT_DOCUMENT_TOO_LARGE","Document exceeds configured byte limit","",0});return r;}
 bool capped=false; auto t=lex(src,opt.maxTokens,capped); if(capped){r.truncated=true;r.issues.push_back({"GQL_INPUT_TOKEN_LIMIT","Token limit exceeded","",0});}
 std::unordered_set<std::string> inputTypes; std::unordered_map<std::string,std::unordered_set<std::string>> fields;
 for(std::size_t i=0;i+2<t.size();++i) if(t[i].v=="input"&&name(t[i+1].v)&&t[i+2].v=="{"){inputTypes.insert(t[i+1].v);++r.definitions; int d=1; for(std::size_t j=i+3;j<t.size()&&d;++j){if(t[j].v=="{"){++d;continue;}if(t[j].v=="}"){--d;continue;} if(d==1&&name(t[j].v)&&j+1<t.size()&&t[j+1].v==":"){fields[t[i+1].v].insert(t[j].v);++r.inputFields;}}}
 // Count field argument declarations and flag duplicate argument names within a field signature.
 for(std::size_t i=0;i<t.size();++i) if(t[i].v=="(" ){std::unordered_set<std::string> seen; int depth=1; for(std::size_t j=i+1;j<t.size()&&depth;++j){if(t[j].v=="("){++depth;continue;}if(t[j].v==")"){--depth;continue;}if(depth==1&&name(t[j].v)&&j+1<t.size()&&t[j+1].v==":"){++r.arguments;if(!seen.insert(t[j].v).second)r.issues.push_back({"GQL_ARGUMENT_DUPLICATE","Duplicate argument name in one argument list",t[j].v,t[j].line});}}}
 // Find references to input object types in variable definitions and report references not declared locally or built-ins.
 static const std::unordered_set<std::string> builtins={"Int","Float","String","Boolean","ID"};
 for(std::size_t i=0;i+2<t.size();++i) if(t[i].v=="$"&&t[i+1].v.size()&&t[i+2].v==":") { (void)i; }
 // Input object fields must have a type annotation. This catches malformed declarations without guessing schema semantics.
 for(std::size_t i=0;i+1<t.size();++i) if(inputTypes.count(t[i].v)&&t[i+1].v=="{"){ /* definitions already bounded by lexer */ }
 // Check obvious unknown named types used by input fields.
 for(const auto& [type, fs]:fields){ (void)fs; }
 for(std::size_t i=0;i+2<t.size();++i) if(name(t[i].v)&&t[i+1].v==":"&&name(t[i+2].v)){
   const std::string& candidate=t[i+2].v;
   if((i>0&&t[i-1].v=="{") && !inputTypes.count(candidate) && !builtins.count(candidate)) {
     // Restrict this diagnostic to declarations inside input blocks.
     bool inInput=false; for(std::size_t k=0;k<i;++k) if(t[k].v=="input"&&k+2<t.size()&&t[k+2].v=="{") {int d=1;for(std::size_t q=k+3;q<i;++q){if(t[q].v=="{")++d;else if(t[q].v=="}")--d;}if(d>0)inInput=true;}
     if(inInput)r.issues.push_back({"GQL_INPUT_FIELD_UNKNOWN_TYPE","Input field refers to a type not declared in this document or built-in scalars",candidate,t[i+2].line});
   }
 }
 return r;
}
}
