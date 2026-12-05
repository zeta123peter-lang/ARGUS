#include "argus/api/GraphQLDocumentParser.h"
#include <QRegularExpression>
#include <QSet>

namespace argus::api {
namespace {
enum class Kind { Name, Punct, String, Number, End };
struct Token { Kind kind; QString value; int line; };
class Lexer {
public:
    explicit Lexer(const QString &s): s_(s) {}
    QVector<Token> run(int limit, QString &error) {
        QVector<Token> out;
        while (i_ < s_.size()) {
            const QChar c=s_[i_];
            if (c.isSpace() || c==',') { if(c=='\n') ++line_; ++i_; continue; }
            if (c=='#') { while(i_<s_.size() && s_[i_]!='\n') ++i_; continue; }
            if (c=='"') {
                const int ln=line_; ++i_; QString v; bool closed=false;
                while(i_<s_.size()) { QChar x=s_[i_++]; if(x=='\n') ++line_; if(x=='\\' && i_<s_.size()){v+=x;v+=s_[i_++];continue;} if(x=='"'){closed=true;break;} v+=x; }
                if(!closed){error="Unterminated string literal";return {};}
                out.push_back({Kind::String,v,ln});
            } else if (c.isLetter() || c=='_') {
                const int st=i_++, ln=line_; while(i_<s_.size() && (s_[i_].isLetterOrNumber()||s_[i_]=='_')) ++i_;
                out.push_back({Kind::Name,s_.mid(st,i_-st),ln});
            } else if (c.isDigit() || c=='-') {
                const int st=i_++, ln=line_; while(i_<s_.size() && (s_[i_].isDigit()||s_[i_]=='.'||s_[i_]=='e'||s_[i_]=='E'||s_[i_]=='+'||s_[i_]=='-')) ++i_;
                out.push_back({Kind::Number,s_.mid(st,i_-st),ln});
            } else {
                const int ln=line_; QString p(c); ++i_;
                if(c=='.' && i_+1<s_.size() && s_[i_]=='.' && s_[i_+1]=='.'){p="...";i_+=2;}
                if(QStringLiteral("{}()[]:!$=@|&").contains(c) || p=="...") out.push_back({Kind::Punct,p,ln});
                else {error="Unsupported character at line "+QString::number(ln);return {};}
            }
            if(out.size()>limit){error="Token limit exceeded";return {};}
        }
        out.push_back({Kind::End,{},line_}); return out;
    }
private: const QString &s_; qsizetype i_=0; int line_=1;
};
class Parser {
public:
    Parser(QVector<Token> t,int maxN):t_(std::move(t)),maxN_(maxN){}
    GraphQLAnalysis parse(){
        while(!isEnd()){
            if(peekName("fragment")){parseFragmentDefinition(); if(!err_.isEmpty())break;}
            else if(peekName("query")||peekName("mutation")||peekName("subscription")||peekPunct("{")){++a_.operationCount; parseOperation(); if(!err_.isEmpty())break;}
            else {fail("Expected operation or fragment definition");break;}
        }
        if(err_.isEmpty() && a_.operationCount==0) fail("Document contains no operation");
        if(err_.isEmpty()) for(const auto &f:usedFragments_) if(!fragments_.contains(f)) {fail("Undefined fragment: "+f);break;}
        if(err_.isEmpty()) a_.valid=true; else a_.error=err_;
        a_.fragmentsUsed=usedFragments_.values(); a_.fragmentsUsed.sort(); return a_;
    }
private:
    bool isEnd()const{return at_>=t_.size()||t_[at_].kind==Kind::End;}
    const Token& cur()const{return t_[qMin(at_,t_.size()-1)];}
    bool peekName(const QString&v)const{return !isEnd()&&cur().kind==Kind::Name&&cur().value==v;}
    bool peekPunct(const QString&v)const{return !isEnd()&&cur().kind==Kind::Punct&&cur().value==v;}
    bool takeName(QString *v=nullptr){if(!isEnd()&&cur().kind==Kind::Name){if(v)*v=cur().value;++at_;return true;}return false;}
    bool takePunct(const QString&v){if(peekPunct(v)){++at_;return true;}return false;}
    void fail(const QString&s){if(err_.isEmpty())err_=s+" (line "+QString::number(cur().line)+")";}
    void skipBalanced(const QString&open,const QString&close){if(!takePunct(open))return;int d=1;while(!isEnd()&&d){if(peekPunct(open))++d;else if(peekPunct(close))--d;++at_;}if(d)fail("Unclosed "+open);}
    void skipValue(){if(takePunct("$")){QString n;if(!takeName(&n))fail("Expected variable name");return;} if(peekPunct("{")||peekPunct("[")){QString o=cur().value;skipBalanced(o,o=="{"?"}":"]");return;} if(!isEnd())++at_;}
    void skipDirectives(){while(takePunct("@")){QString n;if(!takeName(&n)){fail("Expected directive name");return;}if(peekPunct("("))skipBalanced("(",")");}}
    void skipArguments(QStringList *names=nullptr){if(!takePunct("("))return;int guard=0;while(!isEnd()&&!peekPunct(")")&&guard++<10000){QString n;if(!takeName(&n)){fail("Expected argument name");return;}if(names)names->push_back(n);if(!takePunct(":")){fail("Expected ':' after argument");return;}skipValue();}if(!takePunct(")"))fail("Unclosed argument list");}
    void parseOperation(){
        if(!peekPunct("{")){++at_; QString opName;if(!isEnd()&&cur().kind==Kind::Name)++at_; if(peekPunct("("))skipBalanced("(",")");skipDirectives();}
        parseSelectionSet(1);
    }
    void parseFragmentDefinition(){++at_;QString n;if(!takeName(&n)){fail("Expected fragment name");return;}fragments_.insert(n);if(!peekName("on")){fail("Expected 'on' in fragment");return;}++at_;QString type;if(!takeName(&type)){fail("Expected fragment type");return;}skipDirectives();parseSelectionSet(1);}
    void parseSelectionSet(int depth){
        if(depth>maxN_){fail("Maximum nesting exceeded");return;} if(!takePunct("{")){fail("Expected selection set");return;}
        while(!isEnd()&&!peekPunct("}")){
            if(takePunct("...")){if(peekName("on")){++at_;QString type;if(!takeName(&type)){fail("Expected inline fragment type");return;}skipDirectives();parseSelectionSet(depth+1);}else{QString f;if(!takeName(&f)){fail("Expected fragment spread");return;}usedFragments_.insert(f);skipDirectives();} }
            else parseField(depth);
            if(!err_.isEmpty())return;
        }
        if(!takePunct("}"))fail("Unclosed selection set");
    }
    void parseField(int depth){
        QString first;if(!takeName(&first)){fail("Expected field name");return;} QString name=first,alias;
        if(takePunct(":")){alias=first;if(!takeName(&name)){fail("Expected field after alias");return;}}
        GraphQLField f;f.name=name;f.alias=alias;f.depth=depth;f.line=t_[at_-1].line;
        if(peekPunct("("))skipArguments(&f.arguments);skipDirectives();
        a_.fields.push_back(f);++a_.fieldCount;a_.maxDepth=qMax(a_.maxDepth,depth);
        if(peekPunct("{"))parseSelectionSet(depth+1);
    }
    QVector<Token> t_;int at_=0,maxN_;GraphQLAnalysis a_;QString err_;QSet<QString> fragments_,usedFragments_;
};
}
GraphQLAnalysis GraphQLDocumentParser::analyze(const QString &document,int maxTokens,int maxNesting){
    GraphQLAnalysis bad;if(document.trimmed().isEmpty()){bad.error="Document is empty";return bad;}if(maxTokens<1||maxNesting<1){bad.error="Parser limits must be positive";return bad;}
    QString error;Lexer lexer(document);auto tokens=lexer.run(maxTokens,error);if(!error.isEmpty()){bad.error=error;return bad;}Parser parser(std::move(tokens),maxNesting);return parser.parse();
}
}
