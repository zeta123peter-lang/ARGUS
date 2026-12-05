#include "argus/api/GraphQLDocumentParser.h"
#include <QCoreApplication>
#include <cassert>
using argus::api::GraphQLDocumentParser;
int main(int argc,char**argv){QCoreApplication app(argc,argv);
 auto a=GraphQLDocumentParser::analyze("query Q { user(id: 1) { id profile { email } } }");assert(a.valid&&a.maxDepth==3&&a.fieldCount==4);
 auto b=GraphQLDocumentParser::analyze("query { ...Missing }");assert(!b.valid);
 auto c=GraphQLDocumentParser::analyze("query { user { id }");assert(!c.valid);
 auto d=GraphQLDocumentParser::analyze("query { user { id } }");assert(d.valid);
 auto e=GraphQLDocumentParser::analyze("query { user { id } }",2,10);assert(!e.valid);
}
