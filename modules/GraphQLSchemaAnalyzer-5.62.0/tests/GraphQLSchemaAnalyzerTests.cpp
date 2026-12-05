#include "argus/api/GraphQLSchemaAnalyzer.h"
#include <cassert>
#include <iostream>
int main(){
 using argus::api::GraphQLSchemaAnalyzer;
 GraphQLSchemaAnalyzer a;
 auto good=a.analyze("type User { id: ID! name: String } type Query { user: User }");
 assert(good.inputAccepted && good.typeCount==2 && good.issues.empty());
 auto bad=a.analyze("type Query { user: MissingType }");
 bool unknown=false; for(const auto& x:bad.issues) unknown |= x.code=="GQL_SCHEMA_UNKNOWN_TYPE"; assert(unknown);
 auto dup=a.analyze("type User { id: ID } type User { name: String }");
 bool duplicate=false; for(const auto& x:dup.issues) duplicate |= x.code=="GQL_SCHEMA_DUPLICATE_TYPE"; assert(duplicate);
 argus::api::GraphQLSchemaLimits lim; lim.maxBytes=8; GraphQLSchemaAnalyzer small(lim);
 assert(!small.analyze("type Query { x: String }").inputAccepted);
 std::cout << "GraphQL schema analyzer tests passed\n";
}
