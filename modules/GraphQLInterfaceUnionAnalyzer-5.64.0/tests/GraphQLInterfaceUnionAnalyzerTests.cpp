#include "argus/api/GraphQLInterfaceUnionAnalyzer.h"
#include <cassert>
#include <iostream>
#include <string>
using argus::api::GraphQLInterfaceUnionAnalyzer;
static bool has(const auto& r,const std::string& code){for(const auto& i:r.issues)if(i.code==code)return true;return false;}
int main(){ GraphQLInterfaceUnionAnalyzer a;
 {auto r=a.analyze("interface Node { id: ID! labels: [String!]! } type User implements Node { id: ID! labels: [String!]! name: String } union Search = User"); assert(r.interfacesChecked==1&&r.unionsChecked==1&&r.issues.empty());}
 {auto r=a.analyze("interface Node { id: ID! } type User implements Node { name: String }"); assert(has(r,"GQL_INTERFACE_FIELD_MISSING"));}
 {auto r=a.analyze("interface Node { id: ID! } type User implements Node { id: String! }"); assert(has(r,"GQL_INTERFACE_FIELD_TYPE_MISMATCH"));}
 {auto r=a.analyze("type User { id: ID! } union Search = User | Missing"); assert(has(r,"GQL_UNION_MEMBER_NOT_OBJECT"));}
 {auto r=a.analyze("type User { id: ID! } type User { name: String }"); assert(has(r,"GQL_SCHEMA_DUPLICATE_TYPE"));}
 {argus::api::GraphQLSchemaAnalyzerOptions o;o.maxBytes=5;GraphQLInterfaceUnionAnalyzer limited(o);auto r=limited.analyze("type Query { x: String }");assert(r.truncated&&has(r,"GQL_SCHEMA_SIZE_LIMIT"));}
 std::cout<<"6 tests passed\n";
}
