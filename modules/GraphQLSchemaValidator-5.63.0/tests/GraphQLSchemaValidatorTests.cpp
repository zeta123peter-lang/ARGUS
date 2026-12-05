#include "argus/api/GraphQLSchemaValidator.h"
#include <cassert>
#include <iostream>
using namespace argus::api;
static bool has(const SchemaValidationResult& r,const std::string& code){for(const auto& d:r.diagnostics)if(d.code==code)return true;return false;}
int main(){
 GraphQLSchemaValidator v;
 auto good=v.validate("type Query { user: User } type User { id: ID! }");
 assert(good.inputAccepted && !has(good,"GQL_SCHEMA_UNKNOWN_TYPE"));
 auto unknown=v.validate("type Query { user: Missing } ");
 assert(has(unknown,"GQL_SCHEMA_UNKNOWN_TYPE"));
 auto duplicate=v.validate("type Query { a: String } type Query { b: Int }");
 assert(has(duplicate,"GQL_SCHEMA_DUPLICATE_TYPE"));
 auto badRoot=v.validate("schema { query: Missing } type Query { x: String }");
 assert(has(badRoot,"GQL_SCHEMA_UNKNOWN_ROOT"));
 SchemaValidatorLimits lim; lim.maxBytes=8; GraphQLSchemaValidator small(lim);
 assert(!small.validate("type Query { x: String }").inputAccepted);
 auto mismatch=v.validate("type Query { x: String ]");
 assert(has(mismatch,"GQL_SCHEMA_DELIMITER_MISMATCH")||has(mismatch,"GQL_SCHEMA_UNCLOSED_DELIMITER"));
 std::cout<<"6 GraphQL schema validator tests passed\n";
}
