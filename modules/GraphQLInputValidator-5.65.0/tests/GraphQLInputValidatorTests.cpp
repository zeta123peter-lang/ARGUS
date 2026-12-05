#include "argus/api/GraphQLInputValidator.h"
#include <cassert>
#include <iostream>
using argus::api::GraphQLInputValidator;
int main(){
 auto a=GraphQLInputValidator::analyze("input Filter { term: String }\ntype Query { search(filter: Filter): String }"); assert(a.definitions==1&&a.inputFields==1&&a.arguments==1);
 auto b=GraphQLInputValidator::analyze("input Filter { value: MissingType }"); bool unknown=false; for(auto&i:b.issues)unknown|=i.code=="GQL_INPUT_FIELD_UNKNOWN_TYPE"; assert(unknown);
 auto c=GraphQLInputValidator::analyze("type Query { find(id: ID, id: String): String }"); bool dup=false;for(auto&i:c.issues)dup|=i.code=="GQL_ARGUMENT_DUPLICATE";assert(dup);
 auto d=GraphQLInputValidator::analyze(std::string(200,'x'),{100,1000});assert(d.truncated);
 auto e=GraphQLInputValidator::analyze("input Filter { term: String }");assert(e.issues.empty());
 std::cout<<"5 tests passed\n";
}
