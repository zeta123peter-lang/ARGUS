#pragma once
#include <cstddef>
#include <string>
#include <vector>
namespace argus::api {
struct GraphQLIssue { std::string code, message, subject; std::size_t line{0}; };
struct GraphQLInputOptions { std::size_t maxBytes{1024*1024}; std::size_t maxTokens{100000}; };
struct GraphQLInputReport { std::vector<GraphQLIssue> issues; std::size_t definitions{0}, arguments{0}, inputFields{0}; bool truncated{false}; };
class GraphQLInputValidator {
public:
 static GraphQLInputReport analyze(const std::string& s, GraphQLInputOptions o = {});
};
}
