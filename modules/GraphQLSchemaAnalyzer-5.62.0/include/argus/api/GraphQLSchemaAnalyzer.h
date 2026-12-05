#pragma once
#include <cstddef>
#include <string>
#include <vector>

namespace argus::api {
struct GraphQLSchemaIssue {
    std::string code;
    std::string message;
    std::size_t line{1};
};
struct GraphQLSchemaReport {
    bool inputAccepted{true};
    std::size_t typeCount{0};
    std::size_t fieldCount{0};
    std::vector<GraphQLSchemaIssue> issues;
};
struct GraphQLSchemaLimits {
    std::size_t maxBytes{1024 * 1024};
    std::size_t maxTokens{100000};
    std::size_t maxNesting{128};
};
class GraphQLSchemaAnalyzer {
public:
    explicit GraphQLSchemaAnalyzer(GraphQLSchemaLimits limits = {});
    GraphQLSchemaReport analyze(const std::string& sdl) const;
private:
    GraphQLSchemaLimits limits_;
};
}
