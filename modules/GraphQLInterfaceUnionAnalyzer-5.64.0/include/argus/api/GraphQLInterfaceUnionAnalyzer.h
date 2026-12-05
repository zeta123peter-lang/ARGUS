#pragma once
#include <cstddef>
#include <string>
#include <vector>

namespace argus::api {
struct GraphQLSchemaIssue {
    std::string code;
    std::string message;
    std::size_t line{0};
};
struct GraphQLSchemaAnalysis {
    std::vector<GraphQLSchemaIssue> issues;
    std::size_t interfacesChecked{0};
    std::size_t unionsChecked{0};
    bool truncated{false};
};
struct GraphQLSchemaAnalyzerOptions {
    std::size_t maxBytes{1024 * 1024};
    std::size_t maxTokens{100000};
};
class GraphQLInterfaceUnionAnalyzer {
public:
    explicit GraphQLInterfaceUnionAnalyzer(GraphQLSchemaAnalyzerOptions options = {});
    GraphQLSchemaAnalysis analyze(const std::string& sdl) const;
private:
    GraphQLSchemaAnalyzerOptions options_;
};
}
