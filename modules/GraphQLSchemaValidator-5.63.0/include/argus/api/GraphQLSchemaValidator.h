#pragma once
#include <cstddef>
#include <string>
#include <vector>

namespace argus::api {
struct SchemaDiagnostic {
    std::string code;
    std::string message;
    std::size_t line{1};
};
struct SchemaValidationResult {
    bool inputAccepted{true};
    std::vector<SchemaDiagnostic> diagnostics;
    std::size_t definitions{0};
    std::size_t typeReferences{0};
};
struct SchemaValidatorLimits {
    std::size_t maxBytes{1024 * 1024};
    std::size_t maxTokens{100000};
    std::size_t maxNesting{128};
};
class GraphQLSchemaValidator {
public:
    explicit GraphQLSchemaValidator(SchemaValidatorLimits limits = {});
    SchemaValidationResult validate(const std::string& sdl) const;
private:
    SchemaValidatorLimits limits_;
};
}
