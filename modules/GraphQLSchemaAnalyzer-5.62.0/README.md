# ARGUS Professional 5.62.0 — GraphQL Schema & Type System Analyzer

Standalone C++20 patch intended for integration into the ARGUS Qt6 desktop application. It uses the C++ standard library only, so the analyzer can be embedded without adding a runtime dependency.

## Scope
- Bounded SDL lexical scan with configurable byte, token and nesting limits.
- Inventory of `type`, `interface`, `input`, `enum`, `scalar`, `union` and `directive` definitions (definition count is currently based on recognized named definitions).
- Duplicate named-definition detection.
- Basic reference checks for object/interface implements clauses, field/input-field types and union members.
- Built-in scalar names are recognized.

## Build and test
```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
```

## Important limits
This is a bounded static SDL analyzer, not a complete GraphQL specification parser. It does not fully parse descriptions, extensions, directive arguments, schema roots, recursive type wrappers, input-value defaults, enum values, union grammar, or validate resolver behavior. It does not contact a GraphQL endpoint or prove exploitable vulnerabilities. Review findings before reporting them.
