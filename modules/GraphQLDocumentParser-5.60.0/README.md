# ARGUS 5.60.0 — GraphQL Document Parser

C++20/Qt6 Core module providing a bounded structural lexer/parser for GraphQL documents. It records operation count, field names/aliases, argument names, source lines, field count and maximum selection depth; it detects malformed selection sets and undefined fragment spreads.

## Build
```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
```

## Scope and limitations
This is a deliberately bounded structural parser, not a full GraphQL specification implementation. It does not validate schema/type compatibility, variable definitions, directive semantics, fragment cycles, persisted-query rules or authorization. It does not send network requests or execute documents. Review before production integration.
