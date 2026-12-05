# ARGUS 5.61.0 — GraphQL Fragment, Directive & Variable Analyzer

C++20 / Qt6 isolated patch for static semantic checks on GraphQL documents.

## Checks
- fragment definitions, undefined spreads and conservative fragment-cycle detection;
- basic variable definition/use checks;
- conditional directives `@skip` and `@include`;
- informational review of custom directives;
- 1 MiB input ceiling.

## Build
```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
```

## Limits
This is a lightweight lexical/semantic analyzer, not a complete GraphQL parser or schema validator. Variable-definition recognition is intentionally conservative and may produce false positives/negatives. It does not execute queries, inspect runtime authorization, or prove exploitability. Integrate with a standards-compliant parser and schema before production use.
