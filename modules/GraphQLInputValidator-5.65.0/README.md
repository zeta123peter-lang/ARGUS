# ARGUS Professional 5.65.0 — GraphQL Field Argument & Input Validation

Standalone C++20 module. Performs bounded lexical/static checks for GraphQL input object declarations, field argument counts and duplicate argument names, plus a conservative check for unknown named types in input fields.

## Build and test
```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
```

This is not a complete GraphQL SDL parser or schema validator. It does not execute requests, validate resolver behavior, prove exploitable vulnerabilities, or fully implement type-system coercion/default-value rules. Integrate only with an authorized ARGUS project scope.
