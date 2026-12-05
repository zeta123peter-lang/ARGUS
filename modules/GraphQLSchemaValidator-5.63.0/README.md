# ARGUS Professional 5.63.0 — GraphQL Schema Validation

Standalone C++20 patch for bounded, static GraphQL SDL checks.

## Checks
- Duplicate named type definitions.
- Unknown named type references in common SDL positions (`:`, `|`, `implements`).
- Basic delimiter balance and nesting/token/byte limits.
- `schema` root references and object-root requirement.

## Build and test
```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
```

## Scope and limitations
This is a conservative lexical validator, not a complete GraphQL SDL parser or schema validator. It does not fully validate field/input-field grammar, arguments, directives, defaults, extensions, interface implementation compatibility, union membership rules, or executable operations. A clean result is not proof of a valid schema. No network requests are performed. Run only against schemas in an authorized audit scope.
