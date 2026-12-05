# ARGUS Professional 5.64.0 — GraphQL Interface & Union Consistency Analyzer

Standalone C++20 module for static SDL checks around interface implementation and union membership.

## Build and test

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
```

## Checks
- Object type implements an existing interface.
- Required interface fields are present and have matching base return type.
- Interface inheritance references known interfaces.
- Union members resolve to defined object types.
- Duplicate type definitions and configured input limits.

This is a bounded, lightweight SDL analyzer, not a complete GraphQL specification validator. It currently does not validate argument covariance, interface transitive closure, directive semantics, schema extensions, or full grammar. Review findings before treating them as defects. No network requests are made.
