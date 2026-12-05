# Legacy Finding Adapter 5.69.0

A transport-neutral bridge from the old ARGUS Finding record to `argus::core::Finding` (5.67). It deliberately does not depend on Qt, so it can be unit-tested independently. At the Qt boundary, convert each QString to UTF-8 and populate `LegacyFindingRecord`.

Build through the master module tree:

```bash
cmake -S modules -B build-modules -DCMAKE_BUILD_TYPE=Release
cmake --build build-modules --parallel 2
ctest --test-dir build-modules --output-on-failure
```

This is an integration adapter, not yet a replacement for the historical SQLite schema or a claim that all scanners call it.
