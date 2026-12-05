# ARGUS Unified Finding Repository 5.70.0

SQLite persistence adapter for the normalized `argus::core::Finding` contract (5.67), with legacy payload conversion available through 5.69.

## Capabilities
- Isolated SQLite schema (`unified_findings`, evidence and references) that does not collide with the historical Qt `findings` table.
- Foreign keys and cascade deletion; WAL mode and a 5-second busy timeout.
- Prepared statements for all user-controlled values.
- Atomic upsert of a finding and its evidence/reference children.
- Contract validation before persistence, stable IDs from the normalized contract, and optional CVSS storage.
- CRUD/list/count operations and persistence across process restarts.

## Build
From the `modules` directory:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
```

Requires C++20 and SQLite3 development headers/library. This module is a tested persistence component; the historical Qt application's repositories and scanner callbacks are not yet switched over to it.

### Historique des preuves (schéma 5.72)

Les preuves liées à un fichier et munies d'une empreinte SHA-256 de 64 caractères sont également archivées dans `unified_evidence_history`. Cet historique conserve les versions distinctes même lorsque la preuve courante du constat est remplacée. Les preuves purement textuelles héritées ne sont pas présentées comme des artefacts cryptographiquement vérifiés. `evidenceHistory(findingId)` permet de consulter les versions archivées.
