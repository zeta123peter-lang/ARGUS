# Evidence Artifact Store 5.73

## Flow
1. The authorized scanner writes a regular evidence file to its temporary output area.
2. `EvidenceArtifactStore::capture` checks the source type and configured size limit.
3. ARGUS computes SHA-256, copies the bytes into the configured vault, then hashes the archived copy.
4. Only matching copies are attached to the normalized finding via `UnifiedFindingRepository`.
5. `verify` checks both vault containment and SHA-256 before a report or reviewer consumes the artifact.

The vault uses the content digest as its filename, allowing identical evidence bytes to share storage. The finding record still retains its own evidence entry and descriptive metadata.

## API

```cpp
argus::evidence::EvidenceArtifactStore vault("/var/lib/argus/evidence");
auto result = vault.capture(repository, findingId, scannerOutputPath,
                            "http-response", "Response captured during authorized audit");
if (!result) {
    // Log result.error and do not claim the evidence was archived.
}

const auto check = vault.verify(result.storedPath, result.sha256);
```

## Security notes
- Only regular files are accepted; symbolic-link sources are rejected.
- The default maximum artifact size is 100 MiB and can be lowered by the caller.
- A content-addressed name is derived from the file digest, not from untrusted input.
- Verification rejects paths outside the configured vault.
- The caller must protect the vault directory with operating-system permissions and backups.
- This service is not a substitute for authorization/scope checks in the scanner.
