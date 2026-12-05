# ARGUS Professional 5.18.0 — Evidence Integrity

## Objective

Add a local integrity-verification step to the evidence workflow introduced in 5.17. Evidence records remain associated with the stable finding fingerprint and retain their UTC capture timestamp and analyst actor.

## Changes

- `FindingEvidenceRepository::verifyIntegrity` recomputes SHA-256 over the UTF-8 evidence text and compares it with the digest stored when the evidence was recorded.
- The finding evidence viewer now labels each record as `VÉRIFIÉE` or `ÉCHEC — contenu modifié` when displaying saved evidence.
- The evidence repository test verifies a clean record and then simulates a changed in-memory payload to ensure the integrity check fails.
- The database schema remains compatible with 5.17; no destructive migration is required.

## Security and interpretation

A matching digest detects accidental or subsequent content changes relative to the stored digest. It does not prove who originally produced the evidence, that the source endpoint was authentic, or that the local database itself has not been modified together with its digest. Stronger provenance requires signed manifests, protected keys, and an independently trusted timestamp or audit store.

## Current limitations

- Evidence entry is still analyst-driven; automatic capture from HTTP/TLS/DNS engines is not implemented in this milestone.
- Evidence payloads are text-only and limited to 32 KiB by the existing repository.
- Screenshot/PCAP references are labels, not imported binary artifacts.
- Verification is performed when evidence is displayed, not continuously in the background.
