# Service fingerprint confidence — 5.38.0

ARGUS now labels banner-derived version evidence with four levels:

- **HIGH**: a recognized product token is associated with a version-shaped value. Confirm the exact build and vendor advisory before vulnerability assessment.
- **MEDIUM**: a version-shaped value exists, but product attribution is uncertain.
- **LOW**: a service banner exists but no reliable version can be extracted.
- **NONE**: no banner was received.

These levels describe identification confidence only. They do not establish that a product is vulnerable, exposed, exploitable, or affected by any CVE. Banners can be modified, proxied, truncated, or intentionally misleading. ARGUS limits captured banner data to 1 KiB and removes control characters before displaying it.

All probes remain read-only and are subject to the existing project scope controls.
