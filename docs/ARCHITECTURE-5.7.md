# Architecture 5.7.0

- `interface/pages/BasicPages.*` : widgets autonomes des six pages de navigation.
- `interface/MainWindow.*` : composition/navigation et coordination des signaux, sans construction des layouts de pages.
- `database/FindingRepository.*` : ouverture SQLite, schéma, insertion préparée et lecture paginée par limite.
- `core/workers/NetworkScanWorker.*` : cycle de scan hors thread graphique ; `CancellationToken` partagé pour l'annulation coopérative.
- `core/NetworkAuditOrchestrator.*` : scan réseau puis audits protocolaires uniquement sur ports TCP ouverts confirmés.
- `engines/protocols/ProtocolAuditor.*` : bannières SSH/HTTP, RootDSE LDAP et négociations SMB/RDP pré-authentification.
- `tests/integration/protocol_loopback_test.cpp` : services simulés sur loopback, aucune cible Internet.

La connexion SQLite n'est jamais partagée entre threads : chaque opération du repository crée une connexion nommée temporaire dans le thread appelant et la ferme avant de la retirer.
