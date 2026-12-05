# Vérification d’intégrité des rapports — 5.85

Le dépôt d’historique expose `verifyArtifact(record)` pour vérifier un export enregistré et `verifyArtifacts(runId)` pour vérifier tous les exports d’un instantané. Le contrôle compare la taille et SHA-256 au registre SQLite, puis valide le manifeste déterministe avec le module 5.83.

États possibles : `Verified`, `ReportMissing`, `ManifestMissing`, `UnsafePath`, `SizeMismatch`, `HashMismatch`, `ManifestInvalid`, `ReadError`. Les vérifications de fichiers sont réalisées en flux (blocs de 1 Mio). Les liens symboliques sont refusés.

La vérification atteste que le fichier correspond aux métadonnées conservées dans SQLite et au manifeste. Elle ne prouve pas à elle seule l’identité de l’auteur, et une base SQLite ainsi qu’un manifeste modifiables ensemble ne constituent pas une racine de confiance externe.
