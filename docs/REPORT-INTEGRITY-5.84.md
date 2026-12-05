# Intégrité des rapports — 5.84.0

Chaque export JSON, HTML ou PDF réussi produit `nom-du-rapport.ext.manifest` dans le même répertoire. Le manifeste est un format texte déterministe versionné (`ARGUS-REPORT-MANIFEST 1`) et référence le rapport par son nom relatif, sa taille et son SHA-256. La vérification utilise le module `AuditReportManifest-5.83.0`.

Pour conserver le lien avec l'historique, le service qui connaît l'identifiant d'instantané appelle `ReportHistoryRepository::recordArtifact(runId, format, filePath, manifestPath)`. Avant insertion, le dépôt revérifie le manifeste et recalcule l’empreinte du fichier. Les métadonnées sont ensuite consultables via `artifacts(runId)`. Cette étape explicite évite d'associer silencieusement un rapport au mauvais instantané.

La présence d'une empreinte prouve uniquement que le fichier correspond au manifeste conservé. Elle ne prouve ni l'identité de l'auteur, ni l'authenticité de la cible, ni l'absence de falsification simultanée du rapport et de son manifeste. Pour une chaîne de conservation renforcée, stocker le manifeste dans un emplacement séparé en lecture seule ou le signer avec une clé détenue hors de la machine d'audit.
