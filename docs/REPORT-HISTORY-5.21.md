# ARGUS 5.21 — Historique et comparaison des audits

Cette version ajoute un registre SQLite `report_runs` contenant des instantanés immuables des constats au moment de l'export ou à la demande. Chaque constat reçoit une clé stable SHA-256 calculée sur cible + catégorie + titre normalisés. La comparaison classe les éléments en nouveaux, persistants et absents du nouvel instantané.

## Utilisation
- Depuis Historique, cliquer sur **Enregistrer un instantané** pour capturer l'état actuel.
- **Comparer les deux derniers** compare les deux instantanés les plus récents.
- Chaque export PDF/HTML/JSON crée aussi un instantané associé à l'heure UTC.

## Interprétation importante
« Résolu/disparu » signifie uniquement que le constat n'apparaît plus dans le nouvel instantané. Cela ne prouve pas à lui seul que la vulnérabilité a été corrigée : le périmètre, la couverture, les paramètres ou les conditions du scan peuvent avoir changé. Les clés stables peuvent aussi fusionner deux occurrences identiques sur une même cible ; elles ne constituent pas un identifiant CVE.

Les instantanés sont stockés localement dans la base SQLite existante. Pas de synchronisation distante ni de signature cryptographique des rapports dans cette version.
