# Corrélation et déduplication — ARGUS 5.23.0

`FindingCorrelation` fournit deux identifiants déterministes :

- empreinte de déduplication exacte à partir de la cible, de la catégorie et du titre normalisés ;
- identifiant de groupe calculé à partir de la cible, de la catégorie et de la référence CVE (prioritaire), CWE, ou de l'empreinte en l'absence de référence.

`FindingCorrelationRepository` persiste les observations dans SQLite, incrémente le nombre d'occurrences des constats identiques et conserve première/dernière observation. Des constats différents associés à la même CVE/CWE, sur la même cible et dans la même catégorie, peuvent être liés dans un groupe sans fusionner leurs preuves ni leurs fiches.

## Limites importantes

- La déduplication est exacte après normalisation, pas une analyse sémantique ni une similarité floue.
- Les références CVE/CWE doivent provenir d'une analyse humaine ou d'une source déjà fiable ; ce module ne valide pas leur existence dans une base externe.
- Une même CVE sur des cibles ou catégories différentes reste dans des groupes distincts.
- Aucun constat ni aucune preuve n'est supprimé automatiquement.
