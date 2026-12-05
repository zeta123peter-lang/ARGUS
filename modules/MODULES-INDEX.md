# Index des modules récupérés

| Version | Module | Dépendance | État dans le master |
|---|---|---|---|
| 5.60.0 | Parseur de documents GraphQL | Qt6 Core | Sources incluses; build non exécuté ici |
| 5.61.0 | Fragments/directives/variables GraphQL | Qt6 Core/Test | Sources incluses; build non exécuté ici |
| 5.62.0 | Analyseur du système de types GraphQL | C++20 | Inclus, compilé, testé |
| 5.63.0 | Validateur de schéma GraphQL | C++20 | Inclus, compilé, testé |
| 5.64.0 | Cohérence interfaces/unions GraphQL | C++20 | Inclus, compilé, testé |
| 5.65.0 | Validation arguments/champs/entrées GraphQL | C++20 | Inclus, compilé, testé |
| 5.67.0 | Contrat unifié de vulnérabilité | C++20 | Inclus, compilé, testé; adaptation vers le modèle historique restante |

Le socle applicatif cumulatif 5.41.0 est à la racine. Le code de modules est préservé séparément pour éviter de casser les API historiques pendant la phase de raccordement.

- `FindingCorrelation-5.75.0/` — corrélation inter-scanners, fusion prudente des preuves et suivi du cycle de vie des constats.
