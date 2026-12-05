# Matrice de validation ARGUS 6.04.0

## Modules autonomes (exécutables sans Qt6)

Commande : `./scripts/validate-modules.sh`

Résultat mesuré dans l'environnement de génération : **19/19 tests réussis**.

Couverture :

1. stockage SQLite des constats normalisés et adaptateur historique ;
2. pipeline d'intégrité des rapports ;
3. analyse, validation et entrées GraphQL autonomes ;
4. contrat de constat unifié ;
5. intégrité SHA-256 et stockage d'artefacts de preuve ;
6. corrélation des constats et persistance ;
7. snapshots et comparaisons d'audits ;
8. manifeste des rapports ;
9. journal d'accès aux preuves ;
10. cycle de vie des preuves.

## Application Qt

Le CMake racine déclare 24 tests. Ils nécessitent les composants Qt6 6.4 ou supérieur et ne sont pas comptabilisés comme réussis dans cet environnement : Qt6 de développement est absent. Exécuter `./scripts/build-kali.sh` sur Kali avec les dépendances installées, puis conserver la sortie CTest complète pour certifier cette partie.

## Portée

Les tests autonomes n'effectuent pas de scan vers des systèmes tiers. Les tests réseau de l'application utilisent des fixtures ou des services locaux simulés selon leur implémentation.
