# Audit initial ARGUS Professional 5.23.0

Date : 2026-12-03
Périmètre : archive source 5.23.0 fournie dans la bibliothèque.

## Résultats vérifiés

- Archive ZIP lisible : 112 entrées fichier après extraction, dont des fichiers générés dans `build/`.
- 15 fichiers de tests C++ présents et tous référencés dans `CMakeLists.txt`.
- Les sources principales sont organisées autour de l'interface Qt, des moteurs réseau/Web/OpenAPI, des dépôts SQLite, des rapports et du suivi des constats.
- Les sources `FindingCorrelation.cpp` et `FindingCorrelationRepository.cpp` étaient compilées dans leur test dédié, mais absentes de la cible exécutable `argus`. Elles sont maintenant ajoutées à cette cible.
- Le README classait à tort les rapports sous la version 5.22.0 ; le titre est corrigé en 5.20.0.
- Un `.gitignore` est ajouté pour exclure les répertoires de compilation et les bases SQLite locales.

## Points non validés / travaux restants

- La compilation et CTest n'ont pas pu être exécutés dans l'environnement d'audit : les paquets de développement Qt6 et `Qt6Config.cmake` sont absents. Il faut exécuter `scripts/build-kali.sh` sur la machine Kali équipée de Qt6.
- L'ordonnanceur `TaskScheduler` et `ScopedTaskGateway` sont présents et ont des tests, mais les actions de scan de l'interface ne sont pas encore migrées vers cette passerelle.
- La corrélation est maintenant liée à la cible principale, mais son utilisation dans l'interface et le workflow utilisateur reste à développer.
- Le moteur réseau travaille sur une cible IP explicite et une liste de ports ; la découverte de plages/CIDR et le traitement multi-cibles ne sont pas achevés.
- Le moteur UDP ne réalise une sonde applicative que pour DNS/53 ; les autres ports silencieux restent indéterminés.
- L'audit Web reste limité aux contrôles décrits dans `docs/WEB-AUDIT-ENGINE-5.13.md` et `docs/WEB-AUDIT-ASYNC-5.14.md` ; il ne constitue pas un détecteur complet de SQLi, XSS ou SSRF.
- L'interface présente des contrôles non finalisés (sélecteur de langue, notifications et profil) et le choix FR/EN ne prouve pas une localisation complète.
- Les installateurs Linux `.deb` et Windows `.exe`, la signature, le mécanisme de mise à jour et le SBOM ne sont pas livrés dans cette archive.

## Nettoyage effectué dans cette base d'audit

- Exclusion du dossier `build/` issu d'une configuration CMake locale.
- Ajout des deux sources de corrélation à la cible `argus`.
- Ajout de règles `.gitignore`.
- Correction du titre de section des rapports dans le README.

## Niveau de validation

ZIP et contrôles statiques : vérifiés. Configuration CMake, compilation et tests d'exécution : non vérifiés faute de Qt6 dans l'environnement courant. Cette base ne doit pas être présentée comme une version compilée ou validée en production.
