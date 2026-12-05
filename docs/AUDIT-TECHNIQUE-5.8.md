# ARGUS Professional 5.8.0 — Audit technique initial

Date de l'audit : 2026-12-03  
Périmètre : inspection statique de l'archive source 5.8.0, de son CMake, des sources C++/Qt, des tests et des scripts.  
Statut : **audit statique réalisé ; compilation et exécution des tests non réalisées**.

## 1. Résumé exécutif

ARGUS 5.8.0 est un prototype desktop Qt/C++ avec un scanner TCP séquentiel, quelques sondes protocolaires, une résolution DNS système, un dépôt SQLite de constats et une interface de démonstration. Il ne constitue pas encore une plateforme SOC ou un scanner de vulnérabilités complet.

L'archive initiale contient 43 entrées ZIP, environ 64,7 Ko décompressés et environ 707 lignes cumulées de fichiers `.cpp`/`.h`. Sa petite taille reflète le périmètre réduit du code, et non une compression exceptionnelle d'un produit volumineux.

## 2. État des capacités observées

| Domaine | Réalité observée | Évaluation |
|---|---|---|
| Interface Qt | Fenêtre principale, navigation, thème CSS, six pages simples | Prototype fonctionnel, UX incomplète |
| Tableau de bord | Comptage des 500 derniers constats et barres de sévérité | Données réelles, mais pas de véritable moteur SOC ni de graphiques temporels |
| Scan TCP | Connexion TCP séquentielle sur une IP et une liste de ports | Fonction élémentaire présente |
| Scan UDP | Sonde DNS seulement sur le port 53 ; aucun datagramme applicatif sur les autres ports | Les états UDP hors DNS sont explicitement indéterminés |
| TLS | Tentative de négociation sur certains ports connus | Collecte initiale, pas audit TLS complet |
| SSH/HTTP | Lecture de bannière SSH et requête HEAD sur quelques ports | Sondes simples |
| SMB | Construction d'une requête SMB2 NEGOTIATE et classification sommaire | À valider sur vraies implémentations ; fixtures locales seulement |
| RDP | Requête X.224 et classification simplifiée | À valider sur vraies implémentations ; fixtures locales seulement |
| LDAP | Requête RootDSE et recherche de chaînes dans les octets reçus | Pas de véritable décodage BER/LDAP |
| Web | Champ URL et texte informatif ; aucun contrôle lancé depuis cette page | Non implémenté |
| DNS | Résolution via le résolveur système A/AAAA | Pas d'outil DNS complet (NS/MX/TXT/SRV, DNSSEC, etc.) |
| Persistance | SQLite : insertion et lecture des constats | Base minimale, sans modèle actifs/projets/scans |
| Rapports | Export JSON de la session courante | Pas de PDF/HTML ni de rapport de mission complet |
| Tests | Trois exécutables CTest déclarés | Couverture réduite, exécution non confirmée |

## 3. Anomalies et risques techniques

### P0 — Validation des paramètres de scan insuffisante

`interface/MainWindow.cpp`, fonction `parsePorts()` : les éléments invalides sont ignorés silencieusement. Une entrée telle que `22,abc,70000` est acceptée comme si seule la valeur 22 avait été fournie. La limite de quantité de ports n'est pas appliquée dans l'interface. Le prochain noyau doit retourner une erreur explicite, normaliser les ports, refuser les doublons/valeurs invalides et imposer des limites de charge configurables.

### P0 — Annulation non immédiate

`NetworkScanEngine::scan()` utilise des appels bloquants (`waitForConnected`, `waitForReadyRead`) et ne vérifie le jeton d'annulation qu'entre les opérations. L'annulation peut donc attendre la fin du timeout courant. Le destructeur de `MainWindow` attend la fin du thread ; un scan avec de nombreux ports et des délais élevés peut retarder la fermeture.

### P1 — UDP ne réalise pas les contrôles annoncés par les ports saisis

Dans `NetworkScanEngine.cpp`, seul le port 53 reçoit une requête DNS. Les autres ports UDP sont simplement connectés puis attendus sans payload applicatif. Le résultat est donc « indéterminé », pas une détection de service UDP. Il faut des sondes protocolaires explicitement définies par service, ou déclarer le port non testé.

### P1 — La page Web n'a pas de moteur

`WebPage` ne contient qu'un champ URL et un texte informatif. Aucun bouton, worker HTTP, contrôle TLS Web, collecte de preuves ou persistance n'est relié à cette page.

### P1 — Modèle de données trop pauvre

`Finding` ne contient que timestamp, target, category, title, severity, state, evidence et remediation. Il manque notamment identifiants stables, asset/project/scan IDs, source du contrôle, référence CWE/CVE/CVSS lorsque justifiée, confiance, statut de validation, version du moteur et contexte de périmètre.

### P1 — Sévérités peu exploitables

Les contrôles actuels créent majoritairement des constats de sévérité `Info`. Le tableau de bord calcule High/Medium, mais les moteurs ne disposent pas encore d'une politique de classification documentée. Les compteurs ne doivent pas être interprétés comme une mesure de posture de sécurité.

### P1 — Protocole LDAP non décodé

`summarizeLdapRootDse()` cherche simplement des noms d'attributs dans le tableau d'octets. Cette méthode ne valide ni les longueurs BER, ni les tags, ni les frontières des messages, et peut manquer des réponses valides ou associer des chaînes sans contexte. Remplacer par un parseur BER borné avec gestion stricte des longueurs et tests négatifs.

### P1 — SMB/RDP : classification et lecture réseau limitées

Les sondes lisent une réponse TCP en un seul appel `readAll()` après `waitForReadyRead()`. TCP ne garantit pas qu'un message complet arrive dans une seule lecture. Il faut lire les longueurs de trame, imposer des tailles maximales, gérer les réponses partielles et vérifier les champs obligatoires. Les tests présents utilisent des fixtures synthétiques et ne prouvent pas l'interopérabilité générale.

### P2 — Persistance SQLite rudimentaire

Le dépôt ouvre et ferme une nouvelle connexion pour chaque opération. L'ajout d'un constat est suivi d'un rechargement de l'historique. Il n'y a ni migrations versionnées, ni transactions de lot, ni index adaptés aux filtres futurs, ni pagination, ni stratégie de sauvegarde. Le dépôt devra être conçu avec des connexions confinées à leur thread et une politique d'accès explicite.

### P2 — Résultats et rapports limités à la session

L'export JSON parcourt `m_sessionFindings`, pas une mission persistée complète. Les constats historiques ne sont pas restaurés dans cette liste au démarrage. Aucun identifiant de scan, inventaire de cibles, résumé d'exécution ou manifeste de preuves n'est inclus.

### P2 — Interface : commandes de façade

Le bouton notifications ouvre une boîte indiquant qu'il n'y a aucune notification ; le profil est un libellé fixe ; le sélecteur EN ne traduit pas l'application ; la recherche globale ne filtre que la table des constats ; le contexte de page n'est pas synchronisé avec la navigation. Ces éléments doivent rester étiquetés comme non opérationnels jusqu'à leur implémentation.

## 4. Validation effectuée pendant cet audit

- L'intégrité de l'archive ZIP a été contrôlée : aucune erreur de compression détectée.
- Le contenu a été extrait et inventorié.
- Le script Bash de build est syntaxiquement simple, mais il n'a pas été exécuté jusqu'au bout.
- La configuration CMake a été tentée avec GCC 14.2 et CMake 3.31.6.
- **La configuration s'arrête à `find_package(Qt6 6.4 ...)` car Qt6Config.cmake n'est pas installé dans l'environnement d'audit.**
- Les trois tests CTest sont présents dans le CMake, mais aucun n'a été compilé ni exécuté ici.

Il est donc incorrect de déclarer cette archive compilée, testée ou validée fonctionnellement.

## 5. Architecture cible de reconstruction

```text
app/
  bootstrap/          configuration, logging, lifecycle
core/
  domain/             Asset, Project, Scan, Finding, Evidence
  orchestration/      job queue, priorities, dependencies, cancellation
  scope/              authorization scope, exclusions, policy enforcement
  events/             typed events and progress
storage/
  sqlite/             migrations, repositories, transactions, backups
engines/
  network/            TCP/UDP, IPv4/IPv6, service identification
  protocols/          TLS, SSH, SMB2, RDP, LDAP, DNS
  web/                HTTP client, TLS, headers, safe checks
reporting/
  json/ html/ pdf/    reproducible exports
interface/
  shell/ pages/ dialogs/ models/ widgets/ localization/
tests/
  unit/ integration/ fixtures/ security/
```

### Ordre de reconstruction

1. **Fondations** : types de domaine, identifiants stables, journalisation, validation d'entrées, politique de périmètre autorisé.
2. **Orchestrateur** : file de tâches, états persistants, progression, annulation réactive, reprise, limites de concurrence et de débit.
3. **Stockage** : migrations SQLite, relations projet/actif/scan/constat/preuve, transactions, pagination et tests.
4. **Moteur réseau** : distinction nette entre `open`, `closed`, `filtered` et `unknown`, sondes UDP propres à chaque protocole, IPv4/IPv6, limites sûres.
5. **Protocoles** : parsing borné et robuste, gestion des lectures partielles, fixtures négatives et tests sur services de laboratoire.
6. **Moteur Web** : client HTTP(S) asynchrone, redirections contrôlées, certificats, en-têtes, cookies et vérifications non destructives sous périmètre autorisé.
7. **Interface SOC** : modèles Qt séparés, filtres, vues détail, alertes, graphiques et états de services réellement reliés au noyau.
8. **Rapports et distribution** : JSON/HTML/PDF, installateurs Linux/Windows, documentation et CI.

## 6. Critères d'acceptation pour chaque version future

Une fonctionnalité n'est considérée terminée que si :

- son comportement et ses limites sont documentés ;
- elle possède des tests unitaires pertinents ;
- elle possède des tests d'intégration sur fixtures locales lorsque cela s'applique ;
- les erreurs, timeouts, réponses partielles et annulations sont testés ;
- le build complet passe sur l'environnement cible ;
- aucun résultat simulé n'est présenté comme une observation réelle ;
- les opérations réseau restent bornées au périmètre autorisé.

**Décision : ne pas annoncer 5.8.0 comme une version professionnelle terminée. Utiliser cette archive comme base de prototype auditée et reconstruire les fondations avant d'ajouter des modules de surface.**
