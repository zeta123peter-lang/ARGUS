# ARGUS Professional 5.91.0

ARGUS is a C++20 / Qt 6 desktop platform for authorized cybersecurity assessment. It is designed to run on existing Linux and Windows systems; it is not an operating system.

## Base historique de l’interface (5.8.0)
- Fixed left navigation and professional top toolbar.
- Dark/light themes.
- SOC overview based on persisted SQLite findings.
- Sortable results/history tables, global result search and result detail dialog.
- Existing network, DNS, protocol audit and JSON export components retained.

## Périmètre historique et limites à revalider
The active network scanner accepts one explicit IPv4/IPv6 address and configured ports. Web checks are limited in this release; do not interpret the Web page as a complete vulnerability scanner. SMB2 and RDP checks are unauthenticated negotiation checks. DNS resolution uses the system resolver. The English selector, notification control and profile label are placeholders. See `CHANGELOG-5.8.md` and `docs/INTERFACE-5.8.md`.

## Compilation sur Kali Linux

```bash
sudo apt update
sudo apt install -y build-essential cmake ninja-build qt6-base-dev libqt6sql6-sqlite
chmod +x scripts/build-kali.sh
./scripts/build-kali.sh
./build/argus
```

The build script uses two parallel compile jobs to limit memory usage. It also runs CTest.

## Safety
Only scan systems and services for which you have explicit authorization. The interface requires confirmation before network scans. The protocol checks are designed to be read-only and unauthenticated.

## Project structure
- `app/`: application entry point
- `interface/`: Qt application shell and pages
- `core/`: findings, cancellation, task scheduling and worker orchestration
- `engines/`: network and protocol checks
- `database/`: SQLite findings repository; `core/tasks/` owns the separate task queue database
- `tests/`: unit and local loopback integration tests
- `docs/`: architecture and implementation notes


## ARGUS Core — orchestration des tâches (5.9.0)

Le module `core/tasks` ajoute un ordonnanceur C++/Qt indépendant de l'interface :

- file persistante SQLite pour les tâches en attente ;
- priorités bornées de -1000 à 1000 (plus la valeur est élevée, plus la tâche est prioritaire) ;
- exécution concurrente bornée par `QThreadPool` ;
- progression et messages transmis au thread propriétaire par invocation Qt en file ;
- annulation coopérative via `CancellationToken` ;
- états `QUEUED`, `RUNNING`, `SUCCEEDED`, `FAILED`, `CANCELLED`, `INTERRUPTED` ;
- récupération des tâches interrompues après un arrêt inattendu. Les tâches interrompues ne sont pas relancées automatiquement.

Les gestionnaires doivent être enregistrés avant `initialize()`. Les méthodes publiques du planificateur sont destinées à être appelées depuis le thread qui a créé l'objet. Chaque opération SQL ouvre une connexion SQLite dédiée dans le thread appelant ; aucune connexion `QSqlDatabase` n'est partagée entre threads.

Le stockage des tâches est distinct du dépôt de constats et doit recevoir un chemin dédié, par exemple `~/.argus-professional/tasks.sqlite3`. Le noyau 5.9.0 est livré comme fondation testable ; l'écran de supervision et les scans existants ne sont pas encore migrés vers cet ordonnanceur.

## 5.10.0 — registre projets / actifs / périmètres

Le dépôt `ProjectAssetRepository` ajoute la persistance SQLite des projets, actifs et règles de périmètre. La politique est refus par défaut; les règles portent sur des cibles exactes IP/hostname. Les URL, CIDR, jokers et ports ne sont pas acceptés dans cette version. Consultez `docs/PROJECTS-ASSETS-SCOPE-5.10.0.md`.

**Important :** le moteur de scan historique n'est pas encore raccordé à ce dépôt de périmètre. Cette étape apporte le stockage et les contrôles de décision, mais le branchement obligatoire avant toute opération réseau reste la tâche suivante.

### 5.10.0 — mandatory scope gateway

Security-sensitive task handlers should be registered and submitted through `Argus::ScopedTaskGateway`. It requires an active project and an explicit exact-target allow entry both when the task is queued and immediately before its handler runs. This closes the queued-task revocation gap. See `docs/SCOPE-GATEWAY-5.10.md`. CIDR/wildcard expansion and DNS target pinning are not implemented yet.


## Version 5.11.0 — Projets et périmètres

L’interface permet de créer des projets, d’y enregistrer des actifs et de gérer des règles exactes d’autorisation/refus. Le lancement d’un scan réseau exige un projet actif et une règle d’autorisation explicite pour la cible. Voir `docs/PROJECTS-SCOPE-UI-5.11.md` pour les limites connues.

## Version 5.12.0 — contrôle de périmètre en cours d’exécution
Le worker réseau et les sondes protocolaires revalident maintenant le périmètre exact pendant l’analyse. Voir `docs/SCOPE-ENFORCEMENT-5.12.md` pour les limites et les instructions de validation.


## Version 5.14.0 — audit Web asynchrone
L’audit Web s’exécute désormais dans un thread dédié. Le bouton Annuler interrompt la requête active ; le worker utilise sa propre connexion SQLite et revérifie le périmètre avant/après la requête. Voir `docs/WEB-AUDIT-ASYNC-5.14.md`.


## Version 5.15.0 — Analyse statique de spécifications OpenAPI

- Champ dédié pour l'URL du document OpenAPI JSON, séparé de l'audit HTTP HEAD.
- Téléchargement borné à 1 Mio par défaut (plafond configurable dans le moteur), délai limité et redirections non suivies.
- Vérification du périmètre exact avant et après le téléchargement, avec annulation coopérative.
- Inventaire des chemins et opérations HTTP déclarées; contrôles documentaires des `operationId`, `summary`, schémas de sécurité et serveurs.
- Les constats sont persistés dans SQLite. Aucun endpoint opérationnel de l'API n'est appelé.
- YAML, authentification effective, autorisation par rôle, tests d'injection et validation sémantique approfondie ne sont pas couverts. L'absence d'un schéma de sécurité dans le document ne prouve pas l'absence d'authentification sur le service.

Voir `docs/OPENAPI-AUDIT-5.15.md`.

## ARGUS Professional 5.16.0 — suivi des constats

La version 5.16 ajoute un cycle de vie des constats séparé de la sévérité technique : statuts de triage, confiance analyste et journal SQLite des changements. Voir `docs/FINDING-WORKFLOW-5.16.md` et `CHANGELOG-5.16.md`. Les moteurs n'affirment pas qu'une vulnérabilité est confirmée : cette qualification reste une décision humaine documentée.

## ARGUS 5.17 — Evidence & Reproduction

Le registre SQLite des preuves lie les éléments probants à chaque constat, conserve les étapes de reproduction et calcule une empreinte SHA-256 du texte enregistré. Cette empreinte ne certifie pas l'origine de la preuve. Voir `docs/EVIDENCE-REPRODUCTION-5.17.md`.


## Evidence integrity (5.18.0)

Saved evidence can now be checked against its stored SHA-256 digest when viewed. This detects content changes relative to the recorded digest; it does not establish source authenticity. See `docs/EVIDENCE-INTEGRITY-5.18.md`.


## Version 5.19.0 — Collecte automatique des preuves

Les résultats des audits Web et OpenAPI peuvent être enregistrés automatiquement comme observations structurées dans SQLite, avec horodatage UTC et empreinte SHA-256. Voir `docs/AUTOMATED-EVIDENCE-5.19.md` pour les limites et garanties exactes.


## ARGUS Professional 5.20.0 — rapports

L'écran Constats permet d'exporter les données persistées en PDF A4, HTML ou JSON. Les rapports incluent une synthèse, les détails techniques, le workflow analyste, les recommandations et les preuves textuelles liées avec empreinte SHA-256 et état de vérification d'intégrité. L'export ne déclenche aucun scan. Voir `docs/REPORTING-5.20.md` et `CHANGELOG-5.20.md`.


## 5.21.0 — Historique comparatif
Voir `docs/REPORT-HISTORY-5.21.md` pour les instantanés, la comparaison et leurs limites.

## ARGUS Professional 5.22.0 — intelligence vulnérabilités

Le registre `VulnerabilityIntelligenceRepository` associe CVE, CWE, score CVSS saisi, priorité et justification aux constats. Les règles de priorité sont documentées dans `docs/VULNERABILITY-INTELLIGENCE-5.22.md`. Aucun enrichissement CVE en ligne ni calcul CVSS à partir d'un vecteur n'est inclus dans cette version.


## ARGUS Professional 5.23.0 — corrélation des constats

Le module `FindingCorrelationRepository` détecte les doublons exacts après normalisation et regroupe les observations liées à une même référence CVE/CWE, en conservant la cible et la catégorie comme frontières. Les observations et preuves ne sont jamais fusionnées ou supprimées automatiquement. Voir `docs/FINDING-CORRELATION-5.23.md`.


## Central audit scheduler (5.24.0)

Network, Web and OpenAPI audit submissions now share `AuditTaskService`, `ScopedTaskGateway` and `TaskScheduler`. See `docs/CENTRAL-AUDIT-SCHEDULER-5.24.md` for the execution boundary, scope checks, cancellation model and validation status.


## 5.25.0 — résultats structurés
Les messages de tâche sont séparés des résultats JSON, persistés dans SQLite ; les résultats partiels retournés lors d’une annulation coopérative sont conservés. Voir `docs/TASK-RESULT-PERSISTENCE-5.25.md`.


## Centre des tâches (5.26.0)

La page « Centre des tâches » permet de consulter les audits persistés, filtrer leur état, annuler une tâche active et consulter les résultats structurés enregistrés. La reprise d’une tâche interrompue n’est pas automatique : un nouvel audit doit être soumis explicitement et repasser par le contrôle de périmètre. Voir `CHANGELOG-5.26.md`.

## Centre des événements (5.27.0)
ARGUS conserve désormais les événements de démarrage et de fin des audits, les erreurs et les alertes de tâches potentiellement bloquées dans SQLite. Le centre propose des filtres temporels/sévérité/projet et un export JSON versionné. Voir `docs/EVENT-CENTER-5.27.md`.

## Comptes et permissions (5.28.0)

ARGUS exige maintenant une connexion locale. Au premier lancement, créez l'administrateur initial. Trois rôles sont disponibles : ADMIN, ANALYST et VIEWER. Les mots de passe sont dérivés avec PBKDF2-HMAC-SHA-256 et un sel individuel. La gestion des comptes est accessible depuis le bouton du profil pour l'administrateur. Voir `docs/ACCESS-CONTROL-5.28.md` pour la matrice des permissions et les limites de sécurité.


## Sécurité des comptes — 5.29.0
Verrouillage persistant après cinq échecs (15 minutes), historique des connexions consultable par les administrateurs et expiration de session après 15 minutes d’inactivité. Voir `docs/ACCOUNT-SECURITY-5.29.md`.

## Centre de sécurité administratif (5.30.0)
La version 5.30.0 ajoute une page réservée aux administrateurs pour consulter les comptes, modifier les rôles et l'état des autres comptes, visualiser la matrice de permissions et exporter les journaux d'authentification et d'administration en JSON. Voir `docs/ADMIN-SECURITY-5.30.md` pour les limites connues, notamment l'absence de révocation individuelle des sessions déjà ouvertes.


## Scanner d'exposition Web approfondi (5.32.0)
La version 5.32.0 ajoute un scanner HTTP en lecture seule qui recherche des signatures de ressources accidentellement exposées : métadonnées Git, fichiers `.env`, sauvegardes de configuration, archives de sauvegarde, spécifications Swagger/OpenAPI et page de statut serveur. Les réponses sont limitées en taille, inspectées en mémoire et leur contenu n'est pas enregistré dans les constats. Chaque requête revalide le périmètre autorisé; les redirections ne sont pas suivies. Ces contrôles sont des vérifications ciblées, pas une preuve exhaustive d'absence de vulnérabilité. Voir `docs/WEB-EXPOSURE-SCANNER-5.31.md`.

### Web Input Scanner (5.32.0)
ARGUS now includes conservative GET-only query-parameter checks for verbose SQL error signatures and raw reflected markers in HTML. Findings are triage candidates, not confirmed SQLi/XSS. See `docs/WEB-INPUT-SCANNER-5.32.md` for safety controls and limitations.

### Network Vulnerability Intelligence 5.33.0

ARGUS can now passively fingerprint initial greetings for FTP, SMTP, POP3, IMAP and MySQL and extract version-like strings when exposed. These are informational observations, not confirmed CVE findings. See `docs/NETWORK-VULNERABILITY-INTELLIGENCE-5.33.md` for scope and limitations.


### Protocol TLS audit 5.34.0

ARGUS ajoute une négociation TLS en lecture seule pour plusieurs services chiffrés, avec collecte du protocole, cipher, bits et informations de validité temporelle du certificat. Voir `docs/PROTOCOL-TLS-5.34.md` pour les limites connues.


### Analyse protocolaire approfondie 5.35.0

- SSH : interprétation prudente de la bannière, avec signalement du protocole SSH-1 obsolète. Les algorithmes de chiffrement ne sont pas énumérés.
- SMB2 : lecture du dialecte, du mode de signature et de quelques capacités annoncées dans la réponse NEGOTIATE.
- RDP : lecture du type de réponse X.224 et du protocole de sécurité sélectionné (RDP standard, TLS, CredSSP/NLA, RDSTLS).
- LDAP : la lecture RootDSE anonyme existante reste limitée à la détection de noms d'attributs dans la réponse; aucun décodage BER complet n'est revendiqué.
- Toutes les sondes restent pré-authentification et en lecture seule. Une indication de négociation ne constitue pas une preuve de vulnérabilité.


### Validation stricte des trames protocolaires 5.36.0

ARGUS vérifie désormais les enveloppes SMB2/NetBIOS, TPKT/X.224 et BER LDAP avant d'interpréter les réponses de négociation. Les trames dont les longueurs ou structures sont incohérentes sont signalées et ne sont pas utilisées pour produire une interprétation de sécurité. Ces contrôles valident la cohérence syntaxique, pas l'absence de vulnérabilité.


## ARGUS Professional 5.37.0 — Service fingerprinting et examen du transport

- Étend l'identification passive des bannières de services, notamment Telnet, FTP, SMTP, POP3, IMAP et MySQL.
- Ajoute des observations de revue pour les ports conventionnels associés à des transports potentiellement en clair (FTP, Telnet, SMTP, HTTP, POP3, IMAP, LDAP).
- Les observations sont explicitement `REVIEW_REQUIRED` : elles ne prouvent pas l'absence de TLS, de STARTTLS ou d'un proxy chiffrant.
- N'envoie aucune commande d'authentification ni commande d'administration; les bannières sont lues sans identifiants.
- Les algorithmes SSH ne sont pas énumérés par la lecture de bannière seule; aucune correspondance CVE n'est déduite d'une version annoncée.

Voir `docs/SERVICE-FINGERPRINTING-5.37.md`.


## ARGUS Professional 5.38.0 — Fiabilité du fingerprinting

Cette version ajoute une estimation explicite de la qualité de preuve associée à l'extraction des versions depuis les bannières de services : `HIGH` (produit reconnu et motif de version associé), `MEDIUM` (motif numérique candidat non attribué avec certitude), `LOW` (bannière sans version fiable) et `NONE` (bannière absente). Ces niveaux décrivent uniquement la confiance d'identification ; ils ne constituent ni une détection CVE, ni une preuve d'exploitabilité. Les données de bannière sont bornées et nettoyées avant présentation.

Voir `docs/SERVICE-FINGERPRINT-CONFIDENCE-5.38.md`.


## ARGUS Professional 5.39.0 — Analyse approfondie du contrat API

La version 5.39.0 enrichit l'audit documentaire OpenAPI : sécurité effective héritée au niveau racine ou remplacée au niveau opération, détection des opérations sans exigence de sécurité déclarée, inventaire des méthodes PUT/PATCH/DELETE et signalement des références externes non résolues. ARGUS ne déclenche aucune opération décrite par la spécification. Voir `docs/API-CONTRACT-AUDIT-5.39.md`.

## ARGUS Professional 5.41.0 — Analyse des paramètres et routes API

La version 5.41.0 approfondit l'analyse documentaire OpenAPI : cohérence des paramètres de chemin, présence des schémas de paramètres, caractère facultatif des corps de requête et inventaire lexical des routes qui méritent une revue d'autorisation. Ces signaux sont des aides au triage, pas des preuves de vulnérabilité. Aucun endpoint décrit n'est appelé. Voir `docs/API-PARAMETER-ROUTE-AUDIT-5.40.md`.


## 5.41.0 — API schema audit et visibilité CDN
Voir `CHANGELOG-5.41.md`. Le contrôle CDN identifie une limitation visible et ne tente aucun contournement.

## Évolution 5.91.0 — analyse passive des réponses Web

L'analyseur `engines/web/WebResponseAnalyzer` examine les en-têtes HTTP reçus par le moteur Web : politiques CSP/HSTS et autres en-têtes de sécurité, attributs de cookies et divulgation de technologies. Il s'agit de constats de configuration, pas d'une preuve d'exploitabilité. Voir `README-5.91.md` et `CHANGELOG-5.91.md`.

## Native installers

See [README-6.05.md](README-6.05.md) for Debian/Kali `.deb` generation and Windows x64 `.exe` installer generation. These packages must be built on their target platforms with the required Qt toolchains.

## Empaquetage 6.05.2

Voir [README-6.05.md](README-6.05.md), [CHANGELOG-6.05.2.md](CHANGELOG-6.05.2.md)
et [docs/release/PACKAGE-VALIDATION.md](docs/release/PACKAGE-VALIDATION.md) pour
les scripts de construction et les critères de validation sur les systèmes cibles.


Version 6.05.3 : voir `README-6.05.md` et `CHANGELOG-6.05.3.md`.


Version 6.05.4 : version applicative liée à `ARGUS_VERSION` au moment de la compilation ; le fichier `VERSION` et les métadonnées NSIS sont alignés. Voir `CHANGELOG-6.05.4.md`.

Version 6.05.5 : ajout du script de validation complète Kali avec installation simulée isolée. Voir `CHANGELOG-6.05.5.md`.

### Validation complète sur Kali (6.05.5)

Sur une machine disposant de CMake, Ninja, d'un compilateur C++20 et des composants de développement Qt 6 requis :

```bash
JOBS=2 ./scripts/validate-kali-release.sh
```

Le script compile l'application, exécute CTest et installe les fichiers dans un répertoire temporaire de staging. Il n'installe rien dans le `/usr` réel. En cas d'échec, corriger les dépendances signalées avant de lancer `./scripts/package-linux-deb.sh`.


Version 6.05.6 : le script Windows valide explicitement la résolution de NSIS et l’intégrité minimale du contenu déployé avant de déclarer l’installateur créé. Voir `CHANGELOG-6.05.6.md`.


## Identité visuelle ARGUS 6.05.7

- Logo vectoriel maître : `assets/branding/argus-icon.svg`
- Icône PNG transparente 512×512 : `assets/branding/argus-icon.png`
- Icône Windows multi-résolution : `assets/branding/argus-icon.ico`
- Planche de présentation : `assets/branding/argus-brand-board.png`
- Icône intégrée à l’application Qt via `app/branding.qrc`.
- Icône Linux installée dans les thèmes hicolor et utilisée par le lanceur `.desktop`.
- Icône Windows utilisée par NSIS et les raccourcis du menu Démarrer/bureau.

### 6.05.8

Version de release alignée sur CMake, `VERSION` et NSIS. Ajout de la ressource Windows native pour embarquer l'icône ARGUS directement dans l'exécutable.


## Version 6.06.0

Correctif final de l’intégration de la ressource d’icône Windows dans CMake et harmonisation des métadonnées de version. Voir `CHANGELOG-6.06.0.md`.

## Version 6.06.1

Correction de la déclaration CMake en double de la ressource d'icône Windows. Le langage RC et les ressources `argus.rc`/ICO sont maintenant configurés dans un seul bloc Windows. La compilation Windows native doit encore être vérifiée avec MSVC et Qt.


## Version 6.06.2

Correctifs de compilation Qt 6 : vérification des permissions via `QFlags::testAnyFlags` et surcharge explicite des options par défaut des moteurs Web et OpenAPI.
