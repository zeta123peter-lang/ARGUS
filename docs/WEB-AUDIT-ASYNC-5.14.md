# ARGUS Professional 5.14.0 — audit Web asynchrone

## Cycle d’exécution
1. L’interface valide l’URL et vérifie le projet actif ainsi que l’autorisation exacte du nom d’hôte.
2. Un thread dédié démarre. Il ouvre son propre accès au registre SQLite afin de ne pas réutiliser une connexion SQL créée dans le thread GUI.
3. Le worker revalide le projet et la cible juste avant la requête HTTP HEAD.
4. Les redirections restent manuelles ; aucune cible de redirection n’est contactée automatiquement.
5. Le worker revalide le périmètre après la requête. Si l’autorisation a été retirée, les données sont rejetées.
6. Les constats sont transmis au thread GUI, puis persistés par le dépôt principal.

## Annulation et limites
Le bouton Annuler active un jeton atomique partagé. Le worker surveille ce jeton et interrompt la requête en cours. La durée d’arrêt dépend de la boucle réseau et du système, mais elle ne dépend plus uniquement du timeout maximal. Le thread GUI ne manipule pas les objets réseau du worker.

L’audit reste une vérification de configuration non destructive par HEAD. Les en-têtes absents ne prouvent pas à eux seuls une vulnérabilité exploitable. La portée autorisée est actuellement fondée sur le nom d’hôte exact, pas sur des règles distinctes par chemin ou port.

## Validation
Le test d’intégration utilise un serveur TCP local pour vérifier le statut HTTP, la réévaluation du périmètre, le rejet des résultats après révocation et l’interruption d’une requête lente. Exécuter CMake/CTest sur une machine disposant des dépendances Qt 6 requises.
