# ARGUS Professional 5.12.0 — revalidation du périmètre

## Changements
- Le moteur réseau reçoit un `ScopeGuard` et revalide le projet actif ainsi que l'autorisation exacte avant chaque sonde TCP/UDP.
- Le moteur protocolaire revalide également le périmètre avant chaque contrôle SSH/HTTP/SMB/RDP/LDAP.
- Si le contrôle échoue, y compris en cas d'erreur SQLite, le jeton d'annulation est déclenché et un constat `SCOPE_REVOKED` est produit.
- La résolution DNS de l'interface exige maintenant un projet actif et une autorisation exacte du nom d'hôte.
- Un test dédié vérifie qu'une révocation interrompt les sondes suivantes.

## Limites connues
- Une opération socket déjà bloquée peut aller jusqu'à la fin de son timeout courant avant le prochain contrôle.
- Les contrôles DNS et les scans réseau de l'interface sont couverts; cela ne signifie pas que toutes les futures API, commandes ou extensions sont protégées.
- Le `TaskScheduler` et `ScopedTaskGateway` existent toujours comme infrastructure, mais le moteur réseau de l'interface utilise son worker dédié et un `ScopeGuard` en direct; l'unification de tous les types de tâches avec le planificateur reste à faire.
- Les règles de périmètre restent exactes (hôte/IP); pas de CIDR, wildcard, résolution DNS avec pinning ni politique egress OS.
- Ce contrôle logiciel ne remplace pas l'autorisation contractuelle ni un filtrage réseau externe.

## Validation
La suite de tests doit être compilée et exécutée sur une machine disposant des paquets de développement Qt 6. La compilation et CTest n'ont pas été validés dans l'environnement de génération si Qt6 dev est absent.
