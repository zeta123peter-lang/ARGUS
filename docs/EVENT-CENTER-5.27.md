# Centre des événements — 5.27.0

Le dépôt `EventRepository` partage la base SQLite ARGUS et crée la table `audit_events` avec index temporel et index de filtrage. Les événements sont horodatés en UTC. `appendOnce` s'appuie sur une clé unique afin d'éviter les doublons lors des mises à jour répétées d'une tâche.

Événements automatiques :
- `TASK_STARTED` : tâche passée à l'état RUNNING ;
- `TASK_FINISHED` : tâche terminée, échouée ou annulée ;
- `TASK_STALLED` : tâche toujours RUNNING sans mise à jour depuis au moins dix minutes.

Le centre permet le filtrage par sévérité, identifiant de projet et période, ainsi que l'export JSON versionné `argus.audit-events.v1`. Le bouton de notifications de la barre supérieure ouvre cette page. Une alerte de tâche longue est informative : elle ne tue pas la tâche et ne prouve pas qu'elle est définitivement bloquée.
