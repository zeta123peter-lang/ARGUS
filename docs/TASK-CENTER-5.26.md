# Centre des tâches — 5.26.0

## Données affichées

Le centre interroge `TaskScheduler::tasks()` et donc le dépôt SQLite `tasks`. Les champs visibles sont : date UTC, type, cible, état, progression, message, erreur et identifiant.

## Actions

- Actualiser : recharge les 1 000 tâches les plus récentes.
- Filtres : toutes, actives, terminées ou interrompues.
- Annuler : transmet l’identifiant sélectionné à `TaskScheduler::cancel()`.
- Détails / résultats : affiche les paramètres et `resultJson` de la tâche.

## Sécurité et reprise

Aucune action de reprise automatique n’est offerte pour une tâche interrompue. Un nouvel audit doit être explicitement soumis via `AuditTaskService`, qui passe par `ScopedTaskGateway` et revérifie le périmètre autorisé. Cela évite de réexécuter aveuglément une ancienne cible ou une ancienne autorisation.

## Limites

La page présente jusqu’aux 1 000 tâches les plus récentes. Les résultats sont affichés en JSON brut pour cette version.
