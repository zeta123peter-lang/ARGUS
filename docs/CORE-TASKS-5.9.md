# ARGUS Core — tâches 5.9.0

## Cycle de vie

`QUEUED -> RUNNING -> SUCCEEDED | FAILED | CANCELLED`

Au démarrage, toute tâche qui était `RUNNING` est marquée `INTERRUPTED`. Les tâches `QUEUED` restaurées sont replacées dans la file après enregistrement des gestionnaires et appel à `initialize()`. Une tâche `INTERRUPTED` exige une décision explicite de l'opérateur ; aucune relance automatique n'est effectuée.

## Exécution

`TaskScheduler` utilise un `QThreadPool` dédié, limité à 1–16 workers. La file interne trie d'abord par priorité décroissante, puis par date de création croissante. Chaque gestionnaire reçoit le `TaskRecord`, un `CancellationTokenPtr` et un callback de progression. Les gestionnaires doivent vérifier régulièrement `token->isCancelled()` lors des opérations longues.

Les mises à jour d'interface ne doivent jamais être faites depuis un gestionnaire. Les callbacks de progression et de fin sont repassés au thread du planificateur par `QMetaObject::invokeMethod(..., Qt::QueuedConnection)`.

## Persistance SQLite

`TaskRepository` utilise une connexion nommée unique par opération. La requête est préparée et les valeurs sont liées. Les connexions ne sont jamais conservées dans le scheduler ni partagées entre threads. Le timeout SQLite est fixé à 5 secondes.

## Exemple d'intégration

```cpp
Argus::TaskScheduler scheduler(
    QDir::homePath() + "/.argus-professional/tasks.sqlite3", 2);

scheduler.registerHandler("example.echo",
    [](const Argus::TaskRecord &task,
       const CancellationTokenPtr &cancel,
       const Argus::TaskScheduler::ProgressCallback &progress) {
        if (cancel->isCancelled())
            return Argus::TaskExecutionResult{false, "Cancelled", {}};
        progress(50, "Processing payload");
        Q_UNUSED(task);
        progress(100, "Complete");
        return Argus::TaskExecutionResult{true, "Complete", {}};
    });

QString error;
if (!scheduler.initialize(&error)) { /* traiter l'erreur */ }
const QString id = scheduler.submit("example.echo", {{"sample", true}}, 10, &error);
```

## Non inclus à ce stade

- dépendances entre tâches ;
- répétition planifiée, reprises automatiques et backoff ;
- verrouillage multi-processus ;
- résultats structurés persistés au-delà du message et de l'erreur ;
- migration du worker de scan GUI existant.
