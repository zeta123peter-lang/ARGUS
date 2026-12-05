# ARGUS — Projets, actifs et périmètres (5.9.1)

## Modèle de données

- `projects`: identité, description, propriétaire, état et horodatages UTC.
- `assets`: actifs rattachés à un projet, cible exacte, type, environnement et notes.
- `scope_entries`: autorisation ou exclusion explicite d'une cible exacte pour un projet.

Les tables sont créées dans la base SQLite ARGUS existante. Les clés étrangères et contraintes d'unicité empêchent les actifs orphelins et les doublons de cible au sein d'un projet.

## Politique de périmètre

Le contrôle est **refus par défaut**. `NotConfigured` signifie qu'aucune autorisation explicite n'existe et ne doit jamais être interprété comme une autorisation. Une entrée `Denied` bloque la cible. Une entrée `Allowed` n'autorise que la cible exacte enregistrée.

Cette version accepte uniquement les adresses IP et noms d'hôtes exacts. Les URL, chemins, ports, jokers, sous-domaines génériques et CIDR sont volontairement rejetés. Le support CIDR devra être ajouté avec des tests dédiés avant de l'utiliser.

## Limitation importante

Le dépôt est initialisé par l'application, mais le moteur de scan historique n'est pas encore relié à `authorizeTarget()`. Ne pas considérer l'interface actuelle comme un contrôle d'accès au périmètre suffisant. La prochaine intégration devra rendre ce contrôle obligatoire au niveau du service d'orchestration, avant toute création de tâche ou connexion réseau.

## Validation

Le test `project_asset_scope_integration` couvre l'initialisation SQLite, la création et la lecture d'un projet, l'ajout et la suppression d'un actif, l'état sans règle, l'autorisation explicite, le refus explicite et le rejet d'URL/CIDR.

Compilation et exécution CTest doivent être réalisées sur Kali avec Qt 6 et le plugin SQLite installés.
