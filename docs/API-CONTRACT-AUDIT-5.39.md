# ARGUS 5.39.0 — Audit du contrat API

## Contrôles ajoutés
- Calcule l'exigence de sécurité documentaire effective : `security` de l'opération si présent, sinon héritage du `security` racine. Un tableau vide `security: []` désactive explicitement l'héritage pour l'opération.
- Signale les opérations sans exigence de sécurité déclarée avec `API_OPERATION_NO_SECURITY`. Il s'agit d'un constat documentaire, pas d'une preuve d'accès sans authentification.
- Dénombre les opérations `PUT`, `PATCH` et `DELETE` sous `API_WRITE_METHODS_DECLARED`. Elles ne sont jamais exécutées.
- Signale les références externes détectées sans les résoudre. Cela évite des requêtes secondaires non autorisées et des chargements arbitraires.

## Sécurité d'exécution
L'audit télécharge uniquement l'URL de spécification fournie explicitement, exige le ScopeGuard, vérifie de nouveau le périmètre après le téléchargement, ne suit pas les redirections, limite la taille et le délai, et respecte l'annulation. Aucun endpoint décrit dans `paths` n'est appelé.

## Limites restantes
- JSON uniquement; YAML non pris en charge.
- Les `$ref` locaux et distants ne sont pas résolus.
- Pas de validation complète du schéma OpenAPI ni de contrôle de cohérence de tous les paramètres.
- Pas de tests actifs d'authentification, d'autorisation, d'IDOR/BOLA ou de logique métier.
- Les résultats décrivent la spécification, pas nécessairement le comportement réel de l'API.

## Validation attendue
Le test `openapi_spec_audit_integration` utilise un serveur HTTP local et vérifie la reconnaissance, l'inventaire, l'héritage de sécurité, la surcharge `security: []`, l'inventaire des méthodes d'écriture et le refus hors périmètre. Exécuter CTest sur un environnement Qt 6.
