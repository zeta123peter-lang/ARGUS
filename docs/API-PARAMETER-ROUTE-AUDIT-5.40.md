# ARGUS 5.40.0 — Analyse des paramètres et des routes API

## Contrôles documentaires

- Les paramètres au niveau du chemin et de l'opération sont fusionnés par couple `(in, name)`; la déclaration de l'opération prévaut.
- Chaque variable `{parameter}` d'un chemin est recherchée dans les paramètres déclarés `in=path`.
- Les paramètres de chemin sont vérifiés pour `required=true`.
- Les paramètres inline sans objet `schema` ni objet `content` sont signalés comme insuffisamment documentés.
- Les `requestBody` dont `required` est absent ou faux sont recensés comme facultatifs selon le contrat OpenAPI.
- Les noms de routes contenant des termes comme `admin`, `user`, `account`, `role`, `permission`, `payment`, `billing`, `tenant` ou `token` sont regroupés pour revue manuelle d'autorisation.

## États de constat

- `API_PATH_PARAMETER_UNDECLARED`
- `API_PATH_PARAMETER_NOT_REQUIRED`
- `API_PARAMETER_SCHEMA_MISSING`
- `API_REQUEST_BODY_OPTIONAL`
- `API_SENSITIVE_ROUTE_INVENTORY`

## Sécurité et limites

ARGUS ne déclenche aucun appel sur les routes inventoriées. L'outil ne résout pas les références `$ref`, ne charge pas les documents externes, ne valide pas exhaustivement les schémas et ne prend pas encore en charge YAML. L'analyse de nommage des routes est heuristique; elle ne démontre ni exposition ni défaut d'autorisation. Un paramètre non obligatoire ou un corps facultatif peut être parfaitement valide selon le contrat métier.

Le contrôle de périmètre est appliqué avant le téléchargement de la spécification et revérifié après la réponse. Les redirections ne sont pas suivies et la taille du document est bornée.

## Test

Le test `openapi_spec_audit_integration` utilise un serveur HTTP local et vérifie les paramètres de chemin manquants, `required=false`, l'absence de schéma, les corps facultatifs et l'inventaire lexical de routes sensibles, en plus des contrôles introduits en 5.39.
