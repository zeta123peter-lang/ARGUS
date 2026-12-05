# ARGUS 5.15.0 — Audit de spécification OpenAPI

## Fonctionnement
L'analyste fournit une URL HTTP/HTTPS précise vers un document OpenAPI JSON. ARGUS exige un projet actif et une autorisation exacte pour le nom d'hôte. Le worker télécharge uniquement ce document, sans suivre de redirection ni appeler les opérations décrites.

Le corps est plafonné à 1 Mio par défaut (plafond interne 4 Mio), le délai est borné et l'annulation est coopérative. Le dépôt SQLite du périmètre est ouvert séparément dans le thread de travail. L'autorisation est contrôlée avant et après le téléchargement; une révocation invalide les résultats.

## Contrôles documentaires
- reconnaissance OpenAPI 3.x / Swagger 2.0 JSON;
- inventaire des chemins et méthodes;
- présence des `operationId` et `summary`;
- déclaration des `securitySchemes` (OpenAPI 3) ou `securityDefinitions` (Swagger 2);
- déclaration des `servers` pour OpenAPI 3.

## Limites
YAML non pris en charge. Pas de résolution de `$ref`, pas de validation complète du schéma, pas de tests d'authentification/autorisation, pas d'appel aux endpoints, pas de fuzzing. Un document incomplet peut produire des constats documentaires qui ne reflètent pas le comportement réel du service. Une absence de définition de sécurité dans le fichier n'établit pas qu'une API est accessible anonymement.

## Validation
Le test d'intégration utilise un serveur TCP local et vérifie la reconnaissance du document, l'inventaire et le refus avant requête. Il doit être exécuté avec CTest sur un environnement Qt 6 de développement.
