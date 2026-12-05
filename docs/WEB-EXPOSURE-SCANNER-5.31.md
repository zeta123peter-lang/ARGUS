# Scanner d'exposition Web — 5.31.0

## Fonctionnement
Le scanner complète le contrôle HTTP initial par sept requêtes GET ciblées, sur la même origine que l'URL explicitement autorisée. Il ne suit aucune redirection. Il reconnaît les ressources par signature (et non par le seul code HTTP 200) :

- `/.git/HEAD` : contenu `ref: refs/...`;
- `/.env` : lignes de variables `NOM=...`;
- `/config.php.bak` : marqueurs PHP/configuration;
- `/backup.zip` : signature ZIP;
- `/swagger.json` et `/openapi.json` : clés de spécification;
- `/server-status` : marqueurs Apache server-status.

## Protection des données et du périmètre
- Réponse inspectée en mémoire, taille limitée à 8 Kio par défaut (maximum 32 Kio).
- Le corps de réponse n'est jamais copié dans la preuve du constat.
- Le périmètre est contrôlé avant et après chaque requête.
- Annulation prise en compte; redirections non suivies.
- Les URL de test sont construites à partir de l'origine de la cible, sans changer d'hôte.

## Interprétation
Un résultat positif indique qu'une ressource connue semble publiquement accessible. Il doit être confirmé manuellement dans le contexte du propriétaire du système. Un résultat négatif ne signifie pas que le site est exempt de vulnérabilités.

## Limites actuelles
Les tests SQLi, XSS, SSRF, traversal, authentification et contrôle d'accès sont planifiés dans des modules distincts avec profils passifs et actifs explicitement activés. Cette version ne les prétend pas implémentés.
