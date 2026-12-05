# ARGUS Professional 5.13.0 — moteur d’audit Web initial

## Fonctionnalités réellement implémentées

- Validation des URL HTTP/HTTPS sans identifiants intégrés.
- Requête HTTP `HEAD` non destructive avec délai maximal configurable.
- Redirections manuelles : aucune destination n’est suivie automatiquement.
- Observation du statut HTTP et de l’en-tête `Server`.
- Contrôles de présence de Content-Security-Policy, X-Content-Type-Options, Referrer-Policy, Permissions-Policy et HSTS (HTTPS).
- Lecture des dates de validité, du sujet et de l’émetteur du certificat TLS lorsque Qt fournit le certificat pair.
- Contrôle de périmètre exact sur le nom d’hôte avant la requête et après sa fin. Si l’autorisation est retirée, les résultats sont ignorés.
- Enregistrement des constats via le dépôt SQLite de l’application.
- Test d’intégration local HTTP et tests de refus/révocation du périmètre.

## Limites importantes

- Ce moteur est un audit initial de configuration, pas un scanner de vulnérabilités complet.
- Il ne réalise pas de tests SQLi, XSS, SSRF, d’authentification, de contrôle d’accès ou de fuzzing.
- `HEAD` ne reflète pas toujours les en-têtes d’une réponse `GET` et certains serveurs le refusent ou le traitent différemment.
- La politique d’autorisation est exacte au niveau du nom d’hôte; le schéma, le port et le chemin ne sont pas des entrées distinctes du registre de périmètre à ce stade.
- L’audit est synchrone dans cette version et peut immobiliser brièvement l’interface, au plus pendant le délai configuré. Une exécution asynchrone est requise avant usage à grande échelle.
- Les contrôles d’en-têtes indiquent une absence observée, pas une preuve d’exploitabilité. Les faux positifs doivent être revus manuellement.
- La compilation et les tests doivent être exécutés sur une machine disposant de Qt 6 et du plugin SQLite.

## Validation

```bash
./scripts/build-kali.sh
```

Le script configure CMake, compile avec deux tâches parallèles et lance CTest. Ne considérer cette version comme validée qu’après réussite locale de la compilation et de tous les tests.
