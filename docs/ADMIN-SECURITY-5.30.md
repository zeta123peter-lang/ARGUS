# Centre de sécurité administratif — 5.30.0

La page « Sécurité administrative » est visible uniquement pour un compte ADMIN. Elle fournit trois vues : comptes utilisateurs, matrice des permissions et journaux de sécurité.

## Opérations
- Modifier le rôle d'un autre compte.
- Activer ou désactiver un autre compte.
- Empêcher l'administrateur connecté de modifier ou désactiver son propre compte depuis cette page.
- Consulter les événements de connexion récents.
- Exporter les événements d'authentification et les événements administratifs au format `argus.security-log.v1`.

Les contraintes de dernier administrateur actif restent appliquées par `AuthRepository`.

## Modèle d'autorisation
La matrice affiche les règles codées par `AuthSession::can()`. ADMIN dispose de toutes les permissions ; ANALYST dispose des permissions d'audit, d'annulation, de gestion des constats et d'export ; VIEWER dispose de la lecture seule. `admin.manage` est refusée aux rôles non ADMIN.

## Limites de sécurité
La page n'offre pas de révocation de sessions actives : la version actuelle ne maintient pas de registre de sessions avec identifiants révocables. Les changements de rôle ou de statut prennent effet à la prochaine authentification. Une prochaine étape devra introduire un registre de sessions et une vérification périodique côté application.
