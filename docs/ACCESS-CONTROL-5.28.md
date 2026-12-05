# Comptes et permissions — 5.28.0

## Première ouverture

Au premier démarrage, ARGUS demande de créer le premier administrateur. Le mot de passe doit comporter au moins 12 caractères, une majuscule, une minuscule et un chiffre. À chaque ouverture, une authentification est requise.

## Rôles

| Permission | ADMIN | ANALYST | VIEWER |
|---|---:|---:|---:|
| Consulter les données | Oui | Oui | Oui |
| Lancer les audits réseau/Web/API et résolution DNS | Oui | Oui | Non |
| Annuler une tâche | Oui | Oui | Non |
| Modifier le cycle de vie des constats et leurs preuves | Oui | Oui | Non |
| Exporter les rapports | Oui | Oui | Non |
| Gérer les comptes et les rôles | Oui | Non | Non |

## Sécurité des mots de passe

Les mots de passe ne sont pas stockés en clair. Le dépôt conserve un sel aléatoire de 192 bits, un dérivé PBKDF2-HMAC-SHA-256 (210 000 itérations) et le nombre d'itérations. Les comparaisons de dérivés utilisent une comparaison à temps constant pour les octets.

## Administration

Cliquer sur le bouton du compte connecté dans la barre supérieure (visible et activé pour ADMIN) pour créer un compte, changer un rôle, activer/désactiver un compte, changer son mot de passe ou afficher la liste des comptes. Le dernier administrateur actif ne peut pas être rétrogradé ni désactivé.

## Limites connues

Cette version apporte un contrôle d'accès local dans l'application. Elle ne fournit pas encore MFA, limitation des tentatives, verrouillage temporisé, fédération SSO, comptes centralisés, séparation multi-tenant ni coffre de secrets. Un utilisateur ayant un accès administrateur au système d'exploitation peut potentiellement manipuler le fichier SQLite ; protéger le poste et le fichier de données reste indispensable.
