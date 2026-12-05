# Sécurité des comptes — 5.29.0

## Verrouillage des connexions
La table `argus_login_throttle` conserve les échecs par identifiant. Après cinq échecs consécutifs, le compte est bloqué pendant quinze minutes. La date d’expiration est persistée dans SQLite : fermer puis relancer ARGUS ne réinitialise pas le délai. Une authentification réussie supprime le compteur. Les événements `LOGIN_SUCCESS`, `LOGIN_FAILURE` et `LOGIN_BLOCKED` sont conservés dans `argus_auth_events`.

## Historique administratif
Les administrateurs peuvent consulter les 200 derniers événements de connexion depuis le menu du profil. Les créations et modifications de comptes sont aussi écrites dans le journal général des événements.

## Expiration de session
L’interface ferme la session après quinze minutes sans événement clavier, souris, molette ou tactile. L’expiration ferme la fenêtre ; la suspension, l’annulation ou la reprise des tâches déjà envoyées à l’ordonnanceur n’est pas implémentée dans cette étape.

## Contrôles à réaliser avant production
- Ajouter une limitation complémentaire par adresse IP et un délai progressif.
- Stocker les secrets et la base dans un répertoire aux permissions système strictes.
- Vérifier la gestion des sessions/tâches à la fermeture.
- Effectuer une revue cryptographique et de sécurité indépendante.
- Exécuter la compilation et toute la suite CTest sur Kali et Windows.
