# Service fingerprinting & transport review — 5.37.0

## Identification

Les bannières sont limitées en taille et interprétées comme des indices déclaratifs. Une chaîne de version n'est pas une preuve de version installée ni de vulnérabilité. Les bannières SSH ne permettent pas d'énumérer les algorithmes négociables.

## Examen du transport

ARGUS ajoute des observations `REVIEW_REQUIRED` de sévérité Low pour FTP (21), Telnet (23), SMTP (25), HTTP (80/8000/8080), POP3 (110), IMAP (143) et LDAP (389). Ces ports sont conventionnellement associés à des protocoles sans TLS implicite. Certains protocoles proposent STARTTLS/STLS ou peuvent être placés derrière un proxy TLS. Le résultat n'affirme donc jamais que le chiffrement est absent : il demande une vérification côté serveur.

## Sécurité opérationnelle

Les contrôles restent non authentifiés et en lecture seule. Aucun mot de passe, commande d'administration, requête d'écriture ou charge d'exploitation n'est envoyé. Le contrôle de périmètre est réévalué avant chaque sonde par le moteur d'audit.

## Validation

Les tests unitaires couvrent la classification des bannières et les règles de revue transport. L'exécution de la compilation et de CTest doit être effectuée avec Qt 6 installé.
