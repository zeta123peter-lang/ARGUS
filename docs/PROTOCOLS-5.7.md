# Couverture protocolaire 5.7.0

| Protocole | Port | Contrôle effectué | Limite |
|---|---:|---|---|
| SSH | 22 | Lecture de bannière | Pas d'énumération d'algorithmes |
| HTTP | 80/8000/8080 | HEAD et en-têtes via l'auditeur protocolaire | Pas de crawl |
| LDAP | 389 | Search RootDSE baseObject anonyme | Décodage BER partiel |
| SMB2/3 | 445 | SMB2 NEGOTIATE sans session/authentification | Pas d'accès partage |
| RDP | 3389 | TPKT/X.224 Connection Request et lecture de négociation | Pas de connexion utilisateur |

Les échanges SMB/RDP ne transmettent aucun identifiant et ne modifient pas l'état du service distant.
