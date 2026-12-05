# Validation des trames protocolaires — 5.36.0

## SMB2
Contrôle du préfixe de session NetBIOS, de la longueur annoncée, de la signature SMB2, de la taille d'en-tête, de la commande NEGOTIATE et du bit de réponse serveur.

## RDP
Contrôle de la version TPKT, de la longueur totale, de l'indicateur X.224 et de la longueur du bloc de négociation RDP.

## LDAP
Contrôle de l'enveloppe BER LDAP, des longueurs définies, des limites de taille et de certaines formes BER non canoniques.

## Sécurité et interprétation
Les réponses incohérentes sont classées INVALID_FRAME et ne sont pas interprétées comme des négociations fiables. Les sondes restent pré-authentification et en lecture seule. Les validations syntaxiques ne démontrent ni l'exploitabilité ni l'absence de vulnérabilité.
