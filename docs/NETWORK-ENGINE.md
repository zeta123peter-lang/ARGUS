# Moteur réseau 5.6.0

## Contrôles implémentés
- TCP connect avec états OPEN, CLOSED et FILTERED_OR_SILENT.
- Bannière opportuniste (lecture uniquement si le serveur envoie spontanément des données).
- TLS sur ports TLS connus: CN, expiration, version négociée, cipher et bits.
- DNS UDP sur port 53 avec requête minimale; silence non interprété comme fermeture.
- Annulation coopérative entre sondes, avec traitement des événements Qt; une opération socket en cours reste bornée par son timeout.

## Couverture partielle / non implémentée
Les échanges de négociation SSH/SMB/RDP/LDAP, l'inventaire complet des algorithmes SSH, les requêtes DNS RR ciblées et les tests UDP spécifiques SNMP/NTP ne sont pas présents dans cette version. Les mentions de service basées sur le port ne prouvent pas l'identité réelle du service.
