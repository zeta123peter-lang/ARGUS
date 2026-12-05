# Analyse protocolaire 5.35.0

## SSH
La sonde lit uniquement la bannière initiale, bornée à 512 octets. Elle signale SSH-1 comme obsolète et rappelle que l'identification d'une bannière SSH-2 ne fournit pas la liste des algorithmes négociés.

## SMB2
Après une requête NEGOTIATE sans authentification, ARGUS vérifie l'en-tête SMB2 et la taille de la structure de réponse. Il relève le dialecte, les bits de signature (activée/requise) et les indicateurs de capacités de chiffrement, multi-channel et large-MTU lorsqu'ils sont présents. Les valeurs annoncées ne garantissent pas l'état des sessions authentifiées.

## RDP
ARGUS interprète la réponse X.224 et le champ selectedProtocol de RDP_NEG_RSP : 0 (RDP standard), 1 (TLS), 2 (CredSSP/NLA), 4 (RDSTLS) et 8 (HYBRID_EX). La sonde n'effectue aucune authentification.

## LDAP
La requête RootDSE anonyme existante reste une collecte limitée de métadonnées. Un lecteur TLV BER borné extrait les noms des attributs ciblés et évite la simple recherche de sous-chaînes. Les ACL et la politique d’accès anonyme ne sont pas auditées.

## Autorisation et sécurité
Exécuter uniquement sur les systèmes explicitement autorisés. Les sondes sont pré-authentification et en lecture seule. Les constats `REVIEW_REQUIRED` nécessitent une vérification manuelle.
