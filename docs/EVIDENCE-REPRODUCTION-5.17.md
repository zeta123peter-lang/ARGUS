# Evidence & Reproduction — 5.17.0

Chaque preuve est rattachée à un constat par son empreinte stable (`FindingWorkflowRepository::fingerprint`). Le dépôt conserve le type, le résumé, le texte probant, les étapes de reproduction, une recommandation, l'acteur et l'horodatage UTC.

Le dépôt calcule SHA-256 sur les octets UTF-8 du texte probant. Cette empreinte permet de détecter une altération ultérieure du texte stocké ; elle ne constitue pas une signature, une chaîne de confiance ou une preuve d'origine. Les preuves binaires, captures d'écran réelles, fichiers PCAP et pièces jointes ne sont pas encore prises en charge.

Les étapes de reproduction sont des notes documentaires saisies par l'analyste. Elles ne déclenchent aucune opération réseau. Toute future reproduction active devra passer par le contrôle de périmètre du projet et disposer d'un consentement explicite.

Limites : pas de collecte automatique depuis les moteurs, pas de signature cryptographique par clé, pas de chaîne de conservation inviolable, pas de vérification indépendante de la correction.
