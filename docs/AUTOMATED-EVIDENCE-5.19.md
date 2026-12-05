# ARGUS Professional 5.19.0 — Automated Evidence Collection

## Objectif

Les résultats produits par les audits Web et OpenAPI sont désormais enregistrés automatiquement dans le registre SQLite des preuves, en complément des constats.

## Format

Chaque preuve automatique est un document JSON UTF-8 versionné (`argus.audit-observation.v1`) contenant le moteur source, l'horodatage UTC, la cible, la catégorie, le titre, la sévérité, l'état, l'observation et la recommandation. Le dépôt calcule SHA-256 sur le contenu exact enregistré.

## Sécurité et périmètre

Les audits continuent d'exiger un projet actif et une autorisation explicite de la cible. Les messages de refus de périmètre, de révocation et d'annulation ne sont pas enregistrés comme preuves positives. Aucun endpoint supplémentaire n'est appelé pour collecter ces observations. L'analyse OpenAPI ne fait que télécharger le document de spécification.

## Limites

Cette version stocke des observations structurées dérivées des résultats des moteurs; elle ne capture pas encore les octets bruts complets des réponses HTTP/TLS. Les imports PCAP, HAR, captures d'écran et journaux, ainsi que l'extraction de preuves DNS et réseau, restent à développer. Une empreinte SHA-256 détecte une modification du contenu comparé à l'empreinte conservée, mais ne fournit pas à elle seule une preuve d'origine ou une signature numérique.
