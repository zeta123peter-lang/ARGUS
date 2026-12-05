# TLS Protocol Audit — 5.34.0

Le `ProtocolAuditor` lance une négociation TLS en lecture seule sur les ports connus : 443, 465, 636, 990, 993, 995 et 8443. Il collecte le protocole négocié, le nom de la suite cryptographique, sa taille, le sujet du certificat et sa date d’expiration.

Les observations concernant TLS 1.0/1.1, les certificats expirés et quelques noms de suites historiquement faibles sont classées `REVIEW_REQUIRED` avec sévérité `Medium`. Il s’agit d’une heuristique : la politique cryptographique complète dépend de la configuration de l’organisation et de la bibliothèque TLS.

La portée autorisée est revalidée par le flux d’orchestration avant l’appel du probe. Aucun identifiant n’est envoyé et aucune donnée applicative n’est modifiée.

**Limites connues :** le scanner se connecte à l’adresse IP, ce qui ne garantit pas l’envoi du SNI attendu ni la validation du SAN pour un nom DNS virtuel. Les erreurs de handshake ne sont pas encore catégorisées finement. La compilation et les tests doivent être exécutés sur Kali/Qt6.
