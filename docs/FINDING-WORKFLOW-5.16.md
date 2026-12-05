# Gestion des constats — 5.16.0

## Modèle

Le résultat technique (`Finding`) reste immuable dans son dépôt historique. Les métadonnées de triage sont conservées séparément par une empreinte SHA-256 stable, calculée sur les champs cible, catégorie, titre, état technique et preuve après normalisation Unicode/espaces simples via `trimmed().toCaseFolded()`.

`finding_workflow` conserve le dernier état de traitement. `finding_workflow_events` conserve chaque changement dans une transaction SQLite, avec ancien/nouvel état, ancien/nouveau niveau de confiance, note, acteur et horodatage UTC.

## Qualification

- `UNVERIFIED` : observation pas encore examinée.
- `SUSPECTED` : indice nécessitant une reproduction.
- `CONFIRMED` : qualification confirmée par un analyste; ce choix n'est pas calculé par le moteur.

La sévérité technique et la confiance sont deux notions indépendantes. Un constat `High` n'est pas automatiquement `CONFIRMED`.

## Cycle de vie

`OPEN`, `IN_PROGRESS`, `ACCEPTED`, `RESOLVED`, `FALSE_POSITIVE`. Les transitions ne sont pas encore restreintes par un workflow de rôles; chaque modification est néanmoins historisée.

## Utilisation

1. Lancer une analyse sur une cible autorisée dans le projet actif.
2. Ouvrir Résultats et sélectionner une ligne.
3. Choisir « Gérer le constat sélectionné ».
4. Définir statut, confiance et note d'analyse.

La migration est additive et préserve les enregistrements existants. La clé d'empreinte peut changer si la preuve technique change : dans ce cas, le résultat est traité comme une observation distincte.
