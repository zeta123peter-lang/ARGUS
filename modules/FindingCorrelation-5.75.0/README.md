# ARGUS Finding Correlation 5.75.0

Moteur C++20 de corrélation prudente entre constats de plusieurs scanners.

- Clé de corrélation : actif + endpoint exact + CWE (ou titre normalisé si CWE absent).
- Origines des scanners conservées comme provenance.
- Fusion des niveaux de sévérité/confiance/vérification en retenant le niveau le plus élevé.
- Fusion des preuves sans supprimer les éléments distincts; déduplication par SHA-256 quand disponible.
- États de cycle de vie : NEW, PERSISTENT, RESOLVED et REAPPEARED, comparés aux deux audits précédents.
- Aucun constat n'est supprimé par le moteur; les données d'entrée restent inchangées.

La corrélation est volontairement conservatrice : un endpoint différent ou un CWE différent reste un constat distinct. Elle ne prouve pas l'exploitabilité et ne remplace pas une validation humaine.
