# Synthèse dirigeant — document FR/EN (PR 2)

La synthèse dirigeant est un document HTML autonome, en français ou en anglais, imprimable en A4 depuis le navigateur.
Elle tient en 1 page quand les vulnérabilités ne sont pas vérifiées, en 2 pages sinon. Elle est rendue par
`ExecutiveSummaryHtml.render(scan, langue)` à partir du modèle `ExecutiveSummary` (`docs/SYNTHESE_DIRIGEANT_MODELE.md`).
Le rapport technique et les 4 exports CSV ne changent pas.

## Accès

| Élément | Valeur |
|---|---|
| Route | `GET /api/v1/scans/{id}/summary`, opération `REPORT_EXPORT` (rôle Lecteur), mappée explicitement et non par le repli des lectures |
| Langue | `?lang` strict, comme le rapport : absent ou `fr`, `en` ; vide, sans valeur, répété ou inconnu donne 400 |
| Erreurs | identifiant non UUID : 400 ; scan absent : 404 ; sans session : 401 ; autre méthode : refusée |
| Fichier | `legacyguard-<id>-summary.html`, ou `legacyguard-<id>-en-summary.html` en anglais ; `text/html; charset=utf-8` |
| Distributions | standard, java-patch et consultation (module `core`) |
| Interface | lien « Synthèse dirigeant (A4) », placé avant le rapport technique, qui suit la langue de rapport choisie |
| Réseau | aucune requête : pas de script, ni police, ni image, ni lien à charger ; styles en ligne |

Le PDF s'obtient par l'impression du navigateur. Aucun moteur PDF n'est ajouté côté serveur.

## Contenu

**Page 1 : décider.** Elle contient, dans l'ordre :

- l'en-tête : projet, date, identifiant court, et badge d'état écrit en toutes lettres ;
- « En bref » ;
- 4 cartes de risques mesurés : KEV, critiques, élevées, EPSS ≥ 10 % hors KEV ;
- la couverture de l'analyse ;
- les décisions dans l'ordre du modèle, chacune avec son échéance, son effet attendu et sa validation ;
- la preuve de correction en trois constats ;
- les limites.

**Page 2 : l'équipe technique.** Elle contient :

- les trajectoires, en projections bornées et seulement en couverture complète ;
- les 8 composants prioritaires, en coordonnées complètes ;
- les composants non vérifiés ;
- le vocabulaire ;
- les annexes.

**Pied de page.** Il porte l'identifiant complet de l'analyse et la pagination, sur chaque page.

## Règles d'affichage

- **Inconnu, jamais zéro.**
  - Sans vérification : « — non vérifié », aucune valeur, aucune page 2.
  - Catalogue indisponible : « — non évalué ».
  - Compteurs incohérents : « inconnu : compteurs annoncés X / Y pour un inventaire de Z ».
  - Couverture partielle ou non mesurée : « au moins ».
- **Projections bornées.** Chaque effet chiffré porte la mention « Projection bornée », en italique. Le tableau des
  trajectoires précise : « 0 CVE KEV identifiée restante » ne signifie pas « 0 vulnérabilité future ».
- **Incohérence.** Une trajectoire en désaccord avec son plan est affichée « retenue », sans aucun chiffre. La
  décision « Faire examiner l'incohérence » remplace alors la décision chiffrée.
- **Preuve.** Les trois constats sont affichés : nouvelle analyse comparable « non documentée », compilation « non
  vérifiée », tests « non vérifiés ». Une nouvelle analyse sans preuve n'est jamais présentée comme une correction.
- **Vocabulaire.** Aucun mot rassurant (sécurisé, conforme, sans risque, corrigé, traité) ni pourcentage, en dehors
  du seuil EPSS.
- **EPSS.** La carte « EPSS ≥ 10 % hors KEV » exclut les avis liés au catalogue KEV. Sans catalogue KEV, cette
  exclusion est impossible : la carte devient « EPSS ≥ 10 % tous avis », avec la mention « exclusion KEV non
  évaluée » (champ `epss.kevExclusion` du modèle : `APPLIED` ou `NOT_EVALUATED`).
- **Bloc candidat sans parent Spring Boot.** Si aucune cible de parent n'est proposée, le bloc est présenté comme des
  surcharges seules : « parent Spring Boot 2.6.3 inchangé », ou « sans parent Spring Boot identifié ni changement de
  parent ». Aucune migration n'est inventée.
- **Causes multiples.** Elles sont écrites avec leurs nombres dès la page 1 (« plusieurs causes : 3 × version
  absente, 2 × requête OSV en échec »). Le document ne renvoie jamais à une page qu'il n'a pas. Les trois constats de
  preuve figurent sur chaque document, même d'une seule page.
- **Simulation.** Un cas simulé est marqué « DÉMONSTRATION SIMULÉE » dans le document lui-même. Cette marque est
  réservée aux tests : l'API ne la pose jamais.

## Tests

- **`ExecutiveSummaryHtmlTests`**, sans navigateur. Il vérifie :
  - le catalogue FR/EN complet, avec les mêmes paramètres dans les deux langues ;
  - les règles de contenu sur les 16 cas × 2 langues ;
  - les mêmes chiffres en FR et en EN ;
  - l'échappement du nom de projet ;
  - la route en standard et en consultation : rôles, langue, UUID, scan absent, absence de session, en-têtes, aucun
    fichier écrit, aucun appel OSV.
- **`tests/executive_summary_print.py`**, dans Chrome, en CI. Il imprime les 32 documents en PDF A4 et vérifie :
  - le nombre de pages et la fin de la page 1 ;
  - l'identifiant sur chaque page ;
  - les quatre bords : chaque mot dans la zone de contenu, le pied de page seul dans la marge basse ;
  - chaque cellule de tableau, mise en page comme à l'impression, contient son texte (aucun chevauchement) ;
  - un autotest négatif (l'ancien défaut de colonne trop étroite doit être détecté) et une version très longue ;
  - l'absence de réduction de la page ;
  - les coordonnées entières ;
  - la marque de simulation ;
  - les tailles de police, le contraste WCAG ≥ 4,5 et la hiérarchie des titres ;
  - l'absence de requête externe.

  Ces mesures ne valent pas conformité WCAG globale.
- **`ExecutiveSummaryCases`** construit les 16 cas, réels ou dérivés en mémoire de fixtures réelles, et écrit leurs
  documents (`build/executive-summary/`).
- **Le test de compréhension S14** (3 lecteurs, 120 secondes) se fera avant le premier audit client.
