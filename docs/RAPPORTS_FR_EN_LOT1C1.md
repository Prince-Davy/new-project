# 3.0 · lot 1C-1 — rapports clients en français et en anglais

Objectif : permettre à un consultant francophone de produire et remettre un rapport professionnel en anglais à un client international, indépendamment de la langue de son interface.

## Ce qui change pour l'utilisateur

- Dans le détail d'une analyse, un sélecteur **« Langue du rapport »** (Français / English) est placé à côté des téléchargements. Il s'applique au rapport HTML (et donc au PDF imprimé depuis le navigateur) et aux quatre exports CSV. L'interface reste en français ; le choix est gardé en mémoire le temps de la session, sans stockage (préférences persistantes : lot 1C-2).
- API : `?lang=fr` ou `?lang=en` sur `/api/v1/scans/{id}/report`, `vulnerabilities.csv`, `remediations.csv`, `dependencies.csv`, `osv-gaps.csv`. Sans paramètre : français, **octet pour octet identique à main `8db839c`**. Contrat strict, testé sur les cinq routes :

  | Requête | Résultat |
  |---|---|
  | aucun paramètre, `?lang=fr` | 200, français |
  | `?lang=en` | 200, anglais |
  | `?lang=`, `?lang`, `?lang=fr&lang=en`, `?lang=en&lang=en`, `?lang=de`, `?lang=EN`, `?lang=fr-FR`, `?lang=%20en` | 400, sans effet de bord |
- Fichier téléchargé : `…-en.html` / `…-en.csv` en anglais ; noms français inchangés.

## Architecture

| Élément | Rôle |
|---|---|
| `ReportLanguage` (core) | Langue d'un rendu, portée limitée à un appel (`render(lang, travail)`), toujours restaurée, français par défaut. `parse` n'accepte que `fr` et `en`. |
| `ReportText.t(clé, français, valeurs…)` | Le français reste écrit à l'endroit où il est utilisé (source unique, diff lisible) ; les autres langues sont cherchées par clé. Les valeurs `{0}` sont insérées sans traduction. |
| `ReportText.stored(clé, valeurs…)` | Les phrases que l'analyse **enregistre** (avertissements, recommandations, source de sévérité CVSS) sont écrites depuis des modèles centraux, en français comme avant. |
| `ReportText.fromReport(texte)` | À l'affichage en anglais, **seul ce que le catalogue connaît explicitement passe sans marque** : phrase enregistrée reconnue → traduite avec ses valeurs d'origine ; anglais historique listé (≤ 2.2, client OSV) ou valeur technique listée (`OSV database_specific`…) → affiché tel quel. Tout autre texte, avec ou sans accent (« Rapport incomplet », « Action requise »), est **conservé et signalé** (`<span class='original'>`, souligné en pointillé, note « original wording, not translated ») ; son attribut `lang` vaut `fr` quand le texte est reconnaissable comme français, sinon il est laissé vide (langue indéterminée), jamais deviné comme anglais. |
| `ReportCatalog` | 204 libellés et 19 phrases enregistrées en anglais. Ajouter une langue = ajouter une table ; aucun service externe, aucune dépendance, hors ligne. |

Écart assumé par rapport à l'étude 1C : l'étude prévoyait d'ajouter des codes de message dans le JSON des rapports. Ce n'est pas nécessaire. Les phrases enregistrées sont produites par les mêmes modèles que ceux qui servent à les reconnaître, donc **aucun champ n'est ajouté** : les rapports JSON enregistrés sont inchangés et aucune intégration n'est touchée. La reconnaissance des textes historiques fonctionne sur les rapports existants sans migration.

## Ce qui ne change jamais avec la langue

Identifiants CVE/GHSA/OSV, coordonnées Maven/Gradle, versions installées et candidates, scores CVSS/EPSS, données CISA KEV, statuts et codes (`CHECKED`, `P0`, `EXPLOITATION_OBSERVEE_CISA`, `INCONNU`…), priorités, résultats de vérification, commandes, chemins, **blocs de code à copier** (y compris leurs commentaires), résumés des sources externes (OSV), nom du projet. Le test R4 compare ces données métier entre FR et EN sur 12 rapports réels ; R5 compare chaque cellule de données des CSV.

Les seuls changements de forme dans l'anglais : séparateurs de pourcentage (`12,3 %` → `12.3%`), typographie (`Java : …` → `Java: …`) et pluriels réels (`1 dependency`, `2 dependencies`, `all components were queried`) au lieu de « (s) ». Les gains estimés restent au conditionnel (« is estimated to address 29 of 142 advisories »).

## Compatibilité

- Les anciens rapports ne sont jamais réécrits à la lecture (R10 : dossier de données identique avant et après les 110 téléchargements).
- Rapports v2.3.2 et lot 1 réels, PetClinic 28ea39c et un rapport fabriqué (texte inconnu, balises et guillemets hostiles) : tous rendus dans les deux langues.
- CSV : BOM UTF-8 conservé, protection contre les formules conservée, colonnes et données identiques ; seuls l'en-tête et les cellules de libellé changent en anglais (vulnérabilités : colonnes 5 et 16 ; remédiations : 16 ; non interrogées : 5 et 6).
- Les trois distributions (standard, java-patch, consultation) servent les deux langues (R9) ; les nouvelles classes sont dans le module core.

## Évaluation de la qualité du rapport client (PetClinic réel, PDF A4)

| Critère | Constat | Statut |
|---|---|---|
| Lisibilité de la synthèse dirigeant | Page 1 : 5 indicateurs, synthèse, priorités opérationnelles, KEV et EPSS, couverture. | Conforme |
| Hiérarchie des risques | Priorités : KEV, puis EPSS ≥ 10 %, puis plan Spring Boot. | Conforme |
| Actions prioritaires | Liste numérotée de 5 décisions, avec un avertissement : rien n'est validé automatiquement. | Conforme |
| Estimation ou mesure | « estimate after applying », « indicative », « not validated » explicites. | Conforme |
| Limites et périmètre | Section dédiée ; P0–P3 expliqués ; ni test d'intrusion ni attestation. | Conforme |
| Analyses partielles | Bloc de couverture + avertissement ; scores masqués si incomplet. | Conforme |
| Tableaux à l'impression | **Défaut existant sur main** : 2 blocs Gradle `<pre>` plus larges que la page (1 566 px pour 1 280), d'où une réduction automatique de toute la page imprimée. Aucun texte perdu (R11 : 0 mot hors page, 0/492 ligne de code tronquée). | À corriger séparément |
| Coupures de page | 43 pages FR / 41 EN ; aucun texte tronqué. Répétition des en-têtes de tableau en haut de page : non mesurée. | À vérifier |
| Graphiques et légendes | Pas de graphique dans le rapport ; gravités données en texte. | Sans objet |

Proposition séparée (hors 1C-1, pour garder le français identique octet pour octet) : une ligne dans le CSS d'impression, `pre{white-space:pre-wrap;overflow-wrap:anywhere}`. Les commentaires des blocs de code restent en français dans le rapport anglais, puisque le code doit rester identique ; un choix de langue des commentaires est possible au lot 1C-3.

## Tests

- `tests/report_i18n_1c1.py`, écrit avant la modification : **19/86 avant, 86/86 après** (PR initiale). Contre-audit : R3, R6, R7 et R8 renforcés (textes sans accent, contrat strict sur les 5 routes, 8 charges d'injection de formules CSV vérifiées cellule par cellule en FR et EN) : **75/88 sur `d3b4415`, 92/92 après correction**, sans régénérer les 55 empreintes françaises. Compatible Python 3.10. Il couvre R1 (français = main), R2 (`?lang=fr` = défaut), R3 (aucun résidu français hors données, passages signalés et code), R4 (données métier FR = EN), R5 (CSV), R6 (langues refusées), R7 (texte inconnu signalé), R8 (accents, UTF-8, échappement), R9 (3 distributions), R10 (aucune réécriture, aucun appel réseau, aucune ressource externe), R11 (PDF FR et EN dans Chrome), R12 (sélecteur dans l'interface). Dans `test.sh` sans navigateur ; dans le job navigateur de la CI avec PDF.
- `ReportI18nTests` : parité FR/EN de chaque clé (mêmes paramètres, mêmes balises, mêmes colonnes CSV), aller-retour des 19 phrases enregistrées avec caractères spéciaux, repli, portée et restauration de la langue.
- Non-régression : `test.sh` complet, isolation 1B 162/162, navigateur P10 94/94, web 100/100.
