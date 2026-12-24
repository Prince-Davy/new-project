# Synthèse dirigeant — modèle de calcul (PR 1)

`ExecutiveSummary.forScan(scan)` calcule, à partir d'un scan enregistré et des plans existants (`SpringBootPlan`,
`OverrideSnippets`), tout ce que la synthèse dirigeant affichera : des codes et des nombres, sans aucun texte.
Le calcul est pur et déterministe. Il ne fait aucune requête réseau, n'écrit aucun fichier et ne modifie pas le scan.
Cette PR n'ajoute ni route, ni bouton, ni HTML, ni nouvelle sortie : le document FR/EN arrive en PR 2.

## Couverture

L'état se décide dans cet ordre ; la première règle remplie l'emporte. Le dénominateur est toujours l'inventaire
réel (`components`), jamais un total annoncé plus petit.

| Ordre | État | Condition |
|---|---|---|
| 1 | `UNMEASURED` | `osvCoverage` absent ou indisponible (archive antérieure à la mesure) |
| 2 | `UNVERIFIED` | `NOT_CHECKED`, 0 composant interrogé ou inventaire vide |
| 3 | `PARTIAL` | statut autre que `CHECKED`, total annoncé différent de l'inventaire, interrogés < inventaire, ou au moins une lacune |
| 4 | `COMPLETE` | `CHECKED`, inventaire entier interrogé, sans lacune |

Les causes sont tirées des motifs existants :

| Cause | Motifs |
|---|---|
| `OFFLINE` | `NOT_REQUESTED` |
| `OSV_UNREACHABLE` | `OSV_REQUEST_FAILED`, `OSV_INVALID_RESPONSE`, `NOT_ATTEMPTED_AFTER_FAILURE`, `OSV_PAGINATION_LIMIT` |
| `INVENTORY_NOT_QUERYABLE` | `MISSING_COORDINATES`, `MISSING_VERSION`, `UNSUPPORTED_ECOSYSTEM` |
| `QUERY_LIMIT` | `QUERY_LIMIT` |

Sans motif enregistré, la cause vaut `INVENTORY_MISMATCH` (total annoncé ≠ inventaire), `OSV_RESPONSE_INCOMPLETE`
(statut `PARTIAL` alors que tout a été interrogé) ou `UNAVAILABLE`. Plusieurs familles de motifs donnent `MULTIPLE`.

## Comptes mesurés

- **Avis distinct** : identifiant OSV d'un avis non retiré.
- **Occurrence** : triplet identifiant × coordonnée × version. Les doublons exacts sont fusionnés.
- **Gravité** : la plus haute parmi les enregistrements. `MODERATE` compte comme `MEDIUM`, et une valeur absente ou
  inconnue donne `UNKNOWN`.
- **CVE KEV** : un alias présent dans le relevé KEV de l'analyse. Une CVE compte une fois, quels que soient ses
  identifiants OSV ou ses composants.
- **EPSS** : le score maximal sur les alias, pour les avis non KEV. Un avis sans score est compté à part
  (`withoutScore`), jamais comme un score nul.
- **Qualificatif** : `EXACT` en couverture complète, `AT_LEAST` sinon.
- **Valeurs non mesurables** : en `UNVERIFIED`, aucun compte n'est donné (`NOT_VERIFIED`). Un catalogue KEV ou EPSS
  indisponible donne `NOT_EVALUATED`.

## Trajectoires (estimations)

Les trajectoires ne sont calculées qu'en couverture complète ; sinon `paths` est vide et `pathsHiddenReason` en
donne la raison. Il y en a quatre :

- Spring Boot de la même version majeure, seul ;
- bloc compatible ;
- bloc étendu ;
- version Spring Boot sans avis sur les dépendances qu'elle gère.

Pour chacune :

1. **Versions effectives.** Elles suivent la règle du plan correspondant. Pour un bloc : la surcharge, sinon la
   version décalée, sinon la version du parent Spring Boot si elle est plus haute. Pour une ligne Spring Boot : la
   version gérée si elle est plus haute. Les déplacements dus au BOM comptent comme cibles.
2. **Avis restants.** Ce sont les avis dont une plage couvre encore la version effective, plus ceux des dépendances
   entrantes. `consistentWithPlan` vérifie qu'ils sont identiques à ceux du plan.
3. **Gravité d'un avis restant.** Elle provient uniquement de l'enregistrement de la coordonnée et de la version
   retenues, qu'il s'agisse de la version installée ou d'une cible interrogée. Les autres versions cibles ne sont
   jamais réunies. Sans enregistrement, la gravité est `UNKNOWN` et l'avis figure dans `unqualifiedAdvisoryIds`.
4. **KEV.** Seules les CVE identifiées lors de l'analyse peuvent être conclues (`identifiedRemaining` sur
   `identified`). Une CVE rencontrée seulement sur une cible n'a jamais été comparée au catalogue
   (`cvesNotEvaluated`). Sans catalogue : `NOT_EVALUATED`.
5. **Limites.** Elles comprennent les cibles déplacées et interrogées (`movedTargets`, `probedTargets`) et l'état
   des dépendances entrantes (`COMPLETE`, `INCOMPLETE` ou `NOT_ASSESSED`, ce dernier pour les lignes Spring Boot).
   `partialEstimate` est vrai dès qu'une limite s'applique.

Un restant au niveau d'un composant (`remainingAtTarget`) n'est donné que si sa cible a été interrogée sur OSV.
Sinon, la valeur est `null`, jamais 0.

Résultats sur PetClinic (`tests/fixtures/petclinic-28ea39c`), tous des estimations partielles :

| Trajectoire | Restants | Nouveaux | Critiques | CVE KEV identifiées restantes |
|---|---|---|---|---|
| Spring Boot 2.7.18 seul | 118 | 5 | 17 | 1 / 3 |
| Bloc compatible | 69 | 1 | 5 | 0 / 3 |
| Bloc étendu | 43 | 1 | 2 | 0 / 3 |
| Spring Boot 4.0.11 seul | 4 | 0 | 3 | 0 / 3 |

Le nouvel avis du bloc compatible est `GHSA-ggg2-9786-hwc8` (CVE-2026-41001). Il est relevé sur
`spring-boot-autoconfigure@2.7.18`, version que le parent du bloc apporte, et sa plage OSV couvre 2.7.18.
Sa CVE n'a pas été comparée au catalogue KEV.

## Preuve de correction

Il y a trois constats indépendants, jamais déduits :

- nouvelle analyse : `COMPARABLE_RESCAN_NOT_DOCUMENTED` par défaut ;
- compilation : `NOT_VERIFIED` ;
- tests : `NOT_VERIFIED`.

`ExecutiveSummary.rescan(avant, après, filiationEtablie)` ne renvoie jamais de correction vérifiée. Elle répond
`NOT_COMPARABLE` dans ces cas :

- filiation non établie ;
- projet différent ;
- couverture non complète ;
- analyse non postérieure ;
- périmètre de coordonnées réduit.

Au mieux, elle répond `ADVISORIES_NOT_FOUND_IN_COMPARABLE_SCAN`, avec le nombre d'avis non retrouvés et de nouveaux
avis. La compilation et les tests restent `NOT_VERIFIED`. Un nom de projet identique ne suffit pas.

## Décisions (codes)

| Ordre | Code | Condition |
|---|---|---|
| 1 | `RERUN_AFTER_CAUSE` | couverture non complète |
| 2 | `CHECK_KEV_EXPOSURE` | KEV mesuré avec au moins une CVE, hors `UNVERIFIED` |
| 3 | `TEST_CANDIDATE_BLOCK_ON_BRANCH` | trajectoire du bloc compatible disponible |
| 4 | `PLAN_MAJOR_MIGRATION` | trajectoire Spring Boot majeure disponible |

## Tests

- `ExecutiveSummaryTests` porte sur les fixtures réelles et sur leurs variantes construites en mémoire :
  - gravité de la cible effective et cas inverse ;
  - cible non retenue sans effet ;
  - absence d'enregistrement donnant une gravité inconnue ;
  - doublons et CVE KEV portées par deux identifiants ;
  - KEV et EPSS indisponibles ;
  - nouvel avis critique ou moyen avec alias ;
  - dépendance entrante ;
  - couverture 85/85 pour 86 composants, `PARTIAL` à 86/86, archive, `CHECKED` avec exclusion, hors ligne, OSV
    injoignable, inventaire non interrogeable, causes multiples ;
  - cibles du BOM et cible non interrogée ;
  - preuve et nouvelle analyse ;
  - déterminisme.
- `tests/test_executive_summary_fixtures.py` régénère la fixture simulée et vérifie que son contenu JSON canonique
  est identique (`tests/fixtures/executive-summary/README.md`).
