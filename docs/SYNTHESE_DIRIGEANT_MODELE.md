# Synthèse dirigeant — modèle de calcul (PR 1)

`ExecutiveSummary.forScan(scan)` calcule, à partir d'un scan enregistré et des plans existants (`SpringBootPlan`,
`OverrideSnippets`), tout ce que la synthèse dirigeant affichera : des codes et des nombres, sans aucun texte.
Le calcul est pur et déterministe. Il ne fait aucune requête réseau, n'écrit aucun fichier et ne modifie pas le scan.
Cette PR n'ajoute ni route, ni bouton, ni HTML, ni nouvelle sortie : le document FR/EN arrive en PR 2.

## Couverture

L'état se décide dans cet ordre ; la première règle remplie l'emporte. Le dénominateur est toujours l'inventaire
réel (`components`), jamais un total annoncé différent.

| Ordre | État | Condition |
|---|---|---|
| 1 | `UNVERIFIED` | aucune recherche OSV (statut autre que `CHECKED` ou `PARTIAL`, par exemple `NOT_CHECKED`), qu'une mesure de couverture existe ou non |
| 2 | `UNMEASURED` | pas de mesure de couverture (archive antérieure à la mesure) |
| 3 | `UNMEASURED` | compteurs incohérents avec l'inventaire (total annoncé ≠ inventaire), cause `INVENTORY_MISMATCH` |
| 4 | `UNVERIFIED` | 0 composant interrogé ou inventaire vide |
| 5 | `PARTIAL` | statut `PARTIAL`, interrogés < inventaire, ou au moins une lacune |
| 6 | `COMPLETE` | `CHECKED`, inventaire entier interrogé, sans lacune |

`queried` et `notQueried` ne sont publiés que si les compteurs sont cohérents (`countersConsistent`). Sinon ils
valent `null`, jamais 0 ni une valeur négative, et les valeurs brutes restent à part dans `announced`. La disponibilité
de la mesure (`measured`) est indépendante de l'état : une archive hors ligne est `UNVERIFIED` avec `measured = false`.

Les causes sont tirées des motifs existants :

| Cause | Motifs |
|---|---|
| `OFFLINE` | `NOT_REQUESTED` |
| `OSV_UNREACHABLE` | `OSV_REQUEST_FAILED`, `OSV_INVALID_RESPONSE`, `NOT_ATTEMPTED_AFTER_FAILURE`, `OSV_PAGINATION_LIMIT` |
| `INVENTORY_NOT_QUERYABLE` | `MISSING_COORDINATES`, `MISSING_VERSION`, `UNSUPPORTED_ECOSYSTEM` |
| `QUERY_LIMIT` | `QUERY_LIMIT` |

Sans motif enregistré, la cause vaut `OFFLINE` (`NOT_CHECKED`), `MEASUREMENT_ABSENT`, `INVENTORY_MISMATCH`,
`OSV_RESPONSE_INCOMPLETE` (statut `PARTIAL` alors que tout a été interrogé) ou `UNAVAILABLE`. Plusieurs familles
de motifs donnent `MULTIPLE`.

## Comptes mesurés

- **Avis distinct** : identifiant OSV d'un avis non retiré.
- **Occurrence** : triplet identifiant × coordonnée × version. Les doublons exacts sont fusionnés.
- **Gravité** : la plus haute parmi les enregistrements. `MODERATE` compte comme `MEDIUM`, et une valeur absente ou
  inconnue donne `UNKNOWN`.
- **CVE KEV** : un alias présent dans le relevé KEV de l'analyse. Une CVE compte une fois, quels que soient ses
  identifiants OSV ou ses composants. Les occurrences KEV sont lues sur leurs propres enregistrements.
- **EPSS** : le score maximal sur les alias, pour les avis non KEV. Un avis sans score est compté à part
  (`withoutScore`), jamais comme un score nul.
- **Qualificatif** : `EXACT` en couverture complète, `AT_LEAST` sinon.
- **Valeurs non mesurables** : en `UNVERIFIED`, aucun compte n'est donné (`NOT_VERIFIED`). Un catalogue KEV ou EPSS
  indisponible donne `NOT_EVALUATED`.
- **Lignes composants** : gravité maximale et nombre de critiques calculés sur les occurrences de ce composant
  seulement, jamais sur la gravité qu'un même identifiant a ailleurs ; la carte globale garde la pire gravité par
  identifiant. Sans catalogue KEV, le marquage KEV d'une ligne vaut `null` (inconnu), jamais `false`.

## Trajectoires : projections bornées

Une trajectoire est une projection bornée par les preuves enregistrées : elle ne prouve ni la compatibilité ni la
correction. Les trajectoires ne sont calculées qu'en couverture complète ; sinon `paths` est vide et
`pathsHiddenReason` en donne la raison. Il y en a quatre :

- Spring Boot de la même version majeure, seul ;
- bloc compatible ;
- bloc étendu ;
- version Spring Boot sans avis sur les dépendances qu'elle gère.

Pour chacune :

1. **Versions effectives, par paire installée.** Elles sont calculées par paire installée `coordonnée@version`,
   jamais par coordonnée : une coordonnée installée en plusieurs versions n'est jamais descendue implicitement.
   - Une surcharge explicite s'applique à toutes les versions installées de sa coordonnée, comme le fait
     `dependencyManagement`.
   - Sinon, la version décalée s'applique.
   - Sinon, la version du parent ou de la ligne Spring Boot s'applique, seulement si elle est plus haute que la
     version installée.

   Les déplacements dus au BOM comptent comme cibles. Les cibles sont dédupliquées par paire cible
   (`movedTargets`, `probedTargets`).
2. **Avis restants.** Ce sont les avis dont une plage couvre encore la version effective, plus ceux des dépendances
   entrantes. Ils doivent être identiques à ceux du plan. Sinon, la trajectoire est retenue
   (`WITHHELD_INCONSISTENT_WITH_PLAN`) : aucun chiffre n'est publié, seulement le diagnostic (`onlyInPlan`,
   `onlyInSummary`), et la décision `INVESTIGATE_PLAN_INCONSISTENCY` remplace les décisions chiffrées.
3. **Gravité d'un avis restant.** Elle provient uniquement de l'enregistrement de la coordonnée et de la version
   retenues. Sans enregistrement, elle est `UNKNOWN` et l'avis figure dans `unqualifiedAdvisoryIds`.
4. **KEV.** Les alias d'un identifiant viennent de tous ses enregistrements, car ils ne dépendent pas de la version :
   une gravité inconnue n'efface donc jamais une CVE KEV connue.
   - `identifiedRemaining` sur `identified` : les CVE identifiées lors de l'analyse et qui restent.
   - `cvesNotEvaluated` : les CVE rencontrées seulement sur une cible, jamais comparées au catalogue.
   - `advisoriesWithoutRecord` : les avis connus par leur seul identifiant.
   - `newAdvisoriesWithoutCve` : les nouveaux avis sans alias CVE.
   - `conclusive` est faux dès qu'un de ces trois derniers compteurs n'est pas nul.

   Sans catalogue : `NOT_EVALUATED`.
5. **Limites.** Elles comprennent les cibles déplacées et interrogées, ainsi que les dépendances entrantes :
   - `COMPLETE` ;
   - `INCOMPLETE`, quand la liste est connue pour être incomplète (`incomingComplete = false`) ;
   - `NOT_ASSESSED`, pour les lignes Spring Boot, dont le plan n'évalue pas les dépendances apportées.

   `partialEstimate` est vrai dès qu'une limite s'applique.

Un restant au niveau d'un composant (`remainingAtTarget`) n'est donné que si sa cible a été interrogée sur OSV.
Sinon, la valeur est `null`, jamais 0.

Résultats sur PetClinic (`tests/fixtures/petclinic-28ea39c`), tous des projections bornées et partielles :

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
| 3 | `INVESTIGATE_PLAN_INCONSISTENCY` | au moins une trajectoire retenue pour désaccord avec son plan |
| 4 | `TEST_CANDIDATE_BLOCK_ON_BRANCH` | trajectoire du bloc compatible chiffrée et cohérente |
| 5 | `PLAN_MAJOR_MIGRATION` | trajectoire Spring Boot majeure chiffrée et cohérente |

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
- `ExecutiveSummaryRegressionTests` reprend, par le seul modèle public, les dix contre-exemples du contre-audit de
  la PR #58. Sur `4ba1351`, 9 cas échouent ; le dixième verrouille un comportement déjà correct. Après correction,
  les 10 cas passent.
- `tests/test_executive_summary_fixtures.py` régénère la fixture simulée et vérifie que son contenu JSON canonique
  est identique (`tests/fixtures/executive-summary/README.md`).
