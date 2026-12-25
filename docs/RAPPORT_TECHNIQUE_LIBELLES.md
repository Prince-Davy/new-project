# Rapport technique : libellés de projection (3.0, PR 3)

La PR 3 change uniquement les libellés du rapport HTML technique, en français et en anglais. Les éléments suivants
restent inchangés :

- le moteur d'analyse ;
- les routes, les profils et l'interface ;
- les 4 exports CSV, la synthèse dirigeant et le JSON des plans ;
- les producteurs partagés : `SpringBootPlan.summaryLine`, utilisé par l'API et l'interface, comme
  `KevPriority.epssSummaryLine`.

Les nouveaux textes sont écrits et traduits dans `HtmlReport` et `ReportCatalog`.

## Règles

**Avis initiaux estimés absents.** Le nombre `clearedAdvisories` d'une ligne Spring Boot compte les avis initiaux
estimés absents après le changement. Ce n'est ni une réduction nette, ni une correction vérifiée. Le rapport donne
toujours, à côté, les avis qui resteraient et, parmi eux, ceux qui sont nouveaux.

Exemple PetClinic, ligne 2.7.18 : 29 des 142 avis initiaux seraient absents, mais 118 resteraient, dont 5 nouveaux
apportés par les versions cibles. Le rapport n'annonce pas 113 restants. La phrase se termine par « À vérifier par
compilation, tests et nouvelle analyse comparable ».

**Couverture incomplète.** La projection repose alors sur les données disponibles. Les avis initiaux ne couvrent que
les composants interrogés, mais les versions cibles ont pu être interrogées pour des composants absents de ces avis.
Les avis hors liste initiale ne sont donc jamais dits « apportés ». Le rapport écrit « N avis seraient relevés sur les
versions cibles, dont M hors des avis initiaux (nouveaux, ou présents sur des composants non interrogés) ». Le chiffre
projeté n'est présenté ni comme complet ni comme un minimum garanti. La réserve le dit en toutes lettres. Seuls les
chiffres mesurés (les tuiles) sont qualifiés « au moins ».

**Unités.** Les tuiles d'en-tête comptent des occurrences et indiquent sous chaque nombre les avis distincts.
CISA KEV distingue occurrences, avis distincts et CVE distinctes. Un avis peut porter plusieurs CVE du catalogue (son
identifiant et ses alias) : toutes sont comptées (`HtmlReport.kevCves`). La colonne KEV du tableau des avis reste
inchangée. EPSS distingue avis distincts et occurrences. Les
blocs à copier comptent des avis distincts.

**Absence de vérification.** Sans comparaison aux avis OSV, les tuiles affichent « — non vérifié » et la liste
« ce n'est pas un résultat nul ». En couverture complète sans avis, le rapport écrit « cela ne garantit pas l'absence
de vulnérabilité ».

**EPSS hors KEV.** La mention « hors KEV » n'apparaît que si le catalogue KEV a été lu. Sinon : « exclusion KEV non
évaluée : catalogue indisponible ».

**Nouvelles dépendances.** Le rapport écrit « Aucune nouvelle dépendance ni version déplacée n'a été relevée dans les
POM consultés ». Si certains POM n'ont pas pu être lus, il ajoute « ce constat peut être incomplet ».

L'état de couverture (UNVERIFIED, UNMEASURED, PARTIAL ou COMPLETE) est celui du modèle `ExecutiveSummary`. Le rapport
technique et la synthèse dirigeant qualifient donc les mêmes chiffres de la même façon.

## Contrôles

- **`TechnicalReportWordingTests`** (Java) couvre les deux langues et les cas suivants :
  - PetClinic, à couverture complète ;
  - couverture partielle ;
  - archive à couverture non mesurée ;
  - analyse non vérifiée, hors ligne et OSV injoignable ;
  - doublon d'avis ;
  - POM incomplet ;
  - nouveaux avis cibles ;
  - KEV indisponible.

  Il vérifie aussi que `SpringBootPlan.summaryLine` est inchangé et qu'aucun rapport stocké ne contient l'ancien
  vocabulaire.
- **`tests/report_wording_p3.py`** compare les sorties avec celles de main `9fcf1c0` :
  - **W1 — la référence est authentique.** `tests/fixtures/report-wording/reference-9fcf1c0.json.gz` contient les
    24 rapports et les empreintes des autres sorties. Son SHA-256 est écrit dans le script. Ses rapports FR, sans les
    règles CSS de #56 et #57, retrouvent l'empreinte 8db839c de 1C-1, qui n'a pas changé.
  - **W2 — les autres sorties sont identiques.** Cela concerne les 96 CSV, les 24 synthèses et les 12 plans. Les
    plans sont comparés en JSON canonique, parce que l'ordre des clés n'est pas stable d'une exécution à l'autre,
    y compris sur main. Reproduit sur `9fcf1c0` : sur trois exécutions du même code, 5 plans sur 12 diffèrent en
    octets et 0 en contenu canonique. Les producteurs ne sont pas modifiés.
  - **W3 — les rapports ne changent que dans des régions autorisées.** Chacun des 24 rapports ne diffère que dans
    des régions nommées et délimitées par un motif exact. Chaque région apparaît autant de fois des deux côtés. Ses
    versions, dates, noms de composants et chiffres communs restent égaux. Chaque libellé de tuile garde sa place. La
    phrase du plan Spring Boot suit une grammaire stricte : versions, avis absents, total et dépendances hors BOM y sont
    égaux à l'ancien texte, et les restants au JSON du plan. Les lignes du tableau sont rapprochées du plan, version
    comprise. Les nouveaux compteurs sont exigés à l'égalité exacte, recalculés en Python à partir du scan stocké et
    du plan, sans passer par le code Java (`expected_counters`) :
    - les avis distincts des tuiles ;
    - les avis distincts et les occurrences EPSS ;
    - les occurrences, les avis distincts et les CVE distinctes KEV, sur tous les alias ;
    - les avis nouveaux du plan Spring Boot, dans la phrase et dans chaque ligne. Hors de ces régions, les deux documents sont identiques à l'octet : identifiants, liens et blocs de code
    compris.
  - **W4 — 32 autotests négatifs** sur PetClinic, 16 en FR et 16 en EN. Le contrôle doit refuser :
    - chacun des nouveaux compteurs faussé d'une unité (avis distincts d'une tuile, EPSS, KEV, CVE KEV, nouveaux dans la
      phrase et dans une ligne) ;
    - un chiffre ou un restant changé dans une ligne ;
    - une version changée dans la phrase du plan ;
    - un restant qui diffère du plan ;
    - un contenu non autorisé dans la phrase ;
    - une date KEV changée ;
    - un identifiant de composant changé dans la ligne EPSS ;
    - deux libellés de tuile échangés ;
    - un mot ajouté hors des régions ;
    - un bloc de code modifié.
- **R1 de 1C-1** applique la même comparaison au rapport servi par l'API. Les 4 CSV y restent comparés à l'octet
  avec l'empreinte 8db839c.
- **R11 de 1C-1, impression A4.** Les nouveaux textes déplacent la pagination. Le titre « Couverture de la recherche
  OSV » (`h2` de 18 pt) tombe alors en haut de la page 3. La boîte de `pdftotext` couvre toute la hauteur ascendante
  de la police : elle dépasse la marge de 2,72 pt, au-delà de la tolérance de 2,5 pt calibrée sur du texte courant
  (1,98 pt mesuré). La tolérance verticale devient donc le maximum de 2,5 pt et de 10 % de la hauteur de la boîte
  (3,07 pt pour ce titre). La tolérance horizontale ne change pas. Le contrôle d'encre dans les marges reste strict
  (1 pt) et ne relève aucune encre. R11 enregistre la mesure des quatre bords pour le PDF FR et le PDF EN.

  Un test négatif de rognage s'y ajoute, sur une copie du vrai rapport. Il ne dépend pas de la police du navigateur :

  - **cinq cas coupés** (haut, bas avec un titre de 18 pt et avec un texte de 9 pt, gauche, droite) : chacun doit
    d'abord montrer sur le rendu que son encre touche le bord, donc qu'elle est réellement rognée, puis être détecté
    par les boîtes de mots ;
  - **deux témoins** (un titre de 18 pt posé exactement sur le bord haut, un autre sur le bord bas) : ils ne doivent
    pas être signalés, et l'écart mesuré entre leur boîte et leur encre doit dépasser la tolérance. Sur un titre qui
    touche le bord, la boîte franchit alors la tolérance avant que l'encre n'atteigne la marge : aucun rognage d'encre
    ne peut passer sous la tolérance avec la police utilisée.

## Recensement des autres formulations

**Corrigées dans cette PR** (rendu HTML seulement) :

- les tuiles d'en-tête ;
- la phrase CISA KEV ;
- la ligne EPSS des priorités ;
- la liste vide des avis ;
- les en-têtes et les estimations des blocs à copier ;
- les deux usages de `summaryLine` (priorités et section Spring Boot).

**Identifiées, non modifiées.** Ces textes viennent de producteurs partagés ou de données stockées, hors du périmètre
de cette PR :

- `OverrideSnippets` (« Non inclus dans ce bloc ») : « {n} avis resteraient ouverts avec X ; correction complète :
  Y ». « Correction complète » est une projection.
- `RemediationPlanner`, note de cible : « Un correctif documenté existe sur la branche N pour chaque avis connu ».
  Le mot « correctif » vient des événements `fixed` d'OSV.
- Le titre « Correctifs prêts à copier » / « Ready-to-copy fixes » désigne des blocs de versions, pas des
  corrections vérifiées.
- Les recommandations stockées dans les analyses (par exemple « 147 avis citent des versions corrigées dans OSV »)
  sont des données. Elles sont traduites telles quelles. Dans la fixture partielle simulée, elles reprennent les
  chiffres de l'analyse complète.
- La carte « 20,4 % traités » ne figure ni dans le dépôt ni dans le rapport. Elle vient de la maquette 1D
  (`legacyguard-1d-prototype.html`, hors dépôt) : c'est `pct(bootSame.cleared, bootSame.total)`, soit 29/142 avis
  initiaux estimés absents. Elle devra être reformulée si cette maquette est reprise.
