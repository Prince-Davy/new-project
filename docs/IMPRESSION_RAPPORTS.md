# Impression des rapports — blocs de code à la largeur A4

Défaut constaté pendant le lot 1C-1 et présent sur main (`8db839c`, puis `d082a3d`) : les blocs de code des correctifs (`<pre>`, surtout Gradle) gardaient leurs lignes longues à l'impression. Le document imprimé faisait alors 1 566 px de large pour 703 px imprimables en A4. Chromium réduisait **toute** la page à environ 67 %, et les plus longues lignes Gradle restaient malgré tout coupées au bord droit : **50 lignes de code tronquées**, absentes à la fois du rendu et de la couche texte du PDF. L'ancien R11 ne le voyait pas : il cherchait seulement les 20 derniers caractères de chaque ligne, et la même fin de commentaire existe aussi dans le bloc Maven.

## Correctif

Une seule règle, dans le bloc `@media print` du rapport HTML (`HtmlReport.PRINT_CODE_WRAP`) :

```css
pre{white-space:pre-wrap;overflow-wrap:anywhere}
```

À l'écran, rien ne change : le bloc garde ses lignes exactes, avec défilement horizontal. À l'impression, une ligne trop longue se replie dans la page. Le texte copié reste le même : seul son affichage est replié.

## Avant / après (PetClinic 28ea39c, Chromium, A4, marges 15/12 mm)

| Mesure | Avant (main) | Après |
|---|---|---|
| Éléments plus larges que leur boîte à la largeur A4 | 6 blocs `<pre>` (jusqu'à 1 542 px pour 655) | 0 |
| Largeur du document / largeur imprimable | 1 566 / 703 px | 703 / 703 px |
| Hauteur médiane des mots dans le PDF | 10,24 pt (page réduite) | 15,36 pt (taille réelle) |
| Pages FR / EN | 43 / 41 | 104 / 103 |
| Lignes de code complètes dans le PDF | 442 / 492 (50 tronquées ; l'ancien contrôle en annonçait 0 perdue) | 492 / 492, blocs complets dans l'ordre |
| Identifiants (avis, alias, coordonnées) présents | — | 376 / 376 en FR et en EN |
| Cellules de tableau trop étroites (< 4 caractères) | 0 | 0 |

Le nombre de pages augmente parce que le texte s'imprime enfin à sa taille réelle : il n'était pas plus court, il était imprimé à 67 %. À titre d'information, sans être inclus dans ce correctif, une échelle d'impression choisie volontairement (corps 10,5 pt, tableaux 8 pt) donnerait 82 pages. Ce choix typographique se décide à part, avec la synthèse dirigeant d'une à deux pages.

## Données et compatibilité

- Aucune donnée métier, aucun rapport enregistré et aucun CSV ne change.
- Le rapport HTML ne diffère de main que par cette règle. R1 le prouve sans régénérer la référence : chaque rapport contient la règle exactement une fois et, une fois la règle retirée, retrouve octet pour octet l'empreinte de main `8db839c` (55 sorties, dont 44 CSV comparés tels quels).

## Critères R11 (désormais bloquants)

R11 échoue si, en médias `print` à 703 px de large :

- un élément, quel qu'il soit, est plus large que sa boîte, ou le document est plus large que la page ;
- un mot sort de la zone imprimable par l'un des quatre bords. La tolérance est de 2,5 pt : les boîtes de mots de pdftotext couvrent toute la hauteur de la police, mesurée jusqu'à 1,98 pt au-dessus de la ligne en haut de page ;
- une page rendue porte de l'encre dans l'une de ses quatre marges, avec 1 pt de tolérance stricte, contrôlé sur toutes les pages ;
- un mot n'est pas réellement dessiné (rognage visuel), contrôle fait sur les pages qui portent les cinq plus longues lignes Gradle ;
- un bloc de code n'est pas retrouvé **en entier, dans l'ordre et occurrence par occurrence**. Seules les coupures de ligne ajoutées par l'impression sont neutralisées ; un espace d'origine qui disparaît est une erreur ;
- un identifiant d'avis, un alias ou une coordonnée de composant manque (coupures de ligne recollées) ;
- une cellule de tableau fait moins de 4 caractères de large ;
- la synthèse manque.

Il compare aussi l'échelle du texte et le nombre de lignes de code entre FR et EN.

Tests négatifs, exécutés à chaque passage :

- **Comparateur, 6 cas** : un repli ajouté par l'impression est accepté ; sont refusés un début de ligne altéré avec la fin intacte, un milieu altéré, une ligne supprimée, deux blocs inversés et un espace d'origine disparu.
- **PDF réel sans la règle (main)** : il est refusé avec 6 débordements, 2 blocs incomplets et 50 lignes tronquées, là où l'ancien contrôle annonçait 0 ligne perdue.

Sur main, avec ce test : R11 FR et R11 EN échouent. Après le correctif : 96/96.
