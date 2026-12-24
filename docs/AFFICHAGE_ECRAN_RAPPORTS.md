# Affichage écran des rapports — défilement limité aux blocs de code

Défaut constaté pendant l'expérience des six langues et présent sur main (`1c3c255`), en français comme en anglais : à l'écran, les blocs de code des correctifs (`<pre>`) n'avaient aucun style de défilement. Leurs lignes longues (jusqu'à 1 542 px) élargissaient **toute la page** : 1 566 px de large sur un téléphone de 360 px, 1 642 px sur un écran de 1 280 px. Sur téléphone, de longues coordonnées Maven insécables dans les listes (`com.fasterxml.jackson.module:jackson-module-parameter-names`) élargissaient aussi la page.

## Correctif

Deux règles CSS, sans changement du moteur, des données ni des CSV :

```css
pre{overflow-x:auto;max-width:100%}   /* HtmlReport.SCREEN_CODE_SCROLL */
li{overflow-wrap:anywhere}            /* HtmlReport.LIST_TOKEN_WRAP */
```

- Un bloc de code large défile horizontalement **dans sa propre boîte**. Ses lignes restent exactement celles générées, sans repli à l'écran, prêtes à copier.
- Dans une liste, une coordonnée trop longue pour la largeur peut se couper à l'intérieur du mot, et seulement dans ce cas. Son texte ne change pas.
- À l'impression, `PRINT_CODE_WRAP` (PR #56) replie toujours les blocs de code dans la page A4. La règle d'écran n'a alors aucun effet, puisque rien ne déborde.

## R13 (nouveau, bloquant), en FR et en EN

Contrôlé à cinq largeurs : 360 × 740 et 390 × 844 (téléphones, mode mobile et tactile), 768 × 1024 (tablette), 1 280 × 800 et 1 920 × 1 080 (ordinateur).

- La page n'est jamais plus large que l'écran.
- Aucun bloc de code ne dépasse l'écran ; chaque bloc plus large que sa boîte défile réellement dans sa boîte : le défilement est provoqué puis mesuré.
- Les blocs de code ne sont pas repliés à l'écran, et leur texte est identique au code généré.
- Aucun autre élément ne déborde.

| Mesure | Main | Après |
|---|---|---|
| Largeur de la page à 360 px | 1 566 px | 360 px |
| Largeur de la page à 1 280 px | 1 642 px | 1 280 px |
| Blocs larges défilant dans leur boîte (FR, 5 largeurs) | 0 | 26 |
| Éléments débordants hors blocs de code à 360 et 390 px | listes (`li`, `ol`, `section`) | 0 |

Sur main, R13 FR et R13 EN échouent. Après le correctif, ils passent tous les deux.

## Non-régression

- **R1** : les empreintes ne sont pas régénérées. Chaque rapport contient chacune des 3 règles ajoutées depuis `8db839c` exactement une fois (`ADDED_RULES`) et, une fois ces règles retirées, il est identique octet pour octet à main `8db839c` (55/55 sorties).
- **R11 (impression A4)** reste entièrement bloquant et passe : 0 débordement, 8/8 blocs complets, 0 mot hors zone, marges sans encre, 376/376 identifiants.
- **Test négatif** : on retire du rapport toutes les règles ajoutées, ce qui redonne exactement main. Le résultat reste refusé : 6 débordements, 2 blocs incomplets, 50 lignes tronquées.

## Limite

Les navigateurs récents (Chromium 130 et plus, Firefox) rendent un bloc qui défile accessible au clavier sans attribut supplémentaire. Ce n'est pas vérifié ici sur Safari [À vérifier] ; ajouter `tabindex="0"` modifierait le balisage des blocs, et reste à décider à part.
