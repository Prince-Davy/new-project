# Affichage écran des rapports — défilement limité aux blocs de code

Défaut constaté pendant l'expérience des six langues et présent sur main (`1c3c255`), en français comme en anglais : à l'écran, les blocs de code des correctifs (`<pre>`) n'avaient aucun style de défilement. Leurs lignes longues (jusqu'à 1 542 px) élargissaient **toute la page** : 1 566 px de large sur un téléphone de 360 px, 1 642 px sur un écran de 1 280 px. Sur téléphone, de longues coordonnées Maven insécables dans les listes (`com.fasterxml.jackson.module:jackson-module-parameter-names`) élargissaient aussi la page.

## Correctif

Un seul bloc réservé à l'écran (`HtmlReport.SCREEN_ONLY`), sans changement du moteur, des données ni des CSV :

```css
@media screen{pre{overflow-x:auto;max-width:100%}li{overflow-wrap:anywhere}}
```

- Un bloc de code large défile horizontalement **dans sa propre boîte**. Ses lignes restent exactement celles générées, sans repli à l'écran, prêtes à copier.
- Dans une liste, une coordonnée trop longue pour la largeur peut se couper à l'intérieur du mot, et seulement dans ce cas. Son texte ne change pas.
- À l'impression, le bloc `@media screen` ne s'applique pas. Le code le garantit, et R11 le vérifie : en médias print, chacune des propriétés calculées des 2 888 éléments du rapport est identique à celle de main `1c3c255`, en FR et en EN. `PRINT_CODE_WRAP` (PR #56) continue de replier les blocs dans la page A4.

## R13 (nouveau, bloquant), en FR et en EN

Contrôlé à cinq largeurs : 360 × 740 et 390 × 844 (téléphones, mode mobile et tactile), 768 × 1024 (tablette), 1 280 × 800 et 1 920 × 1 080 (ordinateur).

- La page n'est jamais plus large que l'écran.
- La fenêtre a bien la largeur attendue : un téléphone qui dézoome pour afficher une page trop large est donc détecté.
- Le bloc Gradle de référence est réellement plus large que sa boîte à 360 et 1 280 px. Son extrémité droite est atteinte dans sa boîte, sans que la page se déplace horizontalement.
- Aucun bloc ne dépasse l'écran.
- Les blocs ne sont pas repliés, et leur texte est identique au code généré comme à celui de main.
- Aucun autre élément ne déborde.

Entrées réelles dans Chromium, en FR et en EN :

- **Clavier** : le bloc Gradle est atteint par la touche Tab (les zones de défilement sont focalisables au clavier dans Chromium récent ; testé sur Chrome 158), puis défile avec la flèche droite, sans que la page bouge.
- **Tactile** : sur un téléphone de 390 px, une séquence d'événements tactiles (appui, glissement de 240 px vers la gauche, relâchement) fait défiler le bloc d'environ 250 px, sans que la page bouge. La synthèse de geste de haut niveau de Chromium (`synthesizeScrollGesture`) ne fait rien défiler en mode sans affichage ; elle n'est pas utilisée.

**Couverture : Chromium uniquement.** Safari, WebKit et Firefox ne sont pas validés ici, et il n'y a eu aucun test sur appareil réel.

| Mesure | Main | Après |
|---|---|---|
| Largeur de la page à 360 px | 1 566 px | 360 px |
| Largeur de la page à 1 280 px | 1 642 px | 1 280 px |
| Éléments débordants hors blocs de code à 360 et 390 px | listes (`li`, `ol`, `section`) | 0 |

Sur main, R13 FR et R13 EN échouent. Après le correctif, ils passent tous les deux.

**Test négatif écran** (FR et EN) : on retire seulement le bloc `@media screen`, en gardant le correctif d'impression. Le défaut réapparaît à 360 et 1 280 px : la page fait 1 566 px, le téléphone dézoome à 1 440 px, et le bloc ne défile plus dans sa boîte.

## Non-régression

- **R1** : les empreintes ne sont pas régénérées. Chaque rapport contient exactement une fois la règle d'impression de #56 et le bloc d'écran de #57 (`ADDED_RULES`) ; une fois ces deux ajouts retirés, il est identique octet pour octet à `8db839c` (55/55 sorties, dont 44 CSV comparés tels quels).
- **R11 (impression A4)** reste entièrement bloquant et passe : 0 débordement, 8/8 blocs complets, 0 mot hors zone, marges sans encre, 376/376 identifiants.
- **Test négatif historique d'impression** : on part de la référence `8db839c` (avant #56), en retirant les deux ajouts. Elle est toujours refusée : 6 débordements, 2 blocs incomplets, 50 lignes tronquées.

## Limite

Les navigateurs récents (Chromium 130 et plus, Firefox) rendent un bloc qui défile accessible au clavier sans attribut supplémentaire. Ce n'est pas vérifié ici sur Safari [À vérifier] ; ajouter `tabindex="0"` modifierait le balisage des blocs, et reste à décider à part.
