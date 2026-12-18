# LegacyGuard V1.7 — Qualification des avis OSV avec CVSS v3

## Problème résolu

Un avis OSV peut fournir un vecteur `severity[].type = CVSS_V3` sans donner de libellé de gravité dans `database_specific.severity`. Les versions précédentes conservaient ce vecteur, mais classaient souvent l'avis en `UNKNOWN / REVIEW` faute de traduction mathématique. L'absence de compteur « haute/critique » ne voulait pas dire absence de gravité.

La V1.7 interprète uniquement les **vecteurs complets et valides CVSS v3.0 ou v3.1**, selon les équations de score de base FIRST. La formule et l'arrondi robuste suivent la spécification CVSS v3.1 (sections 7 et annexe A).

## Fonctionnement

1. Un scan OSV en ligne interroge les dépendances Maven pour lesquelles le SBOM fournit des coordonnées et une version. Si un avis est identifié, LegacyGuard récupère le détail OSV dans les limites déjà définies.
2. Pour l'avis correspondant à une dépendance, LegacyGuard privilégie un **vecteur CVSS propre au package Maven affecté** s'il est attribuable sans ambiguïté ; sinon, un vecteur général. Les vecteurs CVSS v3 valides reçoivent un score de base sur 10 et une catégorie :
   - 0.0 : `NONE` (nécessite tout de même une revue, pas une preuve de sécurité).
   - 0.1–3.9 : `LOW`.
   - 4.0–6.9 : `MEDIUM`.
   - 7.0–8.9 : `HIGH`.
   - 9.0–10.0 : `CRITICAL`.
3. L'interface et les exports affichent **score de base**, **version de CVSS**, **vecteur OSV d'origine** et provenance « CVSS v3.x base calculé depuis le vecteur OSV ». Le score est une **gravité intrinsèque** : il ne mesure **pas** le risque métier, les conditions d'exploitation réelles, EPSS ou la probabilité d'attaque.
4. Si aucune sévérité n'est déterminable, si le détail est incomplet, si la fiche est retirée ou si le vecteur est CVSS v4, LegacyGuard n'invente aucune classification CVSS v3. Les avis concernés apparaissent dans le compteur **à examiner**, séparément du nombre d'avis haute/critique.

Les scores proviennent des **données OSV au moment du scan** ; le service ne certifie pas la base de vulnérabilités ni le périmètre du SBOM. La priorité P0–P3 est un indice de tri fondé uniquement sur la gravité déclarée ou le score de base CVSS v3, pas une priorité métier décidée automatiquement.

## Compatibilité des anciens rapports

- Les rapports V1.6.1 et antérieurs restent accessibles, sans appel OSV ajouté et **sans modification rétroactive des libellés de gravité ou priorités sauvegardés**.
- Lorsqu'un ancien rapport possède déjà un vecteur CVSS v3 complet, le score de base peut être **recalculé depuis le vecteur enregistré pour affichage**. La classification historique et la priorité antérieure sont conservées.
- Pour mettre à jour réellement l'analyse, **réimporter le SBOM d'origine dans « Nouvelle analyse » en activant OSV**. Un ancien scan ne peut pas prouver à lui seul que ses vulnérabilités sont encore présentes.

## Test de démonstration

Le test Java local utilise un **faux serveur OSV** : un avis est renvoyé pour `org.apache.logging.log4j:log4j-core`, avec uniquement un vecteur CVSS 3.1 et aucun libellé de gravité. Résultat attendu :

- `CHECKED` pour cinq requêtes complètes, avec détail reçu.
- **CRITICAL / P0** calculé à partir de `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`.
- **Score de base 9.8/10** ; signal volumétrique LegacyGuard **15/100**, indépendant du CVSS.
- Export HTML/CSV avec vecteur, score et provenance calculée.

Cette démonstration ne signifie pas que le composant utilisé est exploitable dans une application particulière ; l'avis ci-dessus est une fixture de test.

Exécuter `bash ./test.sh` (Java 21 et Node.js). Les tests couvrent les scores CVSS connus, les vecteurs malformés et incomplets, le scope Maven, les conflits de versions affectées, les fiches retirées et les anciennes archives.

## Prochaines limites à lever avant pilote B2B

- CVSS v4, exploitabilité / portée réelle, contextualisation environnementale et priorisation tenant compte de la criticité applicative (avec vérification des sources).
- Provenance indépendante et signature des scans et des métadonnées OSV.
- Vérification de la compatibilité des versions candidates, builds/tests isolés et mécanisme d'approbation humaine.
- Suivi de remédiation sur plusieurs scans et exceptions approuvées.

## Références officielles

- FIRST, CVSS v3.1, spécification et formules : https://www.first.org/cvss/v3.1/specification-document
- FIRST, guide CVSS v3.1 : https://www.first.org/cvss/v3.1/user-guide
- OSV Schema, définitions de `severity`, `affected[].severity`, `CVSS_V3` : https://ossf.github.io/osv-schema/

LegacyGuard demeure un outil **local**, sans exécution de code Maven provenant de projets clients et sans promesse de sécurité/compliance.
