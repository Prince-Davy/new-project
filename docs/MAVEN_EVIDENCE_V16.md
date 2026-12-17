# LegacyGuard V1.6 — contrôle d'identité des artefacts Maven et trace locale

## Pourquoi ?

Un utilisateur peut importer un SBOM d'un projet (ex. `legacy-payment-api`) puis choisir par erreur un arbre Maven issu d'un autre projet (ex. `graph-demo`). Le rapprochement V1.5 est alors mathématiquement correct **entre les fichiers fournis**, mais peut être trompeur pour le projet affiché.

La V1.6 ajoute une **barrière d'importation** lors du rapprochement des artefacts. Elle ne modifie pas les rapports historiques.

## Comportement

- Si le nom de projet extrait du scan CycloneDX et l'**artifactId racine** du fichier Maven `dependency:tree` sont présents et égaux (sans tenir compte de la casse), l'importation peut se poursuivre.
- Si ces deux noms sont différents, l'importation est **refusée par défaut** par le serveur local (HTTP 400), même si une requête falsifiée contourne les contrôles du navigateur.
- Pour un cas multi-module légitime, un administrateur peut confirmer explicitement le décalage et saisir une justification de **12 à 240 caractères**. La confirmation et la justification sont enregistrées avec le diagnostic. Ce choix n'atteste pas que les fichiers proviennent réellement de la même révision.
- Si le nom du projet SBOM n'est pas renseigné, l'identité est considérée **inconnue** plutôt que « identique ».
- Les différences déjà sauvegardées dans un diagnostic antérieur restent visibles, avec un avertissement renforcé invitant à vérifier l'association. Aucun ancien rapport n'est corrigé ou supprimé.

## Traçabilité locale

Chaque nouvelle importation enregistre dans `importTrace` :

- nom de projet SBOM, coordonnées et version racine de l'arbre Maven ;
- résultat de la comparaison des noms, acceptation éventuelle du décalage et justification ;
- empreinte **SHA-256 de la sérialisation JSON reçue/reconstruite** pour l'arbre de dépendances ;
- empreinte SHA-256 du texte POM fourni (si présent) ;
- date d'importation locale ;
- SHA Git **déclaré** (facultatif, 7 à 40 caractères hexadécimaux).

**Limitation fondamentale :** ces empreintes permettent de comparer des contenus importés, mais **ne prouvent pas leur authenticité**. La sérialisation JSON calculée par LegacyGuard peut différer des octets du fichier Maven original, même si les données sont identiques. Un SHA Git saisi manuellement n'est pas vérifié contre un dépôt. `artifactOriginVerified` et `sameRevisionVerified` restent **false**.

Le POM effectif brut et le fichier de dépendances brut ne sont pas conservés dans le store Maven (uniquement les données dérivées et empreintes de texte). L'outil reste un prototype local et n'exécute pas de build de projets clients.

## Démonstration avec les fixtures incluses

**Scénario cohérent**

1. Importer `samples/graph-demo-sbom.json` en créant une nouvelle analyse.
2. Sur le rapport `graph-demo`, importer `samples/maven-demo-tree.json` et facultativement `samples/maven-demo-effective-pom.xml`.
3. Le diagnostic V1.5 et le bloc « Traçabilité des artefacts importés · V1.6 » doivent apparaître, avec deux empreintes SHA-256.

**Erreur de sélection évitée**

1. Importer `samples/demo-sbom.json` afin d'obtenir un rapport `legacy-payment-api`.
2. Depuis **ce** rapport, sélectionner `samples/maven-demo-tree.json` (qui appartient à `graph-demo`).
3. LegacyGuard doit montrer la différence de noms et **ne doit pas envoyer la demande au serveur** sans validation volontaire.
4. Si l'utilisateur tente d'appeler directement l'API sans la confirmation, le serveur doit renvoyer **HTTP 400** et conserver l'ancien diagnostic.
5. Pour de vrais modules différents, cocher la confirmation et saisir une justification explicite ; revalider manuellement les profils, scopes, modules et révisions avant toute exploitation du résultat.

## API

`POST /api/v1/scans/{id}/maven-evidence`

Corps pour une comparaison **explicitement assumée** entre noms différents :

```json
{
  "dependencyTree": {"groupId":"example", "artifactId":"submodule", "version":"1.0", "children":[]},
  "effectivePom": "",
  "acknowledgeProjectMismatch": true,
  "projectMismatchReason": "Sous-module de la même application, preuves vérifiées manuellement.",
  "declaredGitCommit": "abcdef1234567890"
}
```

Si le projet et l'arbre Maven ont le même nom, ne pas fournir les deux champs d'approbation. `declaredGitCommit` est toujours facultatif.

## Tests

`bash ./test.sh` (Java 21 et Node.js) couvre le refus en mode API, la prévalidation dans le navigateur, la justification, la stabilité des empreintes SHA-256, le stockage dérivé et le rendu des diagnostics historiques.

Le pipeline **Real-world PetClinic smoke test** continue d'utiliser une révision publique épinglée. Les autres contrôles requis avant un service commercial incluent provenance signée, validation indépendante du commit, autorisation explicite des clients et isolation réseau de l'exécution des builds.
