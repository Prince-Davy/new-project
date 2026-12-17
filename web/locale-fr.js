'use strict';
/* V1.2: presentation-only translations of known historic English engine messages.
   Unknown/source-provided strings are preserved and escaped by the caller. */
(() => {
  const known = new Map([
    ['Offline mode: vulnerabilities were NOT checked. Zero findings is not a security clearance.',
      'Mode hors ligne : les vulnérabilités n’ont PAS été vérifiées. Zéro résultat ne garantit pas la sécurité.'],
    ['A dependency inventory cannot detect application logic, configuration, or runtime vulnerabilities.',
      'Un inventaire de dépendances ne détecte pas les failles de logique applicative, de configuration ou d’exécution.'],
    ['OSV severity is source-declared; P0/P1/P2/P3 are triage suggestions, not confirmed exploitability. Candidate fixes are not certified safe.',
      'La gravité OSV provient de la source ; P0/P1/P2/P3 sont des priorités indicatives, pas une preuve d’exploitabilité. Les correctifs proposés ne sont pas certifiés sûrs.'],
    ['Plan the Spring Boot 2 to 3 migration (Jakarta namespace and security configuration); validate before considering Boot 4.',
      'Préparer la migration Spring Boot 2 vers 3 (Jakarta et configuration de sécurité), puis valider avant d’envisager Spring Boot 4.'],
    ['Review Spring Boot 4 compatibility, migration notes and supporting libraries before updating.',
      'Étudier la compatibilité avec Spring Boot 4, les notes de migration et les bibliothèques associées avant toute mise à jour.'],
    ['No Spring Boot core dependency was identified; verify the framework and build configuration manually.',
      'Aucune dépendance principale Spring Boot identifiée ; vérifier manuellement le framework et la configuration de build.'],
    ['No matching known OSV advisories were returned for checked Maven coordinates; continue monitoring.',
      'Aucun avis OSV connu correspondant aux dépendances Maven contrôlées ; poursuivre la surveillance.'],
    ['Review SNAPSHOT dependencies and reproducibility of release builds.',
      'Examiner les dépendances SNAPSHOT et la reproductibilité des builds de livraison.'],
    ['Investigate unknown severity and non-enriched advisories before considering the report complete.',
      'Examiner les avis de gravité inconnue et ceux dont les détails ne sont pas enrichis avant de conclure.'],
    ['Run build, unit and integration tests after each dependency or framework migration.',
      'Exécuter la compilation, les tests unitaires et d’intégration après chaque migration de dépendance ou de framework.'],
    ['References bom-ref absentes de l'inventaire : couverture partielle.',
      'Références bom-ref absentes de l’inventaire : couverture partielle.'],
    ['Certains composants ne sont pas atteignables depuis la racine declaree.',
      'Certains composants ne sont pas atteignables depuis la racine déclarée.'],
    ['Un SBOM ne prouve pas l'origine d'une version geree par un BOM Maven ou un parent POM. Utiliser effective-pom et dependency:tree.',
      'Le SBOM ne permet pas de confirmer l’origine d’une version gérée par un BOM ou un POM parent. Vérifier effective-pom et dependency:tree.'],
    ['No previous scan of this application exists',
      'Aucune analyse antérieure de cette application.'],
    ['No previous scan of this application exists.',
      'Aucune analyse antérieure de cette application.'],
    ['Multiple versions in the SBOM; not evidence of a Maven resolution conflict.',
      'Plusieurs versions figurent dans le SBOM, sans preuve de conflit de résolution Maven.']
  ]);
  function message(value) {
    const source=String(value ?? '');
    if(known.has(source)) return known.get(source);
    let match=source.match(/^(\d+) components were not checked against OSV \(unsupported or incomplete coordinates\)$/);
    if(match) return `${match[1]} composants non contrôlés par OSV (coordonnées incomplètes ou non prises en charge).`;
    match=source.match(/^Review (\d+) OSV advisories with declared HIGH\/CRITICAL severity first, then validate actual reachability and business exposure\.$/);
    if(match) return `Examiner d’abord les ${match[1]} avis OSV déclarés élevés ou critiques, puis vérifier leur atteignabilité et l’exposition métier.`;
    match=source.match(/^(\d+) advisories include OSV fixed-version candidates\. Validate each candidate against all findings, dependency compatibility and tests; no version is automatically approved\.$/);
    if(match) return `${match[1]} avis proposent une version corrigée selon OSV. Vérifier chaque candidat sur toutes les alertes, la compatibilité et les tests ; aucune version n’est approuvée automatiquement.`;
    return source;
  }
  // Display labels only. The original codes are never altered in saved scan JSON.
  const statusLabels = Object.freeze({
    DECLARED_GRAPH:'Graphe déclaré dans le SBOM',
    PARTIAL_GRAPH:'Graphe partiellement exploitable',
    UNAVAILABLE:'Graphe indisponible',
    TREE_ONLY:'Arbre Maven importé',
    TREE_AND_EFFECTIVE_POM:'Arbre Maven et POM effectif importés',
    NOT_IMPORTED:'Aucune preuve Maven importée'
  });
  const comparisonLabels = Object.freeze({
    MATCH:'Version conforme au SBOM',
    VERSION_MISMATCH:'Écart de version avec le SBOM',
    MISSING_FROM_SBOM:'Dépendance absente du SBOM',
    UNKNOWN:'Comparaison non déterminée'
  });
  const managementLabels = Object.freeze({
    MATCH:'Version gérée concordante',
    DIFFERS_REVIEW_OVERRIDE:'Version différente de la gestion Maven (surcharge possible)',
    NOT_IN_EFFECTIVE_MANAGEMENT:'Non déclarée dans dependencyManagement',
    UNKNOWN:'Gestion Maven non déterminée'
  });
  const sourceLabels = Object.freeze({
    MAVEN_USER_GENERATED_ARTIFACTS:'Fichiers Maven fournis manuellement'
  });
  const scopeLabels = Object.freeze({
    compile:'compilation',runtime:'exécution',test:'tests',
    provided:'fournie par le conteneur',system:'système',import:'importation'
  });
  function label(group, code) {
    const source=String(code ?? '');
    const lookup={status:statusLabels,comparison:comparisonLabels,management:managementLabels,
      source:sourceLabels,scope:scopeLabels}[group];
    return lookup?.[source] || source;
  }
  if(typeof window!=='undefined') window.LegacyGuardFrench={message,label};
})();