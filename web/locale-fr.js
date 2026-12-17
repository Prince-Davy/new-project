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
      'Exécuter la compilation, les tests unitaires et d’intégration après chaque migration de dépendance ou de framework.']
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
  if(typeof window!=='undefined') window.LegacyGuardFrench={message};
})();