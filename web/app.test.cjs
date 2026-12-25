'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {test} = require('node:test');

// decision.js is loaded before app.js, as in index.html.
const source = fs.readFileSync(__dirname + '/decision.js', 'utf8') + '\n' + fs.readFileSync(__dirname + '/app.js', 'utf8');
const vulnerabilities = Array.from({length: 23}, (_, index) => ({
  id: `GHSA-demo-${String(index).padStart(4, '0')}`,
  component: index < 19 ? 'org.apache.logging.log4j:log4j-core' : 'com.fasterxml.jackson.core:jackson-databind',
  version: index < 19 ? '2.14.1' : '2.13.4'
}));
const reports = [
  {id: '11111111-1111-4111-8111-111111111111', project:'first-scan', createdAt:'2026-12-15T10:00:00Z', status:'CHECKED', componentCount:5, vulnerabilityCount:23, riskScore:100, vulnerabilities, recommendations:['Review vulnerabilities'], warnings:[], javaVersion:'11', springBootVersion:'2.7.18'},
  {id: '22222222-2222-4222-8222-222222222222', project:'second-scan', createdAt:'2026-12-15T11:00:00Z', status:'NOT_CHECKED', componentCount:5, vulnerabilityCount:0, riskScore:null, vulnerabilities:[], recommendations:[], warnings:['Offline scan']}
];

function environment({items=reports, memory=new Map()} = {}) {
  const nodes = new Map();
  let scrolled = 0;
  const callbacks = new Map();
  function el(id) {
    if (!nodes.has(id)) nodes.set(id, {
      innerHTML:'',textContent:'',className:'',
      addEventListener(event, callback) { callbacks.set(id + ':' + event, callback); },
      querySelectorAll() { return []; },
      scrollIntoView() { scrolled++; }
    });
    return nodes.get(id);
  }
  const ctx = vm.createContext({
    document: {getElementById: el, addEventListener() {}},
    sessionStorage: {
      getItem: (key) => memory.get(key) || null,
      setItem: (key, value) => memory.set(key, value),
      removeItem: (key) => memory.delete(key)
    },
    fetch: async (path, opts={}) => {
      let body;
      if (path === '/api/v1/scans') body = items.map(({vulnerabilities,recommendations,warnings,...summary})=>summary);
      else {
        const id = path.replace('/api/v1/scans/', '');
        if (opts.method === 'DELETE') {
          const idx=items.findIndex(x=>x.id===id);
          if (idx !== -1) items.splice(idx,1);
          body={deleted:true};
        } else body=items.find(x=>x.id===id);
      }
      return {ok:!!body, status:body?200:404, json:async()=>body || {error:'Not found'}};
    },
    confirm:()=>true,
    setTimeout:()=>0, clearTimeout:()=>{},
    Blob, Date, String, Map, Number, encodeURIComponent
  });
  vm.runInContext(source,ctx,{filename:'app.js'});
  return {ctx,nodes,callbacks,memory,scrolled:()=>scrolled};
}

test('all 23 OSV advisories displayed in two collapsible component groups, not silently truncated', () => {
  const e=environment();
  e.ctx.sample=reports[0];
  vm.runInContext('renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.match(html,/Avis de sécurité identifiés \(23\)/);
  assert.equal((html.match(/<details class="vuln-group"/g)||[]).length,2);
  assert.equal((html.match(/href="https:\/\/osv.dev\/vulnerability\//g)||[]).length,23);
  assert.match(html,/GHSA-demo-0022/);
  assert.match(html,/Export CSV/);
  // 3.0 PR 2: the executive summary is offered next to the technical report, with the same report language.
  assert.match(html,/data-report-base="[^"]*\/summary" href="[^"]*\/summary" download>↧ Synthèse dirigeant \(A4\)<\/a>/);
  assert.match(html,/Rechercher un avis/);
  assert.match(html,/ni un score CVSS/);
});

test('partial OSV coverage displays verified query counts without implying security clearance', () => {
  const e=environment();
  e.ctx.sample={...reports[1],status:'PARTIAL',osvCoverage:{available:true,total:5,queried:4,notQueried:1}};
  vm.runInContext('renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.match(html,/Couverture de la recherche OSV/);
  assert.match(html,/4 \/ 5 composants/);
  assert.match(html,/1 composant non interrogé/);
  assert.match(html,/Recherche incomplète/);
  assert.match(html,/ne garantit|ne prouve pas|sans preuve d.exhaustivité/);
});

test('legacy scan without coverage never displays fabricated zero or complete counts', () => {
  const e=environment();
  e.ctx.sample={...reports[0]};
  vm.runInContext('renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.match(html,/Mesure indisponible pour ce rapport historique/);
  assert.doesNotMatch(html,/0 \/ 5 composants/);
});

test('complete OSV coverage is scoped to the imported SBOM', () => {
  const e=environment();
  e.ctx.sample={...reports[0],osvCoverage:{available:true,total:5,queried:5,notQueried:0}};
  vm.runInContext('renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.match(html,/5 \/ 5 composants/);
  assert.match(html,/0 composants non interrogés/);
  assert.match(html,/cela ne prouve pas la sécurité de l.application/);
});

test('V1.4 shows component-level OSV omissions with reasons and corrective steps', () => {
  const e=environment();
  e.ctx.sample={...reports[1],status:'PARTIAL',
    osvCoverage:{available:true,total:5,queried:4,notQueried:1},
    osvDiagnostics:{available:true,gaps:[{index:4,component:'org.postgresql:postgresql',version:'42.7.3',reason:'UNSUPPORTED_ECOSYSTEM'}]}};
  vm.runInContext('renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.match(html,/Examiner les 1 entrées et les actions recommandées/);
  assert.match(html,/org.postgresql:postgresql/);
  assert.match(html,/Écosystème non pris en charge/);
  assert.match(html,/Utiliser un analyseur compatible/);
  assert.match(html,/osv-gaps\.csv/);
});

test('V1.3 historical reports must not invent reasons for components not queried', () => {
  const e=environment();
  e.ctx.sample={...reports[1],status:'PARTIAL',
    osvCoverage:{available:true,total:5,queried:4,notQueried:1}};
  vm.runInContext('renderDetail(sample)',e.ctx);
  assert.match(e.nodes.get('detail-panel').innerHTML,/Motifs indisponibles pour cet ancien rapport/);
});

test('V1.4 gap table escapes untrusted SBOM dependency names', () => {
  const e=environment();
  e.ctx.sample={...reports[1],status:'PARTIAL',
    osvCoverage:{available:true,total:1,queried:0,notQueried:1},
    osvDiagnostics:{available:true,gaps:[{index:0,component:'<img src=x onerror=alert(1)>',version:'1.0',reason:'MISSING_COORDINATES'}]}};
  vm.runInContext('renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.doesNotMatch(html,/<img src=x onerror/);
  assert.match(html,/&lt;img src=x onerror=alert\(1\)&gt;/);
  assert.match(html,/Coordonnées Maven incomplètes/);
});

test('V1.4 limits the onscreen gap table but offers complete CSV download', () => {
  const e=environment();
  const gaps=Array.from({length:105},(_,i)=>({index:i,component:'group:artifact-'+i,version:'1.0',reason:'NOT_REQUESTED'}));
  e.ctx.sample={...reports[1],osvCoverage:{available:true,total:105,queried:0,notQueried:105},osvDiagnostics:{available:true,gaps}};
  vm.runInContext('renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.equal((html.match(/<td>Recherche OSV non activée<\/td>/g)||[]).length,100);
  assert.match(html,/100 lignes affichées sur 105/);
  assert.match(html,/osv-gaps\.csv/);
});

test('untrusted component and advisory IDs are HTML-escaped and advisory links stay on OSV', () => {
  const e=environment();
  e.ctx.sample={...reports[0], vulnerabilityCount:1, vulnerabilities:[{id:'\"><img src=x onerror=alert(1)>',component:'<script>bad()</script>',version:'2.0'}]};
  vm.runInContext('renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.ok(!html.includes('<script>bad()'));
  assert.ok(!html.includes('<img src=x'));
  assert.match(html,/&lt;script&gt;bad\(\)&lt;\/script&gt;/);
  assert.match(html,/https:\/\/osv.dev\/vulnerability\//);
  assert.ok(!html.includes('href="javascript:'));
});

test('most recent report automatically selected without scrolling at startup', async () => {
  const e=environment();
  await vm.runInContext('refresh()',e.ctx);
  assert.match(e.nodes.get('detail-panel').innerHTML,/first-scan/);
  assert.equal(e.scrolled(),0);
  assert.equal(e.memory.get('legacyguard:selectedScanId'),reports[0].id);
});

test('prior selected report restored across a simulated page reload', async () => {
  const memory=new Map();
  const e1=environment({memory});
  await vm.runInContext(`openScan('${reports[1].id}',false)`,e1.ctx);
  assert.equal(memory.get('legacyguard:selectedScanId'),reports[1].id);
  const e2=environment({memory});
  await vm.runInContext('refresh()',e2.ctx);
  assert.match(e2.nodes.get('detail-panel').innerHTML,/second-scan/);
  assert.equal(e2.scrolled(),0);
});

test('deleting selected report selects remaining report', async () => {
  const items=reports.map(x=>({...x}));
  const e=environment({items});
  await vm.runInContext('refresh()',e.ctx);
  await e.callbacks.get('delete-scan:click')();
  assert.equal(items.length,1);
  assert.match(e.nodes.get('detail-panel').innerHTML,/second-scan/);
  assert.equal(e.memory.get('legacyguard:selectedScanId'),items[0].id);
});

test('remediation metadata is safely rendered with priority and candidate fixes', () => {
  const e=environment();
  e.ctx.sample={...reports[0],vulnerabilityCount:1,vulnerabilities:[{id:'GHSA-fix-test',component:'group:artifact',version:'1.0',severity:'HIGH',triage:'P1',summary:'Needs <script>review</script>',aliases:['CVE-2026-4321'],fixedVersions:['2.0.0'],enriched:true}]};
  vm.runInContext('renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.match(html,/P1 · Haute \(source ou CVSS\)/);
  assert.match(html,/2.0.0/);
  assert.match(html,/CVE-2026-4321/);
  assert.ok(!html.includes('<script>review</script>'));
});


test('V1.7 warns that unqualified advisories do not imply absence of serious issues', () => {
  const e=environment();
  e.ctx.sample={...reports[0], vulnerabilities:Array.from({length:23},(_,i)=>({
    id:'GHSA-unknown-'+i,component:'group:lib',version:'1.0',severity:'UNKNOWN',
    triage:'REVIEW',enriched:false,withdrawn:false
  }))};
  vm.runInContext('renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.match(html,/23<\/strong><span>Avis non qualifiés/);
  assert.match(html,/Un compteur de gravité haute égal à zéro ne signifie pas absence/);
  assert.match(html,/Détail non enrichi/);
});

test('V1.7 shows computed CVSS 3.1 base, source and clear non-risk boundary', () => {
  const e=environment();
  e.ctx.sample={...reports[0],vulnerabilityCount:1,vulnerabilities:[{
    id:'GHSA-cvss-example',component:'example:service',version:'1.0',
    severity:'CRITICAL',triage:'P0',cvssVersion:'3.1',cvssBaseScore:9.8,
    cvssVector:'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    severitySource:'CVSS v3.1 base calculé depuis le vecteur OSV',
    enriched:true,withdrawn:false,fixedVersions:[]
  }]};
  vm.runInContext('renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.match(html,/P0 · Critique \(source ou CVSS\)/);
  assert.match(html,/9.8\/10/);
  assert.match(html,/base CVSS v3 calculée/);
  assert.match(html,/pas un score de risque métier/);
  assert.match(html,/CVSS v3.1 base calculé depuis le vecteur OSV/);
  assert.match(html,/0<\/strong><span>Avis non qualifiés/);
});

test('V1.7 never interprets unsupported CVSS vectors or unsourced numerical data', () => {
  const e=environment();
  e.ctx.sample={...reports[0],vulnerabilityCount:1,vulnerabilities:[{
    id:'GHSA-unsupported',component:'example:service',version:'1.0',severity:'UNKNOWN',
    triage:'REVIEW',cvssVector:'CVSS:4.0/AV:N/AC:L',
    cvssBaseScore:null,cvssVersion:'',severitySource:'',enriched:true
  }]};
  vm.runInContext('renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.match(html,/Vecteur CVSS enregistré mais non interprété/);
  assert.match(html,/Gravité : UNKNOWN/);
  assert.doesNotMatch(html,/Score de base CVSS v3\.x/);
});

test('pilot dashboard includes partial OSV findings without incorrectly marking them fully checked', () => {
  const e=environment();
  const partial={...reports[0],status:'PARTIAL',project:'pilot-app',
    vulnerabilities:Array.from({length:70},(_,i)=>({id:'GHSA-pilot-'+i,component:'group:lib',version:'1.0'})),
    vulnerabilityCount:70};
  e.ctx.sampleReports=[partial,{...reports[1],project:'offline',status:'NOT_CHECKED',vulnerabilities:[
    {id:'GHSA-fake-offline',component:'group:lib',version:'1.0'}]}];
  vm.runInContext('scans=sampleReports; renderSummary()',e.ctx);
  assert.equal(e.nodes.get('m-vulns').textContent,'70');
  assert.equal(e.nodes.get('m-checked').textContent,'1');
  assert.equal(e.nodes.get('m-scan-breakdown').textContent,'0 complètes · 1 partielle');
});

test('pilot detail surfaces next decisions before long technical appendices', () => {
  const e=environment();
  e.ctx.sample={...reports[0],status:'PARTIAL',springBootVersion:'2.7.18',
    vulnerabilities:[{id:'GHSA-critical-pilot',component:'g:lib',version:'1.0',
      severity:'CRITICAL',triage:'P0',enriched:true,withdrawn:false,fixedVersions:['2.0']}]};
  vm.runInContext('renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.match(html,/Les prochaines décisions/);
  assert.match(html,/Compléter les interrogations et les fiches OSV/);
  assert.match(html,/Qualifier 1 avis critiques ou hauts/);
  assert.ok(html.indexOf('Les prochaines décisions') < html.indexOf('Couverture de la recherche OSV'));
  assert.doesNotMatch(html,/Graphe Maven V0\.5|Moteur de remédiation V0\.4/);
});

test('CISA KEV-listed Log4Shell is first even when another finding has higher CVSS triage', () => {
  const e=environment();
  e.ctx.sample={...reports[0],vulnerabilityCount:2,
    kevEvidence:{available:true,fetchedAt:'2026-12-18T20:00:00Z',
      catalogDate:'2026-12-18T12:00:00Z',matchedCves:{'CVE-2021-44228':'2021-12-10'}},
    vulnerabilities:[
      {id:'GHSA-not-kev',component:'g:other',version:'1.0',severity:'CRITICAL',
        triage:'P0',aliases:[],enriched:true,withdrawn:false},
      {id:'GHSA-jfh8-c2jp-5v3q',component:'org.apache.logging.log4j:log4j-core',
        version:'2.14.1',severity:'HIGH',triage:'P1',aliases:['CVE-2021-44228'],
        enriched:true,withdrawn:false}
    ]};
  vm.runInContext('renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.match(html,/CISA KEV · Exploitation observée/);
  assert.match(html,/CVE-2021-44228/);
  assert.ok(html.indexOf('GHSA-jfh8-c2jp-5v3q') < html.indexOf('GHSA-not-kev'),
    'KEV group must sort before a non-KEV critical severity group');
  assert.match(html,/CISA KEV : org\.apache\.logging\.log4j:log4j-core @ 2\.14\.1/);
  assert.match(html,/exploitation observée dans la nature, pas une exploitation de cette application/);
  assert.equal((html.match(/class="kev-badge"/g)||[]).length,1);
});

test('every CISA KEV component reaches the summary, highest CVSS first', () => {
  const e=environment();
  const kev=(id,component,version,cve,score)=>({id,component,version,severity:'CRITICAL',triage:'P0',
    aliases:[cve],enriched:true,withdrawn:false,cvssBaseScore:score});
  e.ctx.sample={...reports[0],vulnerabilityCount:3,
    kevEvidence:{available:true,fetchedAt:'2026-12-18T20:00:00Z',catalogDate:'2026-12-18T12:00:00Z',
      matchedCves:{'CVE-2021-44228':'2021-12-10','CVE-2021-45046':'2023-05-01','CVE-2022-22965':'2022-04-04'}},
    vulnerabilities:[
      kev('GHSA-7rjr-3q55-vv33','org.apache.logging.log4j:log4j-core','2.14.1','CVE-2021-45046',9.0),
      kev('GHSA-36p3-wjmg-h94x','org.springframework:spring-beans','5.3.17','CVE-2022-22965',9.8),
      kev('GHSA-jfh8-c2jp-5v3q','org.apache.logging.log4j:log4j-core','2.14.1','CVE-2021-44228',10)
    ]};
  vm.runInContext('renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.match(html,/CISA KEV : org\.apache\.logging\.log4j:log4j-core @ 2\.14\.1 — CVE-2021-44228, CVE-2021-45046/);
  assert.match(html,/CISA KEV : org\.springframework:spring-beans @ 5\.3\.17 — CVE-2022-22965/);
  assert.ok(html.indexOf('log4j-core @ 2.14.1 —') < html.indexOf('spring-beans @ 5.3.17 —'),
    'highest CVSS component must come first in the summary');
});

test('EPSS >= 10 % ranks right after KEV and is shown per advisory', () => {
  const e=environment();
  const adv=(id,component,version,cve,triage)=>({id,component,version,severity:'HIGH',triage,
    aliases:[cve],enriched:true,withdrawn:false});
  e.ctx.sample={...reports[0],vulnerabilityCount:3,
    kevEvidence:{available:true,fetchedAt:'2026-12-19T00:00:00Z',catalogDate:'2026-12-18T12:00:00Z',
      matchedCves:{'CVE-2021-44228':'2021-12-10'}},
    epssEvidence:{available:true,fetchedAt:'2026-12-19T00:00:00Z',scoreDate:'2026-12-18',
      scores:{'CVE-2021-44228':{epss:0.99999,percentile:1},'CVE-2020-36518':{epss:0.15,percentile:0.95},
        'CVE-2020-0001':{epss:0.001,percentile:0.3}}},
    vulnerabilities:[
      adv('GHSA-low','g:low','1.0','CVE-2020-0001','P0'),
      adv('GHSA-57j2-w4cx-62h2','com.fasterxml.jackson.core:jackson-databind','2.9.8','CVE-2020-36518','P1'),
      adv('GHSA-jfh8-c2jp-5v3q','org.apache.logging.log4j:log4j-core','2.14.1','CVE-2021-44228','P1')
    ]};
  vm.runInContext('renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.ok(html.indexOf('GHSA-jfh8-c2jp-5v3q') < html.indexOf('GHSA-57j2-w4cx-62h2') &&
    html.indexOf('GHSA-57j2-w4cx-62h2') < html.indexOf('GHSA-low'), 'KEV, then EPSS >= 10 %, then P0 without signal');
  assert.match(html,/EPSS ≥ 10 % : 1 avis hors KEV .*jackson-databind 2\.9\.8/);
  assert.match(html,/EPSS \(FIRST\) : <strong>15,0 %<\/strong>/);
  assert.match(html,/Scores EPSS \(FIRST\) du 2026-12-18/);
});

test('missing EPSS evidence is shown as not evaluated, never as low', () => {
  const e=environment();
  e.ctx.sample={...reports[0],vulnerabilities:[{id:'GHSA-x',component:'g:x',version:'1',severity:'HIGH',
    triage:'P1',aliases:['CVE-2020-0001'],enriched:true,withdrawn:false}]};
  vm.runInContext('renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.match(html,/EPSS non évalué pour ce rapport/);
  assert.doesNotMatch(html,/EPSS \(FIRST\) : <strong>/);
});

test('remediation target states major upgrades, the stay-on-major option and the family target', () => {
  const html = (() => { const e=environment(); return vm.runInContext(`remediationTarget(${JSON.stringify({
    component:'org.springframework:spring-web', currentVersion:'5.3.7',
    minimumCommonCandidate:'7.0.9', minimumCommonCandidateStatus:'RANGES_CLEAR_FOR_KNOWN_ADVISORIES',
    recommendedChange:'MAJOR', majorUpgradeRequired:true, releaseCheck:'MAVEN_CENTRAL',
    targetNote:'Aucune version de la branche 5.3 ne couvre tous les avis connus : montée de version MAJEURE nécessaire.',
    bestOnCurrentMajor:{version:'5.3.39', remainingAdvisories:['GHSA-a','GHSA-b']},
    family:{groupId:'org.springframework', installedVersion:'5.3.7', familyTarget:'7.0.9',
      note:'Monter ensemble les modules org.springframework 5.3.7.', familyStayOnMajor:{version:'5.3.39', remainingAdvisories:['GHSA-a','GHSA-b','GHSA-c']}}
  })})`, e.ctx); })();
  assert.match(html,/Version cible : <strong>7\.0\.9<\/strong> · montée de version MAJEURE · publiée sur Maven Central/);
  assert.match(html,/class="candidate-threshold major"/);
  assert.match(html,/rester sur la version majeure actuelle : <strong>5\.3\.39<\/strong> · 2 avis resteraient ouverts/);
  assert.match(html,/Famille org\.springframework 5\.3\.7 .* 5\.3\.39 \(3 avis resteraient ouverts sur la famille\)/);
});

test('legacy remediation threshold keeps its unverified wording', () => {
  const e=environment();
  const html = vm.runInContext(`remediationTarget(${JSON.stringify({component:'g:a',currentVersion:'1.0',
    minimumCommonCandidate:'1.4',minimumCommonCandidateStatus:'FIX_EVENTS_ONLY_NOT_VERIFIED'})})`, e.ctx);
  assert.match(html,/Premier seuil commun documenté par les événements OSV : <strong>1\.4<\/strong>/);
});

test('Spring Boot panel lists each line and the decision summary includes it', () => {
  const e=environment();
  const springBoot={available:true,currentVersion:'2.5.0',totalAdvisories:170,bestSameMajor:'2.7.18',fullFixOnBomManaged:'4.0.11',
    summaryLine:'Spring Boot 2.5.0 : passer à 2.7.18 corrige 39 avis sur 170 ; 4.0.11 corrige 153 avis.',
    notice:'Versions gérées lues dans les BOM Spring Boot publiés.',
    options:[{version:'2.7.18',change:'MINOR',clearedAdvisories:39,remainingOnBomManaged:119,outsideBom:['g:a@1'],migrationNote:'Même version majeure.'},
      {version:'4.0.11',change:'MAJOR',clearedAdvisories:153,remainingOnBomManaged:0,outsideBom:['g:a@1','g:b@1'],migrationNote:'Spring Boot 3+ : Java 17 minimum.'}]};
  const html=vm.runInContext(`springBootPanel(${JSON.stringify(springBoot)})`, e.ctx);
  assert.match(html,/Monter Spring Boot plutôt que chaque dépendance/);
  assert.match(html,/<strong>2\.7\.18<\/strong><br><small>meilleure option sans changement de version majeure/);
  assert.match(html,/<strong>4\.0\.11<\/strong><br><small>corrige tout ce que gère Spring Boot/);
  assert.match(html,/153 \/ 170/);
  e.ctx.sample={...reports[0],remediationPlan:{plans:[],springBoot}};
  vm.runInContext('renderDetail(sample)',e.ctx);
  assert.match(e.nodes.get('detail-panel').innerHTML,/<li>Spring Boot 2\.5\.0 : passer à 2\.7\.18 corrige 39 avis sur 170/);
  assert.equal(vm.runInContext('springBootPanel({available:false})', e.ctx), '');
});

test('overrides panel shows both blocks with copy buttons and escapes the snippet text', () => {
  const e=environment();
  const overrides={available:true,springBootParent:'2.7.18',distinctAdvisories:170,
    compatible:{entries:[{coordinate:'g:a',from:'1.0',to:'1.1',familySibling:false},{coordinate:'g:b',from:'1.0',to:'1.1',familySibling:true}],
      predictedAdvisoriesAfter:74,notice:'Bloc compatible.',maven:'<dependencyManagement>\n</dependencyManagement>\n',mavenProperties:'',gradle:"dependency 'g:a:1.1'",gradleProperties:'',
      beyondThisBlock:[{family:'com.google.guava 29.0-jre',fullTarget:'33.7.2-jre',note:'montée de version majeure nécessaire'}]},
    extended:{entries:[],predictedAdvisoriesAfter:47,notice:'Bloc étendu.',maven:'',gradle:'',beyondThisBlock:[]}};
  const html=vm.runInContext(`overridesPanel(${JSON.stringify(overrides)})`, e.ctx);
  assert.match(html,/Bloc compatible avec la pile actuelle \(recommandé\) · 1 dépendance\(s\) · estimation après application : <strong>74 avis<\/strong> sur 170/);
  assert.match(html,/<code id="ov-compatible-maven">&lt;dependencyManagement&gt;/);
  assert.match(html,/class="copy-snippet" data-copy="ov-compatible-maven"/);
  assert.match(html,/com\.google\.guava 29\.0-jre<\/strong> → 33\.7\.2-jre : montée de version majeure nécessaire/);
  assert.match(html,/Bloc étendu, à tester · 0 dépendance\(s\) · estimation après application : <strong>47 avis/);
  assert.equal(vm.runInContext('overridesPanel({available:false})', e.ctx), '');
});

test('project patch result names files, colours diffs and escapes pom content', () => {
  const e=environment();
  const r={changes:[{coordinate:'org.springframework.boot:spring-boot-starter-parent',from:'2.5.0',to:'2.7.18',how:'PARENT',where:'version du parent Spring Boot',file:'pom.xml'},
      {coordinate:'ch.qos.logback:logback-core',from:'1.2.3',to:'1.2.13',how:'DECLARED_VERSION',where:'version déclarée',file:'batch/worker/pom.xml'}],
    notes:['Java 11 déclaré'],javaVersion:'11',predictedAdvisoriesAfter:76,distinctAdvisories:170,
    modules:[{path:'pom.xml',coordinate:'com.example:parent',parent:'org.springframework.boot:spring-boot-starter-parent',localParent:false,springBoot:true},
      {path:'batch/worker/pom.xml',coordinate:'com.example:worker',parent:'batch/pom.xml',localParent:true,springBoot:true}],
    files:[{path:'pom.xml',changed:true,patchedPom:'<project><script>x</script></project>',
      diff:'--- a/pom.xml\n+++ b/pom.xml\n@@ -1,1 +1,1 @@\n-<version>2.5.0</version>\n+<version>2.7.18</version>'},
      {path:'core/pom.xml',changed:false},{path:'batch/worker/pom.xml',changed:true,patchedPom:'<project/>',diff:'--- a/batch/worker/pom.xml'}],
    patch:'diff --git a/pom.xml b/pom.xml'};
  const html=vm.runInContext(`projectPatchResult(${JSON.stringify(r)})`, e.ctx);
  assert.match(html,/<strong>2 fichier\(s\) modifié\(s\)<\/strong> sur 3 · 2 modification\(s\) · estimation après application : <strong>76 avis distincts<\/strong> sur 170 · Java 11 détecté/);
  assert.match(html,/<td><code>batch\/worker\/pom\.xml<\/code><\/td><td>ch\.qos\.logback:logback-core/);
  assert.match(html,/2 pom\.xml lus \(parents et modules\)/);
  assert.match(html,/parent <code>batch\/pom\.xml<\/code>/);
  assert.match(html,/<span class="diff-del">-&lt;version&gt;2\.5\.0&lt;\/version&gt;<\/span>/);
  assert.match(html,/git apply legacyguard\.patch/);
  assert.doesNotMatch(html,/<script>/);
  assert.doesNotMatch(html,/core\/pom\.xml<\/code><\/summary>/);
});

test('GitHub pull request result links the PR, explains no-op runs and escapes content', () => {
  const e=environment();
  const created=vm.runInContext(`githubPrResult(${JSON.stringify({status:'CREATED',number:42,url:'https://github.com/acme/erp/pull/42',
    branch:'legacyguard/compatible-55555555',baseBranch:'main',repository:'acme/erp',filesChanged:4,pomFiles:6,changes:11,
    predictedAdvisoriesAfter:3,distinctAdvisories:9,notes:['<img src=x>']})})`, e.ctx);
  assert.match(created,/<strong>Pull request n° 42 ouverte<\/strong> : <a href="https:\/\/github\.com\/acme\/erp\/pull\/42" target="_blank" rel="noopener noreferrer">/);
  assert.match(created,/Branche <code>legacyguard\/compatible-55555555<\/code> → <code>main<\/code> · 4 pom\.xml modifié\(s\) sur 6 · 11 modification\(s\)/);
  assert.match(created,/&lt;img src=x&gt;/);
  const unsafe=vm.runInContext(`githubPrResult(${JSON.stringify({status:'CREATED',number:1,url:'javascript:alert(1)',branch:'b',baseBranch:'main'})})`, e.ctx);
  assert.doesNotMatch(unsafe,/href=/);
  const noop=vm.runInContext(`githubPrResult(${JSON.stringify({status:'NOTHING_TO_DO',baseBranch:'main',repository:'acme/erp'})})`, e.ctx);
  assert.match(noop,/Rien à corriger sur la branche <code>main<\/code> de acme\/erp/);
});

test('incoming dependencies and side-effect versions are listed with their advisories, escaped', () => {
  const e=environment();
  const html=vm.runInContext(`incomingHtml(${JSON.stringify({incomingChecked:true,incomingComplete:false,
    incoming:[{coordinate:'org.springframework.security:spring-security-crypto',version:'5.7.14',via:'org.springframework.security:spring-security-core@5.7.14',advisoryIds:['GHSA-mg83']},
      {coordinate:'commons-io:commons-io',version:'2.16.1',via:'org.apache.commons:commons-compress@1.26.2',advisoryIds:[]}],
    shifted:[{coordinate:'org.checkerframework:checker-qual',from:'3.5.0',to:'<b>3.55.1</b>'}]})})`, e.ctx);
  assert.match(html,/Nouvelles dépendances apportées \(2\)/);
  assert.match(html,/<strong>org\.springframework\.security:spring-security-crypto 5\.7\.14<\/strong>, apportée par org\.springframework\.security:spring-security-core 5\.7\.14 · <span class="kev-badge">1 avis : GHSA-mg83<\/span>/);
  assert.match(html,/commons-io:commons-io 2\.16\.1<\/strong>, apportée par org\.apache\.commons:commons-compress 1\.26\.2 · aucun avis connu/);
  assert.match(html,/Versions déplacées par effet de bord \(1\)/);
  assert.match(html,/&lt;b&gt;3\.55\.1&lt;\/b&gt;/);
  assert.match(html,/possiblement incomplète/);
  assert.equal(vm.runInContext(`incomingHtml({incomingChecked:false})`, e.ctx), '');
  assert.match(vm.runInContext(`incomingHtml({incomingChecked:true,incomingComplete:true,incoming:[],shifted:[]})`, e.ctx), /Aucune nouvelle dépendance/);
});

test('imported folder keeps pom.xml files only, relative to the project root, build output skipped', () => {
  const e=environment();
  const files=[{webkitRelativePath:'shop/pom.xml'},{webkitRelativePath:'shop/api/pom.xml'},{webkitRelativePath:'shop/api/target/classes/META-INF/maven/x/pom.xml'},
    {webkitRelativePath:'shop/README.md'},{webkitRelativePath:'shop/batch/worker/pom.xml'},{webkitRelativePath:'shop/node_modules/a/pom.xml'}];
  const out=vm.runInContext(`projectPomEntries(${JSON.stringify(files)}).map(x=>x.path)`, e.ctx);
  assert.deepEqual(Array.from(out),['pom.xml','api/pom.xml','batch/worker/pom.xml']);
});

test('historic or offline scans do not fabricate a negative CISA KEV result', () => {
  const e=environment();
  e.ctx.sample={...reports[0],kevEvidence:{available:false,fetchedAt:'',catalogDate:'',matchedCves:{}},
    vulnerabilities:[{id:'GHSA-no-alias',component:'g:lib',version:'1.0',severity:'HIGH',
      triage:'P1',aliases:[],enriched:false,withdrawn:false}]};
  vm.runInContext('renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.match(html,/CISA KEV non évalué/);
  assert.doesNotMatch(html,/class="kev-badge"/);
});

test('dashboard does not inflate projects or findings when one application is rescanned', () => {
  const repeated = [
    {...reports[0], project:' legacy-payment-api ', createdAt:'2026-12-15T10:00:00Z'},
    {...reports[0], id:'33333333-3333-4333-8333-333333333333', project:'Legacy-Payment-API', createdAt:'2026-12-16T10:00:00Z', componentCount:5},
    {...reports[1], project:'legacy-payment-api', createdAt:'2026-12-15T09:00:00Z'}
  ];
  const e=environment();
  e.ctx.sampleReports=repeated;
  vm.runInContext('scans=sampleReports; renderSummary()',e.ctx);
  assert.equal(e.nodes.get('m-apps').textContent,'1');
  assert.equal(e.nodes.get('m-deps').textContent,'5');
  assert.equal(e.nodes.get('m-vulns').textContent,'23');
  assert.equal(e.nodes.get('m-checked').textContent,'2');
  assert.equal(e.nodes.get('scan-count').textContent,'3 rapports');
});

test('dashboard counts different applications separately and excludes unverified OSV matches', () => {
  const first={...reports[0], project:'app-a', vulnerabilityCount:23};
  const second={...reports[0], project:'app-b', id:'44444444-4444-4444-8444-444444444444', componentCount:12, vulnerabilities:vulnerabilities.slice(0,2)};
  const offline={...reports[1], project:'app-c', vulnerabilityCount:12, status:'NOT_CHECKED', vulnerabilities:vulnerabilities.slice(0,12)};
  const e=environment();
  e.ctx.sampleReports=[first,second,offline];
  vm.runInContext('scans=sampleReports; renderSummary()',e.ctx);
  assert.equal(e.nodes.get('m-apps').textContent,'3');
  assert.equal(e.nodes.get('m-deps').textContent,'22');
  assert.equal(e.nodes.get('m-vulns').textContent,'25');
  assert.equal(e.nodes.get('m-checked').textContent,'2');
});


test('remediation worksheet renders unverified candidates and safe text', () => {
  const e=environment();
  e.ctx.sample={...reports[0],remediationPlan:{plans:[{
    component:'com.example:<script>alert(1)</script>',currentVersion:'1.0',priority:'P0',advisoryCount:2,
    evidenceStatus:'INCOMPLETE_METADATA',warning:'Review every advisory <img src=x>',
    candidates:[{version:'1.1',changeType:'MINOR',citedByCount:1}],checklist:['Re-scan & test']
  }]}};
  vm.runInContext('renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.match(html,/Pistes de remédiation/);
  assert.match(html,/Non testée/);
  assert.match(html,/Métadonnées incomplètes/);
  assert.match(html,/1.1/);
  assert.match(html,/Plan de remédiation CSV/);
  assert.ok(!html.includes('<script>alert(1)</script>'));
  assert.ok(!html.includes('<img src=x>'));
});


test('v0.4 candidate cards render opt-in OSV recheck actions without HTML injection', () => {
  const e=environment();
  e.ctx.sample={...reports[0],remediationPlan:{plans:[{
    component:'com.example:<script>evil()</script>',currentVersion:'1.0',priority:'P1',advisoryCount:1,
    evidenceStatus:'COMPLETE_METADATA',warning:'Review',
    candidates:[{version:'1.1',changeType:'MINOR',citedByCount:1}],checklist:['Re-scan']
  }]}};
  vm.runInContext('renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.match(html,/data-candidate="1.1"/);
  assert.match(html,/class="verify-candidate"/);
  assert.match(html,/Contrôler cette version sur OSV/);
  assert.ok(!html.includes('<script>evil()</script>'));
});

test('v0.4 result messages distinguish matching, absence and inconclusive OSV checks', () => {
  const e=environment();
  e.ctx.response={verdict:'OSV_MATCHES_FOUND',matchingAdvisoryIds:['GHSA-x'],originalMatchesStillPresent:['GHSA-x']};
  assert.match(vm.runInContext('candidateResultText(response)',e.ctx),/encore 1 avis/);
  e.ctx.response={verdict:'NO_OSV_MATCHES',matchingAdvisoryIds:[]};
  assert.match(vm.runInContext('candidateResultText(response)',e.ctx),/ne prouve ni la correction complète/);
  e.ctx.response={verdict:'INCONCLUSIVE',reason:'OSV temporarily unavailable'};
  assert.match(vm.runInContext('candidateResultText(response)',e.ctx),/non concluant/);
});

test('v0.4 clicking a candidate sends only the selected Maven coordinates and renders safe text', async () => {
  const e=environment();
  const output={textContent:'',innerHTML:''};
  let onClick;
  const button={dataset:{component:'group:artifact',installed:'1.0.0',candidate:'1.2.0'},disabled:false,
    closest:()=>({querySelector:()=>output}),
    addEventListener:(event,fn)=>{if(event==='click')onClick=fn;}};
  const detail=e.nodes.get('detail-panel') || (()=>{vm.runInContext("el('detail-panel')",e.ctx);return e.nodes.get('detail-panel');})();
  detail.querySelectorAll=(selector)=>selector==='.verify-candidate'?[button]:[];
  e.ctx.sample={...reports[0],remediationPlan:{plans:[{component:'group:artifact',currentVersion:'1.0.0',priority:'P1',advisoryCount:1,
    evidenceStatus:'COMPLETE_METADATA',warning:'Review',candidates:[{version:'1.2.0',changeType:'MINOR',citedByCount:1}],checklist:['Test']} ]}};
  let sent;
  e.ctx.fetch=async (path,options)=>{
    sent={path,options};
    return {ok:true,status:200,json:async()=>({verdict:'INCONCLUSIVE',reason:'<img src=x onerror=alert(1)>'})};
  };
  vm.runInContext('selected=sample;renderDetail(sample)',e.ctx);
  assert.equal(typeof onClick,'function');
  await onClick();
  assert.equal(sent.path,`/api/v1/scans/${reports[0].id}/verify-candidate`);
  assert.deepEqual(JSON.parse(sent.options.body),{component:'group:artifact',currentVersion:'1.0.0',candidateVersion:'1.2.0'});
  assert.equal(sent.options.method,'POST');
  assert.match(output.textContent,/non concluant/);
  assert.equal(output.innerHTML,'');
  assert.equal(button.disabled,false);
});


test('v0.5 graph topology renders direct/transitive inventory with escaped untrusted labels', () => {
  const e=environment();
  e.ctx.sample={...reports[0],dependencyAnalysis:{
    status:'DECLARED_GRAPH',summary:{directDependencies:2,transitiveDependencies:3,unclassifiedComponents:0,unresolvedRefs:0},
    components:[{component:'<script>bad()</script>',version:'1.0',classification:'TRANSITIVE_DECLARED',examplePath:['root','<img src=x>']}],
    versionVariants:[{component:'example:lib',versions:['1.0','2.0']}],warnings:['BOM source <img> unknown']
  }};
  vm.runInContext('renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.match(html,/Relations entre dépendances/);
  assert.match(html,/Directes : <strong>2<\/strong>/);
  assert.match(html,/Transitives : <strong>3<\/strong>/);
  assert.match(html,/Versions multiples détectées/);
  assert.match(html,/Graphe CSV/);
  assert.ok(!html.includes('<script>bad()</script>'));
  assert.ok(!html.includes('<img src=x>'));
  assert.match(html,/&lt;script&gt;bad\(\)&lt;\/script&gt;/);
});

test('v0.5 older scan without graph shows a transparent unavailable status', () => {
  const e=environment();
  e.ctx.sample={...reports[0]};
  vm.runInContext('renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.match(html,/Relations entre dépendances/);
  assert.match(html,/UNAVAILABLE/);
  assert.match(html,/régénérer un SBOM CycloneDX/);
});

test('v0.5 graph preview is explicitly bounded, with full CSV export', () => {
  const e=environment();
  e.ctx.sample={...reports[0], dependencyAnalysis:{status:'DECLARED_GRAPH',summary:{},versionVariants:[],warnings:[],
    components:Array.from({length:111},(_,i)=>({component:`example:lib${i}`,version:'1.0',classification:'TRANSITIVE_DECLARED',examplePath:['root']}))}};
  vm.runInContext('renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.match(html,/Aperçu limité aux 100 premières lignes/);
  assert.ok(html.includes('example:lib99'));
  assert.ok(!html.includes('example:lib110'));
  assert.match(html,/Graphe CSV/);
});
test('historic English recommendations and warnings render in French without changing or executing source text', () => {
  const e=environment();
  e.ctx.window={};
  vm.runInContext(fs.readFileSync(__dirname+'/locale-fr.js','utf8'), e.ctx);
  const rec='No Spring Boot core dependency was identified; verify the framework and build configuration manually.';
  const warning='A dependency inventory cannot detect application logic, configuration, or runtime vulnerabilities.';
  const unsafe='<img src=x onerror=alert(1)>';
  e.ctx.sample={...reports[1], recommendations:[rec,'Run build, unit and integration tests after each dependency or framework migration.',unsafe],warnings:[warning]};
  vm.runInContext('renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.match(html,/Aucune dépendance principale Spring Boot identifiée/);
  assert.match(html,/tests unitaires et d’intégration/);
  assert.match(html,/Un inventaire de dépendances ne détecte pas/);
  assert.ok(!html.includes(rec));
  assert.ok(!html.includes(warning));
  assert.ok(!html.includes(unsafe));
  assert.match(html,/&lt;img src=x onerror=alert\(1\)&gt;/);
  assert.equal(e.ctx.sample.recommendations[0],rec,'the original scan is not mutated');
});

test('graph diagnostic shows understandable French status and translates a known legacy warning', () => {
  const e=environment();
  e.ctx.window={};
  vm.runInContext(fs.readFileSync(__dirname+'/locale-fr.js','utf8'),e.ctx);
  const oldWarning="Un SBOM ne prouve pas l'origine d'une version geree par un BOM Maven ou un parent POM. Utiliser effective-pom et dependency:tree.";
  const graph={status:'DECLARED_GRAPH',summary:{directDependencies:2,transitiveDependencies:3},components:[],versionVariants:[],warnings:[oldWarning]};
  e.ctx.sample={...reports[0],dependencyAnalysis:graph};
  vm.runInContext('renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.match(html,/Graphe déclaré dans le SBOM/);
  assert.match(html,/Le SBOM ne permet pas de confirmer l’origine/);
  assert.ok(!html.includes('>DECLARED_GRAPH<'));
  assert.ok(!html.includes(oldWarning));
  assert.equal(graph.status,'DECLARED_GRAPH');
  assert.equal(graph.warnings[0],oldWarning);
});

test('re-rendering the same report replaces its HTML instead of duplicating technical sections', () => {
  const e=environment();
  e.ctx.sample={...reports[0],dependencyAnalysis:{
    status:'DECLARED_GRAPH',summary:{},components:[],versionVariants:[],warnings:[]
  }};
  vm.runInContext('renderDetail(sample);renderDetail(sample)',e.ctx);
  const html=e.nodes.get('detail-panel').innerHTML;
  assert.equal((html.match(/<h4 class="detail-subheading">Relations entre dépendances<\/h4>/g)||[]).length,1);
  assert.equal((html.match(/<h4 class="detail-subheading">Pistes de remédiation<\/h4>/g)||[]).length,1);
  assert.equal((html.match(/class="report-actions"/g)||[]).length,1);
});

test('Gradle project folder: build scripts, properties and version catalog are imported, build output is skipped', () => {
  const e=environment();
  e.ctx.picked=['shop/settings.gradle.kts','shop/build.gradle.kts','shop/gradle.properties','shop/gradle/libs.versions.toml',
    'shop/core/build.gradle.kts','shop/api/build.gradle','shop/build/tmp/build.gradle.kts','shop/.gradle/x/gradle.properties',
    'shop/core/src/Main.java','shop/libs.versions.toml','shop/gradle/wrapper/gradle-wrapper.properties','shop/legacy/pom.xml']
    .map(p=>({webkitRelativePath:p,name:p.split('/').pop()}));
  const paths=vm.runInContext('projectPomEntries(picked).map(e=>e.path)',e.ctx);
  assert.deepEqual([...paths],['build.gradle.kts','gradle.properties','settings.gradle.kts','api/build.gradle',
    'core/build.gradle.kts','gradle/libs.versions.toml','legacy/pom.xml']);
});

test('Gradle patch result names Gradle projects and the catalog and constraint change kinds', () => {
  const e=environment();
  e.ctx.r={buildSystem:'gradle',files:[{path:'gradle/libs.versions.toml',changed:true,diff:'@@ -1 +1 @@'}],
    modules:[{path:'build.gradle.kts',coordinate:'(racine)',parent:''},{path:'core/build.gradle.kts',coordinate:':core',parent:'build.gradle.kts',localParent:true}],
    changes:[{file:'gradle/libs.versions.toml',coordinate:'org.apache.commons:commons-text',from:'1.9',to:'1.10.0',how:'CATALOG_VERSION',where:'[versions]'},
      {file:'core/build.gradle.kts',coordinate:'commons-io:commons-io',from:'2.6',to:'2.14.0',how:'CONSTRAINT_ADDED',where:'constraints'}],
    notes:[],predictedAdvisoriesAfter:8,distinctAdvisories:108};
  const html=vm.runInContext('projectPatchResult(r)',e.ctx);
  assert.match(html,/2 projets Gradle lus/);
  assert.match(html,/catalogue de versions/);
  assert.match(html,/ajout contrainte Gradle/);
  assert.match(html,/Télécharger ce fichier/);
  assert.ok(!html.includes('pom.xml lus'));
  e.ctx.p={status:'CREATED',buildSystem:'gradle',number:3,url:'https://github.com/a/b/pull/3',branch:'legacyguard/compatible-1',baseBranch:'main',filesChanged:2,pomFiles:5,changes:4};
  assert.match(vm.runInContext('githubPrResult(p)',e.ctx),/2 fichier\(s\) Gradle modifié\(s\) sur 5/);
});

test('Patch for another project: shown for review, never offered for download; incomplete analysis flagged', () => {
  const e=environment();
  e.ctx.r={buildSystem:'maven',projectMatch:false,analysisComplete:false,estimateAdjusted:true,
    files:[{path:'pom.xml',changed:true,diff:'@@ -1 +1 @@'}],modules:[],changes:[{file:'pom.xml',coordinate:'a:b',from:'1',to:'2',how:'DECLARED_VERSION',where:'x'}],
    notes:[],predictedAdvisoriesAfter:3,distinctAdvisories:9};
  const html=vm.runInContext('projectPatchResult(r)',e.ctx);
  assert.match(html,/ne contiennent pas le projet analysé/);
  assert.match(html,/Analyse incomplète/);
  assert.match(html,/ajustée au patch réellement produit/);
  assert.ok(!html.includes('pom-download-patch') && !html.includes('pom-download-file'), 'no download for another project');
  e.ctx.r={buildSystem:'gradle',analysisComplete:false,nothingToFix:true,files:[{path:'build.gradle',changed:false}],modules:[],changes:[],notes:[]};
  const clean=vm.runInContext('projectPatchResult(r)',e.ctx);
  assert.ok(!clean.includes('Aucune modification nécessaire'), 'incomplete analysis never reads as « nothing needed »');
});

test('Existing LegacyGuard pull request reported instead of a duplicate', () => {
  const e=environment();
  e.ctx.p={status:'ALREADY_OPEN',number:42,url:'https://github.com/a/b/pull/42',branch:'legacyguard/compatible-1'};
  const html=vm.runInContext('githubPrResult(p)',e.ctx);
  assert.match(html,/n° 42 propose déjà exactement ces modifications/);
  assert.match(html,/href="https:\/\/github.com\/a\/b\/pull\/42"/);
});

test('GitHub: nothing to change on an incomplete analysis is not presented as a validation', () => {
  const e=environment();
  e.ctx.p={status:'NOTHING_TO_DO',analysisComplete:false,repository:'a/b',baseBranch:'main',notes:['Analyse incomplète : 5 dépendance(s) sur 8']};
  const html=vm.runInContext('githubPrResult(p)',e.ctx);
  assert.match(html,/Analyse incomplète/);
  assert.match(html,/ne vaut pas validation/);
  assert.ok(!html.includes('Rien à corriger'), html);
  e.ctx.p={status:'CREATED',analysisComplete:false,number:3,url:'https://github.com/a/b/pull/3',branch:'x',baseBranch:'main',filesChanged:1,pomFiles:2,changes:1};
  assert.match(vm.runInContext('githubPrResult(p)',e.ctx),/Analyse incomplète/);
});
