'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {test} = require('node:test');

const source = fs.readFileSync(__dirname + '/app.js', 'utf8');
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
  assert.match(html,/Rechercher un avis/);
  assert.match(html,/ni un score CVSS/);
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
  assert.match(html,/P1 · Haute déclarée/);
  assert.match(html,/2.0.0/);
  assert.match(html,/CVE-2026-4321/);
  assert.ok(!html.includes('<script>review</script>'));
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
  assert.match(html,/Moteur de remédiation V0.3/);
  assert.match(html,/Non testée/);
  assert.match(html,/Métadonnées incomplètes/);
  assert.match(html,/1.1/);
  assert.match(html,/Plan de remédiation CSV/);
  assert.ok(!html.includes('<script>alert(1)</script>'));
  assert.ok(!html.includes('<img src=x>'));
});