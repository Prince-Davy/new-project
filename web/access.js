'use strict';
/* V1.2: local roles, HTTP-only session cookie and expiry-aware browser interaction. */
(() => {
  let session = null;
  const rank = {VIEWER:0,REVIEWER:1,ADMIN:2};
  const can = (required) => !!session && rank[session.role] >= rank[required];
  // 3.0 lot 1: what this session may do (distribution ∩ mission ∩ role) is decided by the server and only displayed here.
  const operation = (name) => (session && session.operations && session.operations[name]) || null;
  const allows = (name) => !!operation(name)?.allowed;
  const why = (name) => operation(name)?.message || (operation(name) ? '' : 'Opération non proposée par ce serveur');
  const reason = (name) => operation(name)?.reason || 'UNAVAILABLE';
  const gate = (element, name) => { if(element){element.disabled=!allows(name);element.title=allows(name)?'':why(name);} };
  function withAuth(options={}) {
    const headers = {...(options.headers || {})};
    const method = String(options.method || 'GET').toUpperCase();
    if(method !== 'GET' && method !== 'HEAD' && session) headers['X-CSRF-Token'] = session.csrfToken;
    return {...options,headers,credentials:'same-origin'};
  }
  function applyRoleUI() {
    const role = session?.role || 'VIEWER';
    const label = document.getElementById('access-role-label');
    // Next to the role, the distribution and mission sent by the server, when they differ from the standard one.
    const dist = session?.distribution, mission = session?.mission;
    const scope = dist && dist !== 'standard' ? ` · distribution ${dist}` : '';
    const narrowed = mission && mission !== dist ? ` · mission ${mission}` : '';
    if(label) label.textContent = (({VIEWER:'Lecteur',REVIEWER:'Validateur',ADMIN:'Administrateur'})[role] || 'Non identifié') + scope + narrowed;
    for(const id of ['top-new','hero-new','nav-new','hero-demo','how-demo']) gate(document.getElementById(id),'SBOM_IMPORT');
    gate(document.querySelector('.evidence-import-button'),'EVIDENCE_REVIEW');
    const status=document.querySelector('.evidence-status');
    if(status && allows('EVIDENCE_REVIEW') && status.textContent.includes('Validation réservée'))status.textContent='';
  }
  function loginOverlay() {
    return new Promise(resolve => {
      const layer=document.createElement('div');
      layer.id='local-login-overlay'; layer.className='local-login-overlay';
      layer.innerHTML=`<form class="local-login-card"><div class="local-login-logo">L</div><h2>LegacyGuard · accès local</h2><p>Choisissez un rôle et saisissez le code temporaire affiché dans le terminal PowerShell au démarrage.</p><label>Rôle<select name="role"><option value="VIEWER">Lecteur · consultation</option><option value="REVIEWER">Validateur · vérification des preuves</option><option value="ADMIN">Administrateur · gestion des scans</option></select></label><label>Code d’accès temporaire<input name="code" type="password" autocomplete="off" required placeholder="Code affiché dans le terminal"></label><button class="primary" type="submit">Ouvrir la session locale</button><div class="local-login-error" role="alert" aria-live="polite"></div><small>Accès limité à 8 heures, avec déconnexion après 30 minutes sans activité. Aucune identité d’entreprise vérifiée. Le serveur reste exclusivement sur 127.0.0.1.</small></form>`;
      document.body.appendChild(layer);
      const form=layer.querySelector('form'),status=layer.querySelector('.local-login-error');
      form.addEventListener('submit',async e=>{
        e.preventDefault();const button=form.querySelector('button');button.disabled=true;status.textContent='Vérification du code…';
        try {
          const response=await fetch('/api/v1/session',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({role:form.elements.role.value,code:form.elements.code.value})});
          const data=await response.json();if(!response.ok)throw new Error(data.error||'Code refusé');
          session=data;form.elements.code.value='';layer.remove();applyRoleUI();resolve(session);
        }catch(error){status.textContent=error.message||'Connexion impossible';}
        finally{button.disabled=false;}
      });
    });
  }
  async function start() {
    try {
      const r=await fetch('/api/v1/session',{credentials:'same-origin',cache:'no-store'});
      if(r.ok){session=await r.json();applyRoleUI();return session;}
    } catch { /* The login dialog offers a retry. */ }
    return loginOverlay();
  }
  async function logout() {
    if (!session) return;
    const response=await fetch('/api/v1/session',withAuth({method:'DELETE'}));
    if (!response.ok) throw new Error('Déconnexion non confirmée par le serveur ; réessayez.');
    session=null;
    window.location.reload();
  }
  function expired() {
    if (!session) return;
    session=null;
    window.location.reload();
  }
  window.LegacyGuardAuth={start,withAuth,can,allows,why,reason,applyRoleUI,logout,expired,getRole:()=>session?.role||null,getLaunchScan:()=>session?.launchScan||null,
    distribution:()=>session?.distribution||null};
})();