# LegacyGuard V1.1 — Accès locaux, validation explicite, worker VM public épinglé

## Ce qui est effectivement livré

### 1. Authentification et contrôle d'accès côté serveur

L'application demeure **locale sur 127.0.0.1**. Au démarrage, le terminal affiche trois codes aléatoires (VISITEUR, VALIDATEUR, ADMIN). Chaque code est différent et change à chaque redémarrage. Ils ne sont jamais écrits dans les fichiers de projet. Le code est saisi dans l'écran de connexion : l'API crée une session en mémoire et renvoie un cookie `LG_SESSION` avec `HttpOnly`, `SameSite=Strict`, `Path=/`, durée maximale de 8 heures. Le navigateur conserve un jeton CSRF seulement en mémoire JavaScript et le transmet avec les requêtes mutantes ; l'API exige aussi un en-tête `Origin` correspondant à `http://127.0.0.1:<port>`.

| Rôle | Lecture des rapports | Import / contrôle des preuves ZIP et vérification OSV candidate | Création/suppression de scans et import Maven |
|---|---|---|---|
| `VIEWER` | Oui | Non | Non |
| `REVIEWER` | Oui | Oui | Non |
| `ADMIN` | Oui | Oui | Oui |

Le serveur applique les droits aux routes ; les boutons du navigateur sont également désactivés lorsque le rôle ne permet pas l'action. `GET /api/v1/session` vérifie la session, `POST /api/v1/session` ouvre une session et `DELETE /api/v1/session` la révoque. Les tentatives erronées répétées sont limitées. Les anciens scans restent sur le disque local et sont consultables après connexion.

**Restrictions** : ces codes prouvent uniquement la possession de secrets éphémères affichés sur ce PC. Ils **ne prouvent aucune identité humaine, appartenance à une organisation, approbation indépendante ou délégation légale**. Le HTTP sans TLS est toléré uniquement sur loopback ; ne pas exposer le port, faire du reverse proxy, ou utiliser un PC partagé. Les codes apparaissent dans le terminal, qu'il faut protéger. Aucun SSO, annuaire d'entreprise, contrôle de tenant, audit persistant ou chiffrement du stockage.

### 2. Worker « VM » public sur GitHub Actions — admission séparée

Workflow `Pinned public VM worker demo V1.1` : un premier job GitHub-hosted **admission** valide une demande **fixe**, sans exécuter Maven ni un projet ; il produit un contrat JSON avec SHA-256. Un **second job sur une machine GitHub-hosted distincte** vérifie cette empreinte, contrôle la révision publique autorisée, clone exclusivement `spring-projects/spring-petclinic` au commit `9a5d50cf5343558e12b528f7299af8698fb753fc`, puis lance seulement six tests sélectionnés avec Maven et conserve le rapport. Il ne dispose que de `contents:read` et checkout `persist-credentials:false`. Une erreur d'admission, de test ou de preuve bloque le job.

Le workflow refuse les URL, chemins et commandes arbitraires. Un lancement manuel exige la confirmation `APPROVE_PUBLIC_PINNED_VM_DEMO`. Ce texte n'est pas une approbation indépendante par une personne habilitée ; les déclenchements `push` du dépôt exécutent aussi le scénario public fixé.

**Limites critiques** : `ubuntu-latest` est un runner GitHub-hébergé à usage unique et non une VM privée administrée par LegacyGuard. Les restrictions d'egress au niveau du réseau ne sont pas prouvées ni appliquées, les dépendances Maven se téléchargent depuis Internet sur le runner, et les approbations humaines / signatures d'attestation ne sont pas configurées. Il est donc **interdit d'introduire du code client ou un dépôt privé dans ce workflow**. Pour un vrai produit B2B, il faut un provisionneur VM dédié par mission, une attestation d'identité du worker, une restriction egress côté hyperviseur/réseau, un gestionnaire d'identités et une suppression vérifiable des données.

### 3. Écran de preuves V1.1

La section **Examiner les preuves du pipeline** affiche un tableau lisible : nombre de fichiers vérifiés, tests avant/après, versions modifiées, état du conteneur et portée du contrôle OSV. Une checklist liste les validations humaines à compléter. Le rapport `EVIDENCE_CONSISTENT_UNATTESTED` exprime uniquement une cohérence documentaire avec une empreinte extérieure fournie : il ne constitue pas une attestation signée, une compatibilité de production, une absence de vulnérabilités ou une autorisation de correctif.

## Tester sur ton ordinateur

Dans PowerShell :

```powershell
cd "$HOME\legacyguard"
git status
git pull --ff-only origin main
powershell -ExecutionPolicy Bypass -File .\run.ps1
```

Lis le code **ADMIN** dans le terminal, ouvre <http://127.0.0.1:8080>, sélectionne **Administrateur** et saisis ce code. Tu retrouveras tes rapports. Dans le tableau de bord, teste ensuite l'archive V0.9 avec l'empreinte externe du manifeste, puis ferme la session grâce au bouton **Quitter**.

Pour tester les permissions : ferme la session, connecte-toi comme **Lecteur** avec son code ; la consultation des rapports doit fonctionner, tandis que la création d'analyses et le contrôle de ZIP sont interdits. Connecte-toi comme **Validateur** pour importer les preuves sans pouvoir créer/supprimer les scans. Les contrôles sont réellement appliqués par l'API.

## Vérification automatique

```bash
bash ./test.sh
```

La CI GitHub exécute les tests Java (sessions HTTP, CSRF, rôles, révocation, API historique), JS (formulaire/session et rapport), Python (contrat VM public). La nouvelle CI `Pinned public VM worker demo V1.1` complète cette validation par un vrai build sur un runner séparé. La présence d'un succès n'autorise toujours pas la moindre exécution de code client.