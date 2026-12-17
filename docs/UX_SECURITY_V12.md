# LegacyGuard V1.2 — ergonomie, messages français et expiration de session

## Livré

1. La barre latérale sépare visuellement l'espace LOCAL et le rôle de la session.
2. Le tableau de bord (menus, en-têtes et pictogrammes de scan) est harmonisé en français.
3. Les **nouveaux** rapports produisent recommandations et avertissements en français.
4. Les **anciens** rapports conservent leurs données sur disque. Le navigateur traduit seulement une liste stricte de messages connus, sans modifier la source ni prétendre traduire les avis tiers. Les messages inconnus restent d'origine et sont échappés à l'affichage.
5. Les sessions locales sont invalidées par le serveur après **30 minutes d'inactivité** OU **8 heures absolues**, la première échéance faisant foi. L'activité HTTP autorisée prolonge seulement l'inactivité, jamais la limite absolue. La déconnexion révoque le jeton serveur.
6. Les doublons d'en-têtes Cookie et CSRF sont rejetés ; l'Origin unique est toujours exigé pour les changements d'état. En cas de retour HTTP 401 pendant une session, le navigateur recharge l'écran de connexion.
7. La déconnexion n'est affichée comme réussie que si le serveur confirme la révocation. Codes temporaires à récupérer dans le terminal, jamais dans l'interface ni dans une capture.

## Vérifier localement

```powershell
cd "$HOME\legacyguard"
git pull --ff-only origin main
powershell -ExecutionPolicy Bypass -File .\run.ps1
```

Ouvrir http://127.0.0.1:8080, se connecter via le code ADMIN du terminal. Vérifier la présentation séparée du rôle, choisir un ancien rapport `graph-demo` et constater l'affichage en français des recommandations historiquement rédigées en anglais. Tester les rôles VIEWER/REVIEWER, puis la déconnexion. Les anciens scans et les fichiers de preuve restent en place.

Le contrôle des expirations de session est testé avec une **horloge simulée** dans `LocalAccessExpiryTests` sans attendre 30 minutes réelles. Des tests HTTP vérifient les permissions, le cookie, les en-têtes et la déconnexion.

## Garanties et limites

- Toujours un prototype **strictement local** (127.0.0.1) ; pas de TLS et aucune identité d'entreprise vérifiée.
- Les codes et cookies restent valables uniquement sur le processus local ; accès au terminal = risque d'accès. Aucun SSO, annuaire ou vrai double contrôle humain.
- Les timeouts sont côté serveur mais ne remplacent ni les politiques de poste de travail ni la protection contre des attaques sur le système local.
- Le worker public PetClinic V1.1 n'est pas modifié, et le code client inconnu **reste interdit**. Aucun build n'est lancé par le nouvel affichage.
- Les exports HTML d'anciens rapports restent dans leur langue d'enregistrement ; la traduction V1.2 concerne la vue web et les nouveaux rapports.
- L'ergonomie V1.2 et les expirations sont inspirées des principes du [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) et [OWASP CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html). Les timeouts 30 min / 8 h ne constituent pas une certification OWASP ou conformité entreprise.