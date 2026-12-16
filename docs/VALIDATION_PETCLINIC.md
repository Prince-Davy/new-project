# Validation sur une vraie application Java : Spring PetClinic

Cette procédure valide **l'import CycloneDX** de LegacyGuard sur un projet open source réel et reproductible.

## Source de référence

- Projet : https://github.com/spring-projects/spring-petclinic
- Révision épinglée (CI) : `3be767b4d6ebde5e331302c546d31a3e6884737c`
- Le workflow `.github/workflows/petclinic-smoke.yml` télécharge ce commit dans un runner GitHub isolé.
- Le SBOM est créé à l'aide du plugin CycloneDX Maven 2.9.3.
- Le scanner LegacyGuard importe le SBOM **hors ligne** et vérifie que les composants sont reconnus.

Le test **ne démontre pas** l'absence de vulnérabilité : OSV n'est pas interrogé automatiquement par ce workflow. L'analyse en ligne reste un contrôle distinct, dépendant des données OSV disponibles le jour du scan.

## Test automatisé

Ouvrir **Actions > Real-world PetClinic smoke test** puis sélectionner **Run workflow**. Le test démarre aussi sur les modifications du moteur Java ou de son workflow.

Une exécution réussie fournit les artefacts :
- `petclinic-source/target/bom.json` : inventaire logiciel réel ;
- `petclinic-scan.json` : résultat d'import LegacyGuard.

Le téléchargement de ces artefacts est disponible dans la page de l'exécution GitHub Actions pendant 7 jours.

## Reproduire sur Windows PowerShell (facultatif)

Utiliser du code open source de confiance ; **Maven exécute des plugins**, donc ne pas lancer les commandes sur des repositories inconnus ou professionnels sans autorisation.

```powershell
cd $HOME
git clone https://github.com/spring-projects/spring-petclinic.git petclinic-reference
cd petclinic-reference

# Pour reproduire exactement la version testée sur GitHub :
git checkout 3be767b4d6ebde5e331302c546d31a3e6884737c

.\mvnw.cmd -B org.cyclonedx:cyclonedx-maven-plugin:2.9.3:makeAggregateBom "-DoutputFormat=json"
Test-Path .\target\bom.json
```

Dans LegacyGuard (http://127.0.0.1:8080), cliquer **Nouvelle analyse** et importer `$HOME\petclinic-reference\target\bom.json`.

Pour tester OSV, cocher l'option de vérification en ligne. Les noms et versions des composants Maven sont alors transmis à OSV.dev. Un score ou un nombre d'avis ne constitue ni une preuve de vulnérabilité exploitable ni une certification de sécurité.

## Critères d'acceptation

- Le fichier SBOM existe et est conforme au JSON attendu par LegacyGuard.
- L'import ne provoque aucune exception.
- Le résultat contient au moins 10 composants et un nom d'application.
- Le statut est `NOT_CHECKED` pour ce test hors ligne (important : aucun contrôle de vulnérabilités n'a été exécuté).
- Toute régression d'import fait échouer la CI.

Si ce test échoue, vérifier d'abord la compatibilité des versions Maven/CycloneDX et le format du SBOM avant de modifier le moteur.
