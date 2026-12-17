# LegacyGuard V0.6 - Maven evidence reconciliation

## Scope and trust boundary

Read-only diagnostics from user-supplied output of **Maven Dependency Plugin JSON `dependency:tree`** and optionally **Maven Help Plugin XML `effective-pom`**. LegacyGuard does not run Maven, download JARs, compile customer projects, install plugins, open pull requests or certify candidate compatibility. It compares submitted evidence with an existing CycloneDX scan and saves only a derived summary, not the original XML/POM.

The output files must correspond to the **same project revision, Maven modules, active profiles and scopes** as the SBOM. The effective POM represents the merged Maven model; it does not reliably identify the parent or imported BOM that introduced a version. An effective POM managed-version mismatch may reflect an intentional override, not a conflict.

## Démonstration sans Maven

1. Dans LegacyGuard, importer `samples/graph-demo-sbom.json` (hors ligne).
2. Sur ce rapport, importer `samples/maven-demo-tree.json` et `samples/maven-demo-effective-pom.xml`.
3. Le résultat attendu compte 5 dépendances résolues, 3 correspondances exactes, 1 divergence de version, 1 composant absent du SBOM et 1 divergence de version gérée.

Ces deux fichiers Maven sont **des exemples synthétiques** conçus pour l'interface et les tests ; ils ne prouvent rien concernant une application réelle.

## Generate evidence (trusted Maven repository only)

From the repository or the selected module, using a local Maven wrapper or `mvn`:

```powershell
.\mvnw.cmd -B org.apache.maven.plugins:maven-dependency-plugin:3.9.0:tree "-DoutputType=json" "-DoutputFile=target/dependency-tree.json"
.\mvnw.cmd -B org.apache.maven.plugins:maven-help-plugin:3.5.2:effective-pom "-Doutput=target/effective-pom.xml"
```

Generate the matching CycloneDX SBOM (same profile/module) and import it into LegacyGuard. Select the scan, then import `target/dependency-tree.json` and optionally `target/effective-pom.xml` under **Diagnostic Maven V0.6**. Both files are read locally; no source code is transmitted to OSV by this step. **Never generate Maven artifacts from an untrusted repository outside an isolated environment**: Maven plugins run executable build code.

The dependency-tree JSON source is a hierarchical object with `groupId`, `artifactId`, `version`, `scope`, and nested `children`. Versions are sourced from Maven's actual resolution for this invocation; no future-version resolution is performed by LegacyGuard.

## API

`POST /api/v1/scans/{id}/maven-evidence`, content-type `application/json`, at most 2 MiB:

```json
{
  "dependencyTree": {"groupId":"example","artifactId":"app","version":"1.0","children":[]},
  "effectivePom": "<project>...</project>"
}
```

Omit `effectivePom` if unavailable. `GET /api/v1/scans/{id}/maven-evidence` retrieves the saved derived analysis or returns `{ "status": "NOT_IMPORTED" }` if nothing has been imported. Deleting a scan also deletes its Maven evidence. Raw effective POM is not retained. The API is **localhost-only and unauthenticated**: never publish it as-is.

## Meaning of results

- `MATCH`: exact coordinate+version appears in both Maven tree and the scan's SBOM.
- `VERSION_MISMATCH`: the coordinate exists, but that resolved version does not appear in the SBOM.
- `MISSING_FROM_SBOM`: resolved Maven coordinate is missing from the imported SBOM.
- `sbomEntriesNotMatchedInTree`: count of SBOM coordinate+version entries not found in the tree. Scope/module differences are frequent causes.
- `DIRECT_TREE` and `TRANSITIVE_TREE`: based on the provided tree, not inferred from arbitrary SBOM ordering.
- `DIFFERS_REVIEW_OVERRIDE`: effective-pom managed version differs from Maven-resolved version. This is a review signal only.
- `multipleVersionsInTree`: versions listed in the tree across paths. NOT proof of a classpath conflict.

The result includes at most 300 component rows and 80 version variants for display; counts reflect all processed nodes up to the 10,000-node safety cap. The HTML does not render raw XML or allow script execution from imported file text.

## Caveats

- No actual dependency resolution is performed *inside* LegacyGuard: Maven already resolved what appears in the supplied tree.
- Parsing an XML file is not proof of its provenance or freshness. DTDs/entities are forbidden, as are remote XML entity lookups.
- Multi-module aggregates and profile-specific output require separate, explicitly labeled evidence for meaningful comparison.
- No inference of version ownership by a particular BOM; no automatic fix, branch, version bump or dependency-update PR.
- Future work: trace version sources from Maven verbose model or build metadata, produce a target dry-run on a disposable worktree and compare regenerated SBOMs.

Official references: https://maven.apache.org/plugins/maven-dependency-plugin/examples/tree-mojo.html and https://maven.apache.org/plugins/maven-help-plugin/effective-pom-mojo.html.