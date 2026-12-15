# LegacyGuard — Java dependency intelligence (MVP)

**Local-first, zero-dependency Java 21 service + web dashboard** that imports CycloneDX JSON, optionally checks Maven dependencies against OSV.dev, stores analysis history locally, and creates a printable HTML assessment report.

> Status: validated local MVP, **not** a production multi-tenant SaaS or a compliance certification. This repository deliberately binds only to `127.0.0.1` and has **no authentication**. Never publish port 8080 to the Internet.

## Run (Windows PowerShell)

Prerequisite: **JDK 21+** (`java -version` and `javac -version`).

```powershell
powershell -ExecutionPolicy Bypass -File .\run.ps1
```

Open <http://127.0.0.1:8080>. Click **Charger la demo** to import a sample **offline** assessment. For real SBOMs use **Nouvelle analyse**. Enable the optional online OSV check to query public Maven vulnerability advisories.

## Run (Linux/macOS)

```bash
bash ./run.sh
```

For a different port: `bash ./run.sh --server 9090`. On Windows: `powershell -ExecutionPolicy Bypass -File .\run.ps1 -Port 9090`.

## Tests

```bash
bash ./test.sh
```

Runs JSON parser tests, CycloneDX import tests, misleading-zero prevention, HTML escaping, storage safety, HTTP integration and an OSV stub integration test. JavaScript is syntax-checked if Node.js is available.

## Generate a real Maven SBOM

From the root directory of an **authorized** Maven project (prefer an open-source sample):

```powershell
.\mvnw.cmd org.cyclonedx:cyclonedx-maven-plugin:2.9.3:makeAggregateBom "-DoutputFormat=json"
```

Or with installed Maven: `mvn org.cyclonedx:cyclonedx-maven-plugin:2.9.3:makeAggregateBom -DoutputFormat=json`.

Import its `target/bom.json` file in the LegacyGuard UI. LegacyGuard **does not execute or compile third-party code**. Only run Maven/CycloneDX on code you trust, in a separate sandbox, because build plugins can execute arbitrary code.

## CLI mode

```bash
bash ./run.sh --scan samples/demo-sbom.json
bash ./run.sh --scan samples/demo-sbom.json --online
```

Returns one JSON assessment on standard output. `--online` sends Maven artifact name and version to `https://api.osv.dev/v1/querybatch`, **not** proprietary source code. If OSV is inaccessible, the scan is marked `PARTIAL`, never falsely green.

## REST API

| Method | Route | Meaning |
|---|---|---|
| `GET` | `/api/v1/health` | Health and mode |
| `GET` | `/api/v1/scans` | Recent scans |
| `POST` | `/api/v1/scans?online=false` | Raw CycloneDX JSON body, application/json; 2 MiB limit |
| `GET` | `/api/v1/scans/{uuid}` | Assessment details + component inventory |
| `GET` | `/api/v1/scans/{uuid}/report` | Download safe HTML report (print to PDF) |
| `DELETE` | `/api/v1/scans/{uuid}` | Delete one assessment |

### Example

```bash
curl -s -X POST 'http://127.0.0.1:8080/api/v1/scans?online=false' \
  -H 'Content-Type: application/json' --data-binary @samples/demo-sbom.json
```

### Coverage flags

- `CHECKED`: all queryable Maven packages were scanned on OSV; any skipped components are **listed in warnings**. Thus `CHECKED` is **not** full application coverage.
- `PARTIAL`: OSV unavailable / partial batch / no queryable components.
- `NOT_CHECKED`: offline import, no vulnerability checks at all.

Risk signal is a **simple count-based indicator** (`15 × OSV matches`, capped at 100), **not CVSS**, severity, exploitability, exposure or regulatory status. No risk score is emitted for offline/partial scans.

## Security boundaries and limitations

See [docs/SECURITY.md](docs/SECURITY.md). No authentication or tenant isolation, local JSON file storage, no internet deployment, no direct repository cloning, no vulnerability reachability analysis, no automatic PR generation, no validated EOL database, no detailed migration automation, no legal compliance assessment. Build and verify migrations manually.

## Technology and architecture

- Java 21, built-in `HttpServer`, `HttpClient`, virtual threads; no Maven dependency required for this MVP.
- CycloneDX JSON 1.x import with strict input parsing.
- OSV batch query against the public API when explicitly selected.
- Local JSON storage under `data/scans` (override via `LEGACYGUARD_DATA_DIR`).
- HTML/CSS/JavaScript dashboard, same origin, no CDN, no telemetry.
- Local assessment export as printable HTML.
- GitHub Actions CI using JDK 21 and test harness.

**Why not Spring Boot + Angular yet?** This functional, dependency-free vertical slice is executable and testable without Maven, npm, or an external server. After validating willingness to pay, move the Java domain classes into Spring adapters and replace the frontend with Angular without changing the product contract.

## UI improvements in 0.1.1

- The most recent report opens automatically after a page refresh, or the previously selected report is restored for the current browser session.
- Vulnerability matches are **all** rendered, grouped by Maven component. The earlier unannounced 20-item truncation has been removed.
- Each advisory links to its OSV record. The count-based capped signal is explicitly described as *not* CVSS or exploitability.

## Next iteration

1. User interviews and pricing experiments, with professional conflict-of-interest verification before prospecting.
2. Spring Boot 4 API adapter, persistent PostgreSQL, Angular dashboard with authenticated workspace.
3. Secure isolated job runner for analysis of untrusted repositories; secret and license scanning.
4. Scheduled rescans, vulnerability intelligence enrichment, actionable migration recipes, PR generation and audit evidence.
5. Encrypted multi-tenant SaaS deployment, metering, incident response, backup/restore, RBAC and SSO.

**Licensing:** No open-source license is granted in this repository. Do not copy third-party projects or proprietary employer source into LegacyGuard. Product name is provisional pending trademark search.