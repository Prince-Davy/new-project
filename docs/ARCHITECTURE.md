# Architecture — LegacyGuard v0.2

**Scope:** local single-user software, no network listener other than `127.0.0.1`. Java 21 standard library; browser UI vanilla HTML/CSS/JavaScript. No cloud dependencies except explicit OSV queries.

1. `ApiServer`: local-only HTTP adapter, size limits, read-only static assets, JSON API, exports.
2. `SbomParser`: strict JSON CycloneDX import, bounded component lists; does not execute build scripts.
3. `ScanEngine`: orchestrates inventory/OSV and explicitly marks partial/unchecked scans.
4. `OsvClient`: page-aware `querybatch`, bounded `GET /v1/vulns/{id}` enrichment, timeouts and warnings.
5. `OsvEnrichment`: pure projection of aliases, declared severity and Maven ECOSYSTEM `fixed` events.
6. `MigrationPlanner`: generic Java/Spring readiness checklist with verification gates.
7. `ScanStore`: local JSON file snapshots under `data/scans`, UUID-only paths, atomic writes.
8. `HtmlReport`, `ReportExports`, `ScanComparison`: printable report, safe CSV and conservative scan delta.
9. `web/`: dashboard displaying warnings, version candidates, complete advisory lists and comparisons.

Security invariant: unknown metadata is never manufactured. A failed OSV lookup is not 'verified'. A candidate fixed version is not a verified secure patch. A version migration step is not a performed mutation.

**API stability:** all v0.1 scan fields remain available. Newly computed fields are `vulnerabilities[].{summary,aliases,severity,severitySource,cvssVector,fixedVersions,published,enriched,withdrawn,triage}` and `migrationPlan[]`. Missing fields from old locally stored scans deserialize to unknown/empty defaults.

**Production boundary:** moving to Spring/PostgreSQL/Angular must not change this domain contract without versioning, migration tests and explicit security review.