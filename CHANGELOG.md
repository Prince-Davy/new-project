# Changelog

## 0.3.0 — Remediation Engine (conservative)

- Group OSV advisories by exact installed Maven component/version; rank source-declared severity labels.
- Publish only unverified candidate fixed versions from matching OSV records with visible evidence gaps.
- Add patch/minor/major heuristic classification, mandatory verification checklist, and no-autofix safety warnings.
- New JSON and CSV remediation endpoints; HTML report and dashboard sections.
- Backward compatibility and expanded Java/JS regressions.
- The service remains bound to localhost, without login, not production-ready.

## v0.2.1 — Portfolio metrics clarification

- Count distinct applications by normalized project name instead of counting reports.
- Display component counts from the newest scan of each application, without inflating totals with historical re-scans.
- Deduplicate historical OSV advisory IDs per project and component, counting only checked scans.
- Clarify that historical advisories are not a current exposure inventory.
- Add regression tests for repeated scans, multiple applications and offline data.

# Changelog

## 0.2.0 — Remediation intelligence

- Querybatch pagination, bounded OSV detail lookups and conservative partial statuses.
- CVE aliases, OSV summaries, source-declared severity, CVSS vector reference and Maven-fixed candidates.
- Candidate-first migration planning for Java 11 and Spring Boot 2.x/3.x, with verification gates.
- Filterable advisories, candidate fixes, triage labels and scan comparisons in the dashboard.
- Printable executive HTML report and CSV export with formula-injection safeguards.
- Backward compatibility with local v0.1 scan files, 15 Java checks and 6 JS tests.
- Production-readiness roadmap and documented security boundaries.

## 0.1.1 — UI reliability

- Restore selected report after reload and remove hidden advisory display truncation.

## 0.1.0 — Initial local MVP

- Local Java 21 HTTP API, CycloneDX import, optional OSV batch query, dashboard, HTML report, local storage and CI.