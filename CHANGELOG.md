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