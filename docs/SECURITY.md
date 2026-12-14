# Security boundaries — MVP

This version is a **developer workstation prototype only**.

- **Loopback binding:** HTTP binds exclusively to `127.0.0.1`; there is no login, TLS, multi-tenancy, RBAC or CSRF protection. Do not reverse-proxy the server, expose the port on a network or deploy it to cloud.
- **Data handling:** CycloneDX files are processed locally. OSV online mode only sends Maven group, artifact and version for public advisories; third-party service availability/privacy policies apply. No source code is uploaded to the API.
- **SBOM content:** imports are limited to 2 MiB / 10,000 component entries, JSON depth 64. Findings should be manually verified. Static HTML is escaped before writing. Scan filenames are UUIDs.
- **Server isolation:** imported SBOM is treated as data only. Do not execute arbitrary repositories with Maven/Gradle on the server: build scripts are code.
- **Out-of-scope threats:** no source code scanning, exploitability context, runtime attestation, package signature validation, legal certification, or authenticated users. OSV does not cover every ecosystem or vulnerability.
- **Vulnerability state:** an offline scan or OSV outage never produces a misleading green signal. A full query batch is still not a full assessment (unsupported components are flagged).
- **Local secrets:** no secrets should be stored in JSON SBOM metadata. The `data/` directory is excluded from Git, but is not encrypted.

Before a customer pilot: add authentication, HTTPS, durable encrypted storage, audit logs, tenant authorization, independent vulnerability review, backup & recovery, external service protections, secure sandboxing and an information security agreement.