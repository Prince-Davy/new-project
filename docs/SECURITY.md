# Security boundaries — local MVP and V0.7 experiment

## V1.2 — Local session lifecycle and origin defense

The session server now enforces **30 minutes idle** plus **8 hours absolute** expiry. Each authenticated HTTP request refreshes only the idle deadline. Two `Cookie` headers or duplicate CSRF header values are rejected, and origin verification remains strict on state-changing requests. After a response 401, the dashboard returns to the login flow. Logout is considered successful in the UI only after the server confirms the session revocation.

This remains a loopback-only experiment: `HttpOnly` and `SameSite=Strict` cookies, CSRF, and session expiry cannot replace TLS, enterprise identity, tenant isolation, independent approval or authenticated provenance. No private customer code execution is enabled. Guidance: [UX_SECURITY_V12.md](UX_SECURITY_V12.md); [OWASP Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html).

## V1.1 local role sessions / pinned public VM worker

- Local API access now requires an ephemeral, unpredictable per-start role code. Cookie sessions use `HttpOnly; SameSite=Strict; Path=/`, expire within eight hours and are destroyed at logout/restart. All mutating endpoints require a same-origin `Origin` header and a session-specific `X-CSRF-Token`.
- Server roles: VIEWER for read-only scan data, REVIEWER additionally for read-only evidence ZIP verification/OSV requests, ADMIN additionally for importing/deleting scans and Maven artifacts. These are **local possession-based role codes**, not verified user identities or business reviewer approval. Secrets are printed in the terminal at startup and must be kept private. No TLS on loopback; **do not expose the HTTP service outside the workstation**.
- A separate fixed public GitHub Actions VM worker demonstration verifies an admission receipt on a new runner before checking out the exact pinned Spring PetClinic public source. No arbitrary repository, shell input, secrets or customer code are permitted. A GitHub-hosted runner is ephemeral, but **hypervisor firewall egress controls, independent human approval and remote attestation are not implemented**.
- Static UI resources remain public to display the login page; all scan/evidence API data is guarded. Health check remains public on loopback. A local privileged OS user able to read terminal/OS memory remains outside this prototype's threat model.
- Always treat signed provenance, enterprise identity, tenant isolation, true two-person review, dedicated VM provisioning, network egress controls, security auditing, storage encryption, and secret lifecycle as **unmet production gates**.

See [LOCAL_ACCESS_VM_V11.md](LOCAL_ACCESS_VM_V11.md).

## V1.0 local evidence ZIP review

The new `POST /api/v1/evidence-review` on loopback accepts only bounded ZIP files of **fixed public PetClinic V0.9** evidence and a caller-supplied, externally obtained SHA-256 manifest digest. ZIP entries are read in memory, never extracted or executed. The validator rejects unexpected file paths, duplicates, oversized decompressed entries, mismatched SHA-256, contradictory SBOMs, test XML and Docker evidence, and foreign `Origin` headers.

**SHA-256 without an authenticated trusted digest is not a signature.** The status `EVIDENCE_CONSISTENT_UNATTESTED` intentionally does not claim that GitHub produced the submitted files; if both the ZIP and supplied digest are tampered with, a self-consistent forged bundle may remain possible. The UI checkbox is only permission to *read* the public archive locally; it does not authorize applying fixes or running client source code.

The loopback app remains unauthenticated and unsafe for any network exposure or shared computer. No VM isolation, reviewed GitHub environment approval, per-tenant access control or real customer build is part of V1.0. See [EVIDENCE_REVIEW_V10.md](EVIDENCE_REVIEW_V10.md).

## V0.9 independent verifier (two GitHub-hosted runners)

Only a fixed publicly available and approved PetClinic commit is tested. The first runner still executes Maven with network access before the constrained Docker replay; the second runner **never runs project code**, and independently checks SHA-256 digests, the previous job's manifest digest, source coordinates, test XML totals and allowlisted dependency patch. Manual launches must explicitly acknowledge the **public-only** scope.

This is **not** a signed attestation, a proof of hypervisor isolation, a VM-level firewall or a hardened client-code execution service. A SHA-256 manifest transmitted via workflow job outputs proves consistency within the workflow trust model; a compromised GitHub workflow or runner can invalidate that model. Acknowledgement text is not an independent authorization or protected-environment reviewer. No customer build, private source, secret or network credential should be introduced into these workflows. See [INDEPENDENT_EVIDENCE_V09.md](INDEPENDENT_EVIDENCE_V09.md).

## V0.8 constrained offline replay: defense in depth, NOT a customer sandbox

The pinned public PetClinic candidate is recompiled and partially retested inside Docker after dependency prefetch and compilation on the trusted GitHub runner host. Docker runs `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges`, non-root, resource limits and Maven `-o`; evidence is persisted and V0.8 fails closed when the Docker replay fails.

**Important:** this does not authorize client repositories. Dependency prefetch still executes project Maven build code outside the container, Docker shares the host Linux kernel, outbound access is available to other host workflow steps, and the image is resolved from a tag at runtime (its immutable image ID is recorded for the specific run). Before processing untrusted customer projects, use a dedicated ephemeral VM, no host prebuild, reviewed pinned image digests, restricted egress, isolated identity, short-lived storage and audit controls. See [SANDBOX_V08.md](SANDBOX_V08.md).

## V0.7 public-source build experiment (outside the local server)

The V0.7 GitHub Actions workflow executes Maven only on a **known pinned public PetClinic commit** inside a temporary GitHub-hosted runner. The checkout uses `persist-credentials: false`; the workflow token has `contents: read`, no deployment secrets are referenced, and no patch is pushed to the original repository. The CLI helper only edits a whitelisted property of a verified POM.

**This is not a hardened isolation solution for untrusted customer code**: GitHub-hosted runners still execute project build scripts and fetch Maven plugins from the network. A future general-purpose execution service must use dedicated ephemeral sandbox VMs/containers, disable secrets, constrain outbound network access, enforce quotas/timeouts, retain audit logs and request explicit authorization.

V0.7 OSV requests disclose one public package coordinate with its two version strings. OSV may be unavailable; success of the build/inventory gate never means security or CVE remediation has been established. Test logs and SBOMs are uploaded as artifacts of a **public** GitHub repository: never run client/private sources through this demonstration.

**NOT safe for public internet exposure.** The server binds to `127.0.0.1`, uses no authentication, TLS, tenant isolation or CSRF protection. Do not reverse-proxy the server, open port 8080 on the network or run it on a shared workstation. The current storage is not encrypted.

- **Data privacy:** CycloneDX JSON remains on the workstation. Online OSV lookup transmits Maven ecosystem, `group:artifact` and version to the public OSV API. Metadata from returned advisories is then fetched from OSV. No source code is uploaded. Review the external service's terms and privacy policy.
- **Bounded intake:** SBOM JSON 2 MiB and max 10,000 components. OSV queries capped at 1000 Maven components; details capped at 60 distinct advisories; 4 pagination rounds and response-size/time limits. Any incomplete lookup returns PARTIAL with warnings.
- **Output hygiene:** HTML escapes untrusted SBOM/advisory text, browser interface sanitizes interpolated data, downloads use local same-origin routes, CSV fields are quoted and spreadsheet formula triggers are prefixed to mitigate CSV formula injection. The frontend does not execute uploaded scripts.
- **No untrusted builds:** this tool does NOT clone or build arbitrary repositories. Maven plugins and Gradle scripts can execute arbitrary code, so SBOM generation for untrusted projects must happen in a separate sandbox, never inside this service.
- **Advisories:** absence of findings is not a proof of safety. OSV does not establish reachability, runtime configuration, severity when missing, exploitability or legal compliance. `fixed` events are source candidates only. Group/package identity is matched before showing a candidate version.
- **Local data:** UUID path validation and atomic JSON writes; data is stored in `data/scans` and gitignored. Existing local v0.1 data is readable. Users must manually protect, back up or delete their local data.
- **Third-party references:** external OSV links open in separate tabs with `noopener noreferrer`. No CDN, analytics or remote scripts are loaded.

**Pre-customer release gates:** authn/authz, tenant separation, HTTPS, storage encryption, backups/retention, audit trail, incident response, secure workers, regression testing, license/IP review and data protection agreements. See [ROADMAP.md](ROADMAP.md).

## Remediation V0.3 safety

Remediation candidates are unverified OSV source hints. Strict numeric filtering may exclude valid Maven releases and does not implement Maven ComparableVersion, ranges, BOM resolution or compatibility. Sorting hints does not imply a version fixes all findings; source metadata may be incomplete or withdrawn. LegacyGuard makes **zero automatic source edits**, pull requests or release approvals. Do not execute untrusted builds outside a sandbox.

## Candidate verification V0.4 safety

The additional `POST /api/v1/scans/{id}/verify-candidate` endpoint performs an **explicit, bounded, read-only** request to OSV for **one** Maven package/version that must already occur in a saved remediation worksheet. It rejects unproposed versions and requires a JSON body of at most 2 KiB. It sends `ecosystem=Maven`, package name and candidate version; **no source files, SBOM payload, credentials or build scripts** are transmitted. It is not a security clearance. `NO_OSV_MATCHES` means *no OSV matches were returned for that coordinate/version at request time*, not a verified fix. Incomplete checks return `INCONCLUSIVE`; Maven/BOM/transitive compatibility remains `NOT_TESTED`. The response is not persisted, and no patches, PRs or arbitrary code execution occur. Public network exposure of the localhost-only API remains prohibited.


## V0.5 — limitations of the declared dependency graph

CycloneDX `dependencies` and `bom-ref` are untrusted input. Parsing is bounded by the 2 MiB input limit, component count and edge count, and displayed text is HTML-escaped. CSV values are escaped against spreadsheet formula injection. The graph is local and is not sent to OSV by the offline analyzer. Source code is not executed during import.

`DECLARED_GRAPH` means relationships are present and internally connected, **not** that the Maven resolution, dependency management origin, runtime reachability, completeness of declared relationships or fix compatibility have been verified. A candidate still requires review, a build and regression tests in a trusted, isolated environment. No client-facing server exposure is authorized.