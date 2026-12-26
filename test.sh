#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
# 3.0 lot 1C-2 (P1): the real ~/.legacyguard/preferences.json is recorded now and must be unchanged at the end.
if command -v python3 >/dev/null 2>&1; then python3 tests/preferences_1c2.py --sentinel start; fi
mkdir -p build/classes build/test-classes
find src/main/java -name '*.java' -print0 | xargs -0 javac --release 21 -encoding UTF-8 -d build/classes
find src/test/java -name '*.java' -print0 | xargs -0 javac --release 21 -encoding UTF-8 -cp build/classes -d build/test-classes
java -ea -cp build/classes:build/test-classes com.legacyguard.Tests
java -ea -cp build/classes:build/test-classes com.legacyguard.KevClientTests
java -ea -cp build/classes:build/test-classes com.legacyguard.EpssClientTests
java -ea -cp build/classes:build/test-classes com.legacyguard.RemediationTargetTests
java -ea -cp build/classes:build/test-classes com.legacyguard.SpringBootPlanTests
java -ea -cp build/classes:build/test-classes com.legacyguard.OverrideSnippetsTests
java -ea -cp build/classes:build/test-classes com.legacyguard.TargetVerifierTests
java -ea -cp build/classes:build/test-classes com.legacyguard.PomPatcherTests
java -ea -cp build/classes:build/test-classes com.legacyguard.ProjectPatcherTests
java -ea -cp build/classes:build/test-classes com.legacyguard.GradlePatcherTests
java -ea -cp build/classes:build/test-classes com.legacyguard.CompatibilityTests
java -ea -cp build/classes:build/test-classes com.legacyguard.CompatibilityAuditTests
java -ea -cp build/classes:build/test-classes com.legacyguard.CapabilitiesTests
java -ea -cp build/classes:build/test-classes com.legacyguard.ModularityTests
java -ea -cp build/classes:build/test-classes com.legacyguard.ReportI18nTests
java -ea -cp build/classes:build/test-classes com.legacyguard.ExecutiveSummaryTests
java -ea -cp build/classes:build/test-classes com.legacyguard.ExecutiveSummaryRegressionTests
java -ea -cp build/classes:build/test-classes com.legacyguard.ExecutiveSummaryHtmlTests
java -ea -cp build/classes:build/test-classes com.legacyguard.TechnicalReportWordingTests
# 3.0 lot 1C-2, PR A: display preferences (temporary folders only), routes, refusals, ?lang on the JSON reads.
LEGACYGUARD_TEST_ISOLATION=1 java -ea -cp build/classes:build/test-classes com.legacyguard.PreferencesStoreTests
LEGACYGUARD_TEST_ISOLATION=1 java -ea -cp build/classes:build/test-classes com.legacyguard.PreferencesApiTests
LEGACYGUARD_DATA_DIR="$(mktemp -d)/scans" java -ea -cp build/classes:build/test-classes com.legacyguard.ProjectInitTests
java -ea -cp build/classes:build/test-classes com.legacyguard.GitHubPullRequestTests
java -ea -cp build/classes:build/test-classes com.legacyguard.IncomingDependenciesTests
java -ea -cp build/classes:build/test-classes com.legacyguard.MavenEvidenceTests
java -ea -cp build/classes:build/test-classes com.legacyguard.MavenEvidenceApiTests
java -ea -cp build/classes:build/test-classes com.legacyguard.EvidenceBundleReviewTests
java -ea -cp build/classes:build/test-classes com.legacyguard.LocalAccessApiTests
java -ea -cp build/classes:build/test-classes com.legacyguard.LocalAccessExpiryTests
LEGACYGUARD_DATA_DIR="$(mktemp -d)/scans" java -ea -cp build/classes:build/test-classes com.legacyguard.LaunchTests
if command -v node >/dev/null 2>&1; then node --check web/app.js; node --check web/decision.js; node --check web/maven-evidence.js; node --check web/evidence-review.js; node --check web/access.js; node --check web/locale-fr.js; node --test web/app.test.cjs web/decision.test.cjs web/maven-evidence.test.cjs web/evidence-review.test.cjs web/access.test.cjs web/locale-fr.test.cjs; fi
# Python V0.7 orchestration tests are stdlib-only; no Maven/source build is executed here.
if command -v python3 >/dev/null 2>&1; then python3 -m unittest discover -s tests -p 'test_*.py' -v; fi
# The released jar must run alone from any folder (needs the JDK jar tool and curl).
if command -v jar >/dev/null 2>&1 && command -v curl >/dev/null 2>&1; then bash tests/jar-smoke.sh; fi
# 3.0 lot 1: the three distributions as packaged JARs (contents, command line, server, refusals).
if command -v jar >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then bash tests/profile-smoke.sh; fi
# 3.0 lot 1B: physical isolation of the distributions (clean source copies, JAR contents, jdeps, tampering, real 2.3.2
# and lot 1 reports, missions, refusals). Report: build/isolation-1b.json. The browser checks (P10) are tests/browser_1b.py.
if command -v jdeps >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then python3 tests/isolation_1b.py; fi
# 3.0 lot 1C-1: client reports in French and English (French byte-identical to main, business data FR = EN, CSV,
# historic reports, three distributions). PDF and interface checks run when Playwright is installed. Report: build/report-i18n-1c1.json.
if command -v jar >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then python3 tests/report_i18n_1c1.py --no-browser; fi
# PR 3: the technical report, compared with main 9fcf1c0 under the listed wording changes (CSV, summaries, plans identical).
if command -v python3 >/dev/null 2>&1; then python3 tests/report_wording_p3.py; fi
# 3.0 lot 1C-2, PR A: preferences and ?lang on the three packaged JARs, against main 1bf3e76 (J1-J5, S, P1, P2, T4).
if command -v jar >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then python3 tests/preferences_1c2.py; fi
if command -v python3 >/dev/null 2>&1; then python3 tests/preferences_1c2.py --sentinel end; fi
