#!/usr/bin/env bash
# Delivery check of a LegacyGuard JAR (3.0, lot 1B), as package.sh runs it after every build and as anyone can run it on
# a JAR they received:  bash tools/check-distribution.sh JAR standard|consultation|java-patch
#   1. descriptor: none for standard (as 2.3.2), exactly "distribution=PROFILE" otherwise;
#   2. classes: exactly those of the profile's modules (modules/*.txt: X.java gives X.class and X$*.class), no other;
#   3. resources: the web interface, the demo SBOM, the manifest, nothing else;
#   4. jdeps --missing-deps: no class refers to a class the JAR does not hold;
#   5. run alone (no profile in the environment, temporary data folder): it reports this distribution and mission.
# Exit code 0 and "Contrôle de livraison : PROFILE conforme"; otherwise 1 and every difference found.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
[[ $# -eq 2 && -f "$1" ]] || { echo "Usage : bash tools/check-distribution.sh JAR standard|consultation|java-patch" >&2; exit 1; }
JAR="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
PROFILE="$2"
case "$PROFILE" in
  standard) MODULES="core pom-model java-analysis java-patch java-build connector-github" ;;
  java-patch) MODULES="core pom-model java-analysis java-patch java-build" ;;
  consultation) MODULES="core" ;;
  *) echo "Contrôle de livraison : profil inconnu : $PROFILE" >&2; exit 1 ;;
esac
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
FAULTS=()
fault() { FAULTS+=("$*"); }

# What the JAR holds (names only; directories left out).
unzip -Z1 "$JAR" 2>/dev/null | grep -v '/$' | sort > "$TMP/entries" || jar tf "$JAR" | grep -v '/$' | sort > "$TMP/entries"

# 1. Descriptor.
if [[ "$PROFILE" == standard ]]; then
  grep -qx 'META-INF/legacyguard/distribution.properties' "$TMP/entries" && fault "descripteur présent dans un JAR standard"
else
  if grep -qx 'META-INF/legacyguard/distribution.properties' "$TMP/entries"; then
    (cd "$TMP" && unzip -q -o "$JAR" META-INF/legacyguard/distribution.properties 2>/dev/null || jar xf "$JAR" META-INF/legacyguard/distribution.properties)
    [[ "$(cat "$TMP/META-INF/legacyguard/distribution.properties")" == "distribution=$PROFILE" ]] || fault "descripteur différent de distribution=$PROFILE"
  else
    fault "descripteur absent"
  fi
fi

# 2. Classes: the top-level class of every source of the profile's modules, each present; nothing outside them.
: > "$TMP/allowed"
for m in $MODULES; do
  [[ -f "$REPO/modules/$m.txt" ]] || { fault "module inconnu du registre : $m"; continue; }
  grep -v -e '^#' -e '^requires:' -e '^[[:space:]]*$' "$REPO/modules/$m.txt" | sed 's/[.]java$//' >> "$TMP/allowed"
done
sort -u -o "$TMP/allowed" "$TMP/allowed"
grep '^com/legacyguard/.*[.]class$' "$TMP/entries" | sed -e 's#^com/legacyguard/##' -e 's#[.]class$##' -e 's#[$].*##' | sort -u > "$TMP/present"
FORBIDDEN="$(comm -13 "$TMP/allowed" "$TMP/present" | tr '\n' ' ')"
MISSING="$(comm -23 "$TMP/allowed" "$TMP/present" | tr '\n' ' ')"
[[ -z "$FORBIDDEN" ]] || fault "classes interdites pour $PROFILE : $FORBIDDEN"
[[ -z "$MISSING" ]] || fault "classes requises absentes : $MISSING"
OTHER_CLASSES="$(grep '[.]class$' "$TMP/entries" | grep -v '^com/legacyguard/[^/]*[.]class$' | tr '\n' ' ' || true)"
[[ -z "$OTHER_CLASSES" ]] || fault "classes hors du paquet com.legacyguard : $OTHER_CLASSES"

# 3. Resources.
{
  echo META-INF/MANIFEST.MF
  [[ "$PROFILE" == standard ]] || echo META-INF/legacyguard/distribution.properties
  echo samples/demo-sbom.json
  for f in "$REPO"/web/index.html "$REPO"/web/*.css "$REPO"/web/*.js; do echo "web/$(basename "$f")"; done
} | sort -u > "$TMP/resources"
grep -v '[.]class$' "$TMP/entries" > "$TMP/present-resources" || true
EXTRA="$(comm -13 "$TMP/resources" "$TMP/present-resources" | tr '\n' ' ')"
LACKING="$(comm -23 "$TMP/resources" "$TMP/present-resources" | tr '\n' ' ')"
[[ -z "$EXTRA" ]] || fault "ressources inattendues : $EXTRA"
[[ -z "$LACKING" ]] || fault "ressources absentes : $LACKING"

# 4. Missing dependencies, as the JDK sees them.
JDEPS="$(env -u JAVA_TOOL_OPTIONS -u _JAVA_OPTIONS jdeps --missing-deps --multi-release 21 "$JAR" 2>&1 | grep -v '^Picked up ' || true)"
[[ -z "$JDEPS" ]] || fault "jdeps --missing-deps : $(printf '%s' "$JDEPS" | head -5 | tr '\n' ' ')"

# 5. Run alone: what the JAR says it is.
SEEN="$(cd "$TMP" && env -u LEGACYGUARD_PROFILE -u JAVA_TOOL_OPTIONS -u _JAVA_OPTIONS LEGACYGUARD_DATA_DIR="$TMP/données" \
        timeout 60 java -jar "$JAR" --capabilities 2>&1 || true)"
[[ "$SEEN" == *"\"distribution\":\"$PROFILE\",\"mission\":\"$PROFILE\""* ]] \
  || fault "exécution : $(printf '%s' "$SEEN" | head -3 | cut -c1-300 | tr '\n' ' ')"

if ((${#FAULTS[@]})); then
  echo "Contrôle de livraison : $(basename "$JAR") n'est pas une distribution $PROFILE conforme :" >&2
  for f in "${FAULTS[@]}"; do echo "  - $f" >&2; done
  exit 1
fi
echo "Contrôle de livraison : $PROFILE conforme ($(wc -l < "$TMP/present") classes de premier niveau, modules : ${MODULES// /, })"
