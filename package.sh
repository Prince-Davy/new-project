#!/usr/bin/env bash
# Builds build/dist/legacyguard-VERSION.jar (application, web interface, demo SBOM) and its SHA-256 checksum.
# Usage: ./package.sh [VERSION] [--profile standard|consultation|java-patch]
#   (VERSION by default: the current git tag, without the leading "v", else "dev")
# Without --profile, or with --profile standard: the standard distribution, exactly as in 2.3.2 (build/dist).
# With another profile (3.0, lot 1): build/dist-PROFILE/legacyguard-VERSION-PROFILE.jar, with its distribution descriptor
# (META-INF/legacyguard/distribution.properties) and without the modules this profile does not include. The standard
# output folder is never touched, so a release (build/dist/*) never carries a restricted JAR.
set -euo pipefail
cd "$(dirname "$0")"
PROFILE=standard
ARGS=()
while (($#)); do
  case "$1" in
    --profile) [[ $# -ge 2 ]] || { echo "--profile attend standard, consultation ou java-patch" >&2; exit 1; }; PROFILE="$2"; shift 2 ;;
    *) ARGS+=("$1"); shift ;;
  esac
done
case "$PROFILE" in standard|consultation|java-patch) ;; *) echo "Profil inconnu : $PROFILE (standard, consultation, java-patch)" >&2; exit 1 ;; esac
VERSION="${ARGS[0]:-$( (git describe --tags --exact-match 2>/dev/null || echo dev) | sed 's/^v//')}"
if [[ ! "$VERSION" =~ ^[0-9A-Za-z._-]{1,40}$ ]]; then echo "Version invalide : $VERSION" >&2; exit 1; fi
if [[ "$PROFILE" == standard ]]; then CLASSES=build/jar-classes; DIST=build/dist; JAR="legacyguard-$VERSION.jar"
else CLASSES="build/jar-classes-$PROFILE"; DIST="build/dist-$PROFILE"; JAR="legacyguard-$VERSION-$PROFILE.jar"; fi
rm -rf "$CLASSES" "$DIST"
mkdir -p "$CLASSES/web" "$CLASSES/samples" "$DIST"
find src/main/java -name '*.java' -print0 | xargs -0 javac --release 21 -encoding UTF-8 -d "$CLASSES"
cp web/index.html web/*.css "$CLASSES/web/"
for f in web/*.js; do cp "$f" "$CLASSES/web/"; done
cp samples/demo-sbom.json "$CLASSES/samples/"
if [[ "$PROFILE" != standard ]]; then
  # Module connector-github (Capabilities.MODULES): neither consultation nor java-patch includes it, so its classes are
  # left out; the core loads it by name only when it is installed and allowed.
  rm -f "$CLASSES"/com/legacyguard/GitHubPullRequest.class "$CLASSES"/com/legacyguard/GitHubPullRequest\$*.class
  mkdir -p "$CLASSES/META-INF/legacyguard"
  printf 'distribution=%s\n' "$PROFILE" > "$CLASSES/META-INF/legacyguard/distribution.properties"
fi
MANIFEST="$CLASSES.manifest.txt"
[[ "$PROFILE" == standard ]] && MANIFEST=build/manifest.txt
printf 'Main-Class: com.legacyguard.Main\nImplementation-Title: LegacyGuard\nImplementation-Version: %s\n' "$VERSION" > "$MANIFEST"
jar --create --file "$DIST/$JAR" --manifest "$MANIFEST" -C "$CLASSES" .
(cd "$DIST" && sha256sum "$JAR" > "$JAR.sha256")
echo "$DIST/$JAR"
