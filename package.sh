#!/usr/bin/env bash
# Builds build/dist/legacyguard-VERSION.jar (application, web interface, demo SBOM) and its SHA-256 checksum.
# Usage: ./package.sh [VERSION] [--profile standard|consultation|java-patch]   (or --profile=NAME)
#   (VERSION by default: the current git tag, without the leading "v", else "dev")
# Without --profile, or with --profile standard: the standard distribution, exactly as in 2.3.2 (build/dist).
# With another profile (3.0, lot 1): build/dist-PROFILE/legacyguard-VERSION-PROFILE.jar, with its distribution descriptor
# (META-INF/legacyguard/distribution.properties) and without the modules this profile does not include. The standard
# output folder is never touched, so a release (build/dist/*) never carries a restricted JAR.
set -euo pipefail
cd "$(dirname "$0")"
die() { echo "package.sh : $*" >&2; echo "Usage : ./package.sh [VERSION] [--profile standard|consultation|java-patch]" >&2; exit 1; }
# Everything is checked before any output folder is touched: an ambiguous command never delivers the wrong product.
PROFILE=""
VERSION_ARG=""
VERSION_SET=0
while (($#)); do
  case "$1" in
    --profile)
      [[ $# -ge 2 && -n "$2" && "$2" != -* ]] || die "--profile attend un nom de profil"
      [[ -z "$PROFILE" ]] || die "un seul --profile par construction"
      PROFILE="$2"; shift 2 ;;
    --profile=*)
      [[ -n "${1#--profile=}" ]] || die "--profile= attend un nom de profil"
      [[ -z "$PROFILE" ]] || die "un seul --profile par construction"
      PROFILE="${1#--profile=}"; shift ;;
    -*) die "option inconnue : $1" ;;
    *)
      [[ $VERSION_SET == 0 ]] || die "argument en trop : $1"
      VERSION_ARG="$1"; VERSION_SET=1; shift ;;
  esac
done
PROFILE="${PROFILE:-standard}"
case "$PROFILE" in standard|consultation|java-patch) ;; *) die "profil inconnu : $PROFILE (standard, consultation, java-patch)" ;; esac
VERSION="${VERSION_ARG:-$( (git describe --tags --exact-match 2>/dev/null || echo dev) | sed 's/^v//')}"
if [[ ! "$VERSION" =~ ^[0-9A-Za-z._-]{1,40}$ ]]; then die "version invalide : $VERSION"; fi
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
# The product really built: its distribution as the JAR reports it, and the GitHub connector present only in standard.
SEEN="$(env -u LEGACYGUARD_PROFILE java -jar "$DIST/$JAR" --capabilities 2>/dev/null || true)"
CONNECTOR="$(jar tf "$DIST/$JAR" | grep -c '^com/legacyguard/GitHubPullRequest' || true)"
if [[ "$SEEN" != *"\"distribution\":\"$PROFILE\""* ]] || { [[ "$PROFILE" == standard ]] && [[ "$CONNECTOR" == 0 ]]; } \
   || { [[ "$PROFILE" != standard ]] && [[ "$CONNECTOR" != 0 ]]; }; then
  rm -rf "$DIST"
  echo "package.sh : le JAR produit ne correspond pas au profil $PROFILE ; sortie supprimée" >&2; exit 1
fi
(cd "$DIST" && sha256sum "$JAR" > "$JAR.sha256")
echo "Distribution vérifiée : $PROFILE"
echo "$DIST/$JAR"
