#!/usr/bin/env bash
# Builds build/dist/legacyguard-VERSION.jar (application, web interface, demo SBOM) and its SHA-256 checksum.
# Usage: ./package.sh [VERSION] [--profile standard|consultation|java-patch]   (or --profile=NAME)
#   (VERSION by default: the current git tag, without the leading "v", else "dev")
# Without --profile, or with --profile standard: the standard distribution, exactly as in 2.3.2 (build/dist).
# With another profile (3.0, lot 1): build/dist-PROFILE/legacyguard-VERSION-PROFILE.jar, with its distribution descriptor
# (META-INF/legacyguard/distribution.properties) and without the modules this profile does not include. The standard
# output folder is never touched, so a release (build/dist/*) never carries a restricted JAR.
# 3.0, lot 1B: each distribution is compiled from an explicit selection of module sources (modules/ID.txt), module by
# module, each against the modules it declares only; the sources of an excluded module are never compiled and may be
# absent from the folder. The JAR produced is then checked by tools/check-distribution.sh, statically first (contents,
# identity with the build output, missing dependencies), then by running it; on any difference the output is deleted.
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
case "$PROFILE" in
  standard) MODULES="core pom-model java-analysis java-patch java-build connector-github" ;;
  java-patch) MODULES="core pom-model java-analysis java-patch java-build" ;;
  consultation) MODULES="core" ;;
esac
SRC=src/main/java/com/legacyguard
# The register (modules/*.txt), checked before anything is written: every source of src/main/java in exactly one module,
# every module of this profile complete and preceded by the modules it requires. (No associative arrays: bash 3 works.)
REGISTER="$(awk 'FNR==1 { id=FILENAME; sub(".*/", "", id); sub("[.]txt$", "", id) } /^#/ || NF==0 || /^requires:/ { next } { print id, $1 }' modules/*.txt)"
requires() { sed -n 's/^requires:[[:space:]]*//p' "modules/$1.txt"; }
sources() { printf '%s\n' "$REGISTER" | awk -v m="$1" '$1==m { print $2 }'; }
DUP="$(printf '%s\n' "$REGISTER" | awk '{ print $2 }' | sort | uniq -d | tr '\n' ' ')"
[[ -z "$DUP" ]] || die "source affectée à plusieurs modules : $DUP"
STRAY=""
while read -r f; do
  b="${f#"$SRC"/}"
  if [[ "$b" == "$f" || "$b" == */* ]] || ! printf '%s\n' "$REGISTER" | awk -v s="$b" '$2 == s { found = 1 } END { exit !found }'; then STRAY="$STRAY $f"; fi
done < <(find src/main/java -name '*.java' | sort)
[[ -z "$STRAY" ]] || die "source sans module (modules/*.txt) : $STRAY"
DONE=" "
for m in $MODULES; do
  [[ -f "modules/$m.txt" ]] || die "module inconnu : $m"
  for r in $(requires "$m"); do [[ "$DONE" == *" $r "* ]] || die "module $m : requiert $r, absent de la distribution $PROFILE ou placé après"; done
  for f in $(sources "$m"); do [[ -f "$SRC/$f" ]] || die "module $m : source absente : $SRC/$f"; done
  DONE="$DONE$m "
done
rm -rf "$CLASSES" "$DIST" "$CLASSES.modules"
mkdir -p "$CLASSES/web" "$CLASSES/samples" "$DIST" "$CLASSES.modules/.vide"
unset CLASSPATH
for m in $MODULES; do
  CP="$CLASSES.modules/.vide"
  for r in $(requires "$m"); do CP="$CP:$CLASSES.modules/$r"; done
  FILES=(); for f in $(sources "$m"); do FILES+=("$SRC/$f"); done
  # Only this module's sources, only its required modules on the class path, no source path: a reference to any other
  # class is a compilation error here, never a class compiled in by accident.
  javac --release 21 -encoding UTF-8 -implicit:none -sourcepath "$CLASSES.modules/.vide" -cp "$CP" -d "$CLASSES.modules/$m" "${FILES[@]}" \
    || die "module $m : ne compile pas avec ses seuls modules requis ($(requires "$m"))"
  cp -R "$CLASSES.modules/$m/." "$CLASSES/"
done
rm -rf "$CLASSES.modules"
cp web/index.html web/*.css "$CLASSES/web/"
for f in web/*.js; do cp "$f" "$CLASSES/web/"; done
cp samples/demo-sbom.json "$CLASSES/samples/"
if [[ "$PROFILE" != standard ]]; then
  mkdir -p "$CLASSES/META-INF/legacyguard"
  printf 'distribution=%s\n' "$PROFILE" > "$CLASSES/META-INF/legacyguard/distribution.properties"
fi
MANIFEST="$CLASSES.manifest.txt"
[[ "$PROFILE" == standard ]] && MANIFEST=build/manifest.txt
printf 'Main-Class: com.legacyguard.Main\nImplementation-Title: LegacyGuard\nImplementation-Version: %s\n' "$VERSION" > "$MANIFEST"
jar --create --file "$DIST/$JAR" --manifest "$MANIFEST" -C "$CLASSES" .
# The product really built, checked as delivered: first statically (exact contents, every entry identical to this build
# output, no missing dependency; the JAR is not run if anything differs), then, since it was built here, by running it
# (exit code 0 and the distribution it reports).
if ! bash tools/check-distribution.sh --classes "$CLASSES" --run "$DIST/$JAR" "$PROFILE" >&2; then
  rm -rf "$DIST"
  echo "package.sh : le JAR produit ne correspond pas au profil $PROFILE ; sortie supprimée" >&2; exit 1
fi
(cd "$DIST" && sha256sum "$JAR" > "$JAR.sha256")
echo "Distribution vérifiée : $PROFILE"
echo "$DIST/$JAR"
