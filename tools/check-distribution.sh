#!/usr/bin/env bash
# Delivery check of a LegacyGuard JAR (3.0, lot 1B; counter-audit of PR 49).
#
#   bash tools/check-distribution.sh [--classes DIR] [--run (--sha256 HEX | with --classes)] JAR standard|consultation|java-patch
#
# Static by default: the archive is read (listing, descriptor, extraction into a temporary folder), never run.
#   1. entries: readable archive, no duplicate name, no absolute or ".." path;
#   2. descriptor: none for standard (as 2.3.2), exactly "distribution=PROFILE" otherwise;
#   3. classes: every top-level class of the profile's modules (modules/*.txt) present, no other top-level class; an
#      inner class X$Y is accepted when X is (its own name is not known from the sources);
#   4. resources: the web interface, the demo SBOM, the manifest, nothing else;
#   5. jdeps --missing-deps: exit code 0 and nothing reported.
#   With --classes DIR (the build output package.sh made this JAR from, so a trusted build only): every entry of the
#   JAR, inner classes included, is a file of DIR with the same bytes, and every file of DIR is in the JAR.
# These checks are structural: they do not prove the integrity or the origin of a JAR received from elsewhere; the
# published SHA-256 does that. A JAR that fails any of them is refused at once and never run.
#
# --run (dynamic, after every static check passed): runs the JAR with --capabilities and requires exit code 0 and the
#   distribution and mission it should report. Only for a JAR built here (with --classes) or authenticated beforehand
#   (--sha256, the published checksum). The temporary folder and the time limit are not a security sandbox.
#
# Exit code 0 and "Contrôle de livraison : PROFILE conforme"; otherwise 1 and every difference found.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
usage() { echo "Usage : bash tools/check-distribution.sh [--classes DOSSIER] [--run (--sha256 EMPREINTE | avec --classes)] JAR standard|consultation|java-patch" >&2; exit 1; }
CLASSES_DIR="" RUN=0 SHA="" ARGS=()
while (($#)); do
  case "$1" in
    --classes) [[ $# -ge 2 ]] || usage; CLASSES_DIR="$2"; shift 2 ;;
    --run) RUN=1; shift ;;
    --sha256) [[ $# -ge 2 ]] || usage; SHA="$2"; shift 2 ;;
    -*) usage ;;
    *) ARGS+=("$1"); shift ;;
  esac
done
[[ ${#ARGS[@]} -eq 2 && -f "${ARGS[0]}" ]] || usage
[[ -z "$CLASSES_DIR" || -d "$CLASSES_DIR" ]] || { echo "Contrôle de livraison : dossier de construction introuvable : $CLASSES_DIR" >&2; exit 1; }
if ((RUN)) && [[ -z "$CLASSES_DIR" && -z "$SHA" ]]; then
  echo "Contrôle de livraison : --run exécute le JAR ; réservé à un JAR construit ici (--classes) ou authentifié (--sha256)." >&2; exit 1
fi
JAR="$(cd "$(dirname "${ARGS[0]}")" && pwd)/$(basename "${ARGS[0]}")"
PROFILE="${ARGS[1]}"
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
refuse() {
  echo "Contrôle de livraison : $(basename "$JAR") n'est pas une distribution $PROFILE conforme$1 :" >&2
  for f in "${FAULTS[@]}"; do echo "  - $f" >&2; done
  exit 1
}

# ---------------------------------------------------------------------------------------------- static (never runs)
# 1. Entries. unzip lists every entry, duplicates included; jar tf is the fallback when unzip is absent.
if command -v unzip >/dev/null 2>&1; then
  unzip -Z1 "$JAR" > "$TMP/all" 2>"$TMP/err" || { FAULTS+=("archive illisible : $(head -c 200 "$TMP/err")"); refuse " (contrôle statique)"; }
else
  jar tf "$JAR" > "$TMP/all" 2>"$TMP/err" || { FAULTS+=("archive illisible : $(head -c 200 "$TMP/err")"); refuse " (contrôle statique)"; }
fi
DUP="$(sort "$TMP/all" | uniq -d | tr '\n' ' ')"
[[ -z "$DUP" ]] || fault "entrées en double : $DUP"
UNSAFE="$(grep -E '(^/|(^|/)\.\.(/|$)|\\)' "$TMP/all" | tr '\n' ' ' || true)"
[[ -z "$UNSAFE" ]] || fault "chemins d'entrée refusés : $UNSAFE"
grep -v '/$' "$TMP/all" | sort -u > "$TMP/entries"

# 2. Descriptor (read from the archive, not run).
if [[ "$PROFILE" == standard ]]; then
  grep -qx 'META-INF/legacyguard/distribution.properties' "$TMP/entries" && fault "descripteur présent dans un JAR standard"
elif grep -qx 'META-INF/legacyguard/distribution.properties' "$TMP/entries"; then
  if command -v unzip >/dev/null 2>&1; then DESC="$(unzip -p "$JAR" META-INF/legacyguard/distribution.properties)"
  else DESC="$(cd "$TMP" && jar xf "$JAR" META-INF/legacyguard/distribution.properties && cat META-INF/legacyguard/distribution.properties)"; fi
  [[ "$DESC" == "distribution=$PROFILE" ]] || fault "descripteur différent de distribution=$PROFILE"
else
  fault "descripteur absent"
fi

# 3. Classes, by top-level class (an inner class X$Y counts as X: its own name is not in the sources).
: > "$TMP/allowed"
for m in $MODULES; do
  [[ -f "$REPO/modules/$m.txt" ]] || { fault "module inconnu du registre : $m"; continue; }
  grep -v -e '^#' -e '^requires:' -e '^[[:space:]]*$' "$REPO/modules/$m.txt" | sed 's/[.]java$//' >> "$TMP/allowed"
done
sort -u -o "$TMP/allowed" "$TMP/allowed"
grep '^com/legacyguard/[^/]*[.]class$' "$TMP/entries" | sed -e 's#^com/legacyguard/##' -e 's#[.]class$##' -e 's#[$].*##' | sort -u > "$TMP/present" || true
FORBIDDEN="$(comm -13 "$TMP/allowed" "$TMP/present" | tr '\n' ' ')"
MISSING="$(comm -23 "$TMP/allowed" "$TMP/present" | tr '\n' ' ')"
[[ -z "$FORBIDDEN" ]] || fault "classes interdites pour $PROFILE : $FORBIDDEN"
[[ -z "$MISSING" ]] || fault "classes requises absentes : $MISSING"
OTHER_CLASSES="$(grep '[.]class$' "$TMP/entries" | grep -v '^com/legacyguard/[^/]*[.]class$' | tr '\n' ' ' || true)"
[[ -z "$OTHER_CLASSES" ]] || fault "classes hors du paquet com.legacyguard : $OTHER_CLASSES"

# 4. Resources.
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

# 5. Missing dependencies, as the JDK sees them: its exit code and its report both count.
set +e
JDEPS_OUT="$(env -u JAVA_TOOL_OPTIONS -u _JAVA_OPTIONS jdeps --missing-deps --multi-release 21 "$JAR" 2>&1)"
JDEPS_CODE=$?
set -e
JDEPS_OUT="$(printf '%s\n' "$JDEPS_OUT" | grep -v '^Picked up ' | sed '/^$/d' || true)"
JDEPS_TEXT=""
[[ -z "$JDEPS_OUT" ]] || JDEPS_TEXT=" ($(printf '%s' "$JDEPS_OUT" | head -3 | tr '\n' ' '))"
((JDEPS_CODE == 0)) || fault "jdeps --missing-deps : code de sortie $JDEPS_CODE$JDEPS_TEXT"
[[ $JDEPS_CODE -ne 0 || -z "$JDEPS_OUT" ]] || fault "jdeps --missing-deps : $(printf '%s' "$JDEPS_OUT" | head -5 | tr '\n' ' ')"

# 6. Trusted build only: every entry, inner classes included, identical to the build output, and nothing missing.
if [[ -n "$CLASSES_DIR" && ${#FAULTS[@]} -eq 0 ]]; then
  mkdir -p "$TMP/x"
  if command -v unzip >/dev/null 2>&1; then unzip -q -o "$JAR" -d "$TMP/x"; else (cd "$TMP/x" && jar xf "$JAR"); fi
  (cd "$TMP/x" && find . -type f ! -path ./META-INF/MANIFEST.MF | sed 's#^[.]/##' | LC_ALL=C sort) > "$TMP/jar-files"
  (cd "$CLASSES_DIR" && find . -type f | sed 's#^[.]/##' | LC_ALL=C sort) > "$TMP/build-files"
  NOT_BUILT="$(LC_ALL=C comm -23 "$TMP/jar-files" "$TMP/build-files" | tr '\n' ' ')"
  NOT_PACKED="$(LC_ALL=C comm -13 "$TMP/jar-files" "$TMP/build-files" | tr '\n' ' ')"
  [[ -z "$NOT_BUILT" ]] || fault "entrées absentes de la construction : $NOT_BUILT"
  [[ -z "$NOT_PACKED" ]] || fault "fichiers de la construction absents du JAR : $NOT_PACKED"
  CHANGED=""
  while IFS= read -r f; do cmp -s "$TMP/x/$f" "$CLASSES_DIR/$f" || CHANGED="$CHANGED $f"; done < <(LC_ALL=C comm -12 "$TMP/jar-files" "$TMP/build-files")
  [[ -z "$CHANGED" ]] || fault "octets différents de la construction :$CHANGED"
fi

# Any static fault: refused here, the JAR is never run.
((${#FAULTS[@]} == 0)) || refuse " (contrôle statique, JAR non exécuté)"
STATIC="statique : $(wc -l < "$TMP/present") classes de premier niveau, $(grep -c '[.]class$' "$TMP/entries" || true) fichiers de classe, modules ${MODULES// /, }"
[[ -z "$CLASSES_DIR" ]] || STATIC="$STATIC, identique à la construction"

# --------------------------------------------------------------------------------- dynamic (trusted artefacts only)
if ((RUN)); then
  if [[ -n "$SHA" ]]; then
    GOT="$(sha256sum "$JAR" | cut -d' ' -f1)"
    [[ "$GOT" == "$SHA" ]] || { FAULTS+=("SHA-256 $GOT différent de l'empreinte attendue : JAR non exécuté"); refuse " (authentification)"; }
  fi
  set +e
  SEEN="$(cd "$TMP" && env -u LEGACYGUARD_PROFILE -u JAVA_TOOL_OPTIONS -u _JAVA_OPTIONS LEGACYGUARD_DATA_DIR="$TMP/données" \
          LEGACYGUARD_NO_BROWSER=1 timeout 60 java -jar "$JAR" --capabilities 2>&1)"
  RUN_CODE=$?
  set -e
  if ((RUN_CODE == 124)); then fault "exécution : délai de 60 s dépassé (code de sortie 124)"
  elif ((RUN_CODE != 0)); then fault "exécution : code de sortie $RUN_CODE ($(printf '%s' "$SEEN" | grep -v '^Picked up ' | head -2 | cut -c1-200 | tr '\n' ' '))"; fi
  [[ "$SEEN" == *"\"distribution\":\"$PROFILE\",\"mission\":\"$PROFILE\""* ]] \
    || fault "exécution : distribution annoncée différente de $PROFILE ($(printf '%s' "$SEEN" | grep -v '^Picked up ' | head -2 | cut -c1-200 | tr '\n' ' '))"
  ((${#FAULTS[@]} == 0)) || refuse " (contrôle dynamique)"
  echo "Contrôle de livraison : $PROFILE conforme ($STATIC ; dynamique : code de sortie 0, distribution et mission $PROFILE)"
else
  echo "Contrôle de livraison : $PROFILE conforme ($STATIC ; JAR non exécuté)"
fi
