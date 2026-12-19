#!/usr/bin/env bash
# Builds build/dist/legacyguard-VERSION.jar (application, web interface, demo SBOM) and its SHA-256 checksum.
# Usage: ./package.sh [VERSION]   (default: the current git tag, without the leading "v", else "dev")
set -euo pipefail
cd "$(dirname "$0")"
VERSION="${1:-$( (git describe --tags --exact-match 2>/dev/null || echo dev) | sed 's/^v//')}"
if [[ ! "$VERSION" =~ ^[0-9A-Za-z._-]{1,40}$ ]]; then echo "Version invalide : $VERSION" >&2; exit 1; fi
rm -rf build/jar-classes build/dist
mkdir -p build/jar-classes/web build/jar-classes/samples build/dist
find src/main/java -name '*.java' -print0 | xargs -0 javac --release 21 -encoding UTF-8 -d build/jar-classes
cp web/index.html web/*.css build/jar-classes/web/
for f in web/*.js; do cp "$f" build/jar-classes/web/; done
cp samples/demo-sbom.json build/jar-classes/samples/
printf 'Main-Class: com.legacyguard.Main\nImplementation-Title: LegacyGuard\nImplementation-Version: %s\n' "$VERSION" > build/manifest.txt
JAR="legacyguard-$VERSION.jar"
jar --create --file "build/dist/$JAR" --manifest build/manifest.txt -C build/jar-classes .
(cd build/dist && sha256sum "$JAR" > "$JAR.sha256")
echo "build/dist/$JAR"
