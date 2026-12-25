#!/usr/bin/env bash
# Build the Tatar Relay Burp extension jar on Linux CI (JDK 17, no Gradle).
# Mirrors burp/build.ps1: compile against Montoya (compile-only) + bundle Gson.
set -euo pipefail
cd "$(dirname "$0")/../burp"

MONTOYA=2023.12.1
GSON=2.10.1
mkdir -p lib out build/libs

# Pinned to the exact jars recorded in BUILD.md (verified against a fresh
# Maven Central download, not just trusted on first fetch) — a supply-chain
# check that previously only existed as a BUILD.md comment, never enforced.
MONTOYA_SHA256=f7e33a403e9c3760deb727ca05ec5ca2624d0a55b44b317717d4188432d1b4b1
GSON_SHA256=4241c14a7727c34feea6507ec801318a3d4a90f070e4525681079fb94ee4c593

verify_sha256() {
  local file="$1" expected="$2"
  local actual
  actual=$(sha256sum "$file" | cut -d' ' -f1)
  if [ "$actual" != "$expected" ]; then
    echo "CHECKSUM MISMATCH for $file" >&2
    echo "  expected: $expected" >&2
    echo "  actual:   $actual" >&2
    rm -f "$file"
    exit 1
  fi
}

[ -f lib/montoya-api.jar ] || curl -fsSL -o lib/montoya-api.jar \
  "https://repo1.maven.org/maven2/net/portswigger/burp/extensions/montoya-api/${MONTOYA}/montoya-api-${MONTOYA}.jar"
verify_sha256 lib/montoya-api.jar "$MONTOYA_SHA256"

[ -f lib/gson.jar ] || curl -fsSL -o lib/gson.jar \
  "https://repo1.maven.org/maven2/com/google/code/gson/gson/${GSON}/gson-${GSON}.jar"
verify_sha256 lib/gson.jar "$GSON_SHA256"

rm -rf out/* 
javac --release 17 -cp "lib/montoya-api.jar:lib/gson.jar" -d out \
  $(find src/main/java/relay -name '*.java')

# bundle Gson into the fat jar
( cd out && jar xf ../lib/gson.jar )
rm -rf out/META-INF out/module-info.class

rm -f build/libs/tatar-relay-burp.jar
jar cf build/libs/tatar-relay-burp.jar -C out .
echo "OK -> burp/build/libs/tatar-relay-burp.jar ($(du -k build/libs/tatar-relay-burp.jar | cut -f1) KB)"
