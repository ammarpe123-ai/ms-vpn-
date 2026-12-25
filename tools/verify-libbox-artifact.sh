#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST="${LIBBOX_MANIFEST:-$ROOT/tools/libbox-artifact.json}"
GRADLE_HOME="${GRADLE_USER_HOME:-$HOME/.gradle}"

if [[ ! -f "$MANIFEST" ]]; then
  echo "artifact manifest not found: $MANIFEST" >&2
  exit 1
fi

mapfile -t META < <(python3 - "$MANIFEST" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    manifest = json.load(handle)
print(manifest["component"].rsplit(":", 1)[-1])
print(manifest["sha256"])
for abi, sha256 in sorted(manifest["nativeLibraries"].items()):
    print(f"{abi} {sha256}")
PY
)
if [[ ${#META[@]} -lt 3 ]]; then
  echo "artifact manifest is incomplete: $MANIFEST" >&2
  exit 1
fi

VERSION="${META[0]}"
EXPECTED_AAR="${META[1]}"
declare -A EXPECTED_SO=()
for entry in "${META[@]:2}"; do
  EXPECTED_SO["${entry%% *}"]="${entry#* }"
done

AAR="$(find "$GRADLE_HOME/caches/modules-2/files-2.1/com.github.singbox-android/libbox/$VERSION" \
  -name "libbox-$VERSION.aar" -print -quit 2>/dev/null || true)"
if [[ -z "$AAR" ]]; then
  echo "libbox $VERSION AAR not found under $GRADLE_HOME" >&2
  echo "Run ./gradlew :app:assembleDebug first." >&2
  exit 1
fi

actual_aar="$(sha256sum "$AAR" | awk '{print $1}')"
if [[ "$actual_aar" != "$EXPECTED_AAR" ]]; then
  echo "AAR SHA-256 mismatch: $actual_aar != $EXPECTED_AAR" >&2
  exit 1
fi
echo "AAR OK $actual_aar $AAR"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
unzip -q "$AAR" -d "$tmp"
for abi in "${!EXPECTED_SO[@]}"; do
  so="$tmp/jni/$abi/libbox.so"
  if [[ ! -f "$so" ]]; then
    echo "missing $so" >&2
    exit 1
  fi
  actual_so="$(sha256sum "$so" | awk '{print $1}')"
  if [[ "$actual_so" != "${EXPECTED_SO[$abi]}" ]]; then
    echo "$abi libbox.so SHA-256 mismatch: $actual_so != ${EXPECTED_SO[$abi]}" >&2
    exit 1
  fi
  echo "SO OK $abi $actual_so"
done

echo "Artifact hashes match $MANIFEST."
echo "This pins the downloaded AAR; it does not prove a reproducible build."
