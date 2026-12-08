#!/usr/bin/env bash
# Acquire Dwarf Fortress Classic 53.17 (official Linux x86-64 release) and verify SHA-256.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ORIG="$ROOT/originals"
TAR="$ORIG/df_53_17_linux.tar.bz2"
OUT="$ORIG/df53"
URL="https://www.bay12games.com/dwarves/df_53_17_linux.tar.bz2"
# Recorded 2026-12-04 after first fetch; verified on every subsequent run.
EXPECTED_TAR_SHA="86dbf2030805f891e8b3e9b4d0de405abc1c477b343d2959ee5f205b79b69ca3"

mkdir -p "$ORIG"
if [ ! -f "$TAR" ]; then
    echo "Downloading $URL -> $TAR"
    curl -fSL --retry 3 -o "$TAR.tmp" "$URL"
    mv "$TAR.tmp" "$TAR"
fi

TAR_SHA=$(sha256sum "$TAR" | awk '{print $1}')
echo "tarball sha256: $TAR_SHA ($(stat -c %s "$TAR") bytes)"
if [ -n "$EXPECTED_TAR_SHA" ] && [ "$TAR_SHA" != "$EXPECTED_TAR_SHA" ]; then
    echo "ERROR: tarball sha256 mismatch: expected $EXPECTED_TAR_SHA got $TAR_SHA" >&2
    exit 1
fi

if [ ! -x "$OUT/dwarfort" ] || [ ! -f "$OUT/libg_src_lib.so" ]; then
    rm -rf "$OUT"
    mkdir -p "$OUT"
    tar -xjf "$TAR" -C "$OUT"
fi

echo "dwarfort sha256:      $(sha256sum "$OUT/dwarfort" | awk '{print $1}')"
echo "libg_src_lib sha256:  $(sha256sum "$OUT/libg_src_lib.so" | awk '{print $1}')"
