#!/usr/bin/env bash
# Build the persistent-root payload `su` (aarch64, static musl) with zig,
# same toolchain and pattern as exploit/build.sh. Output: persist/build/su.
#
# app/build.sh copies this into the APK as assets/su when it builds the
# Runner; you can also install it by hand (docs/PERSIST.md).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
out=${OUT:-$here/build/su}

command -v zig >/dev/null || { echo "zig not found (brew install zig)" >&2; exit 1; }

mkdir -p "$(dirname "$out")"
zig cc \
  -target aarch64-linux-musl \
  -O2 -g0 \
  "$here/su_persist.c" \
  -static -Wl,--strip-all \
  -o "$out"

file "$out"
shasum -a 256 "$out"
