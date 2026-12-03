#!/usr/bin/env bash
# Build the persistent-root payloads with zig, same pattern as exploit/build.sh:
#   build/su        — exec mode (the historic binary): `echo 'id' | su`
#   build/hoya-sud  — the root DAEMON for apps (abstract socket @hoya-root)
#     plus its own --probe client; launched by init (persist/hoya-sud.rc ships
#     in the /odm image via the round's image builder).
#
# Why musl and not the Android NDK (measured on the device, findings pass 84):
# NDK clang `-static` emits a PT_TLS with align 8, and this unit's bionic
# refuses to start such a binary ("TLS segment is underaligned ... needs to be
# at least 64 for ARM64 Bionic"); init then restarts it forever. musl static
# carries no PT_TLS at all and the same shape has run on this device for
# weeks. Do not "modernise" this to the NDK without re-measuring.
#
# app/build.sh copies build/su into the APK as assets/su when it builds the
# Runner; the image builder copies build/hoya-sud to /odm/bin/hoya-sud.
# Nothing else about a running system is touched.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
out_dir=${OUT_DIR:-$here/build}

zig=${ZIG:-zig}
command -v "$zig" >/dev/null || { echo "zig not found (set ZIG=... or brew install zig)" >&2; exit 1; }

mkdir -p "$out_dir"
"$zig" cc -target aarch64-linux-musl -O2 -g0 \
    "$here/su_persist.c" -DSU_EXEC_MODE_DEFAULT \
    -static -Wl,--strip-all -o "$out_dir/su"
"$zig" cc -target aarch64-linux-musl -O2 -g0 \
    "$here/su_persist.c" -DSUD_LISTEN_DEFAULT \
    -static -Wl,--strip-all -o "$out_dir/hoya-sud"

file "$out_dir/su" "$out_dir/hoya-sud"
sha256sum "$out_dir/su" "$out_dir/hoya-sud"
