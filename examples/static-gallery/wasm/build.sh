#!/bin/sh
# Build mandel.wasm — the freestanding C kernel used by wasm-lab.html.
#
#   clang --target=wasm32 -O2 -ffreestanding -fno-builtin -nostdlib -c ...
#   wasm-ld --no-entry --strip-all --export-memory --export=... -o ...
#
# Output: ../public/assets/mandel.wasm (served as application/wasm by the
# C server; fetched + instantiated by assets/wasm-lab.worker.js).
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
OUT="$HERE/../public/assets/mandel.wasm"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/minnow-wasm-build.XXXXXX")
trap 'rm -rf "$TMP"' EXIT

clang --target=wasm32 -O2 -ffreestanding -fno-builtin -nostdlib \
  -c "$HERE/mandel.c" -o "$TMP/mandel.o"

wasm-ld --no-entry --strip-all \
  --export-memory \
  --export=setup --export=render_row --export=fb_ptr \
  --export=total --export=escaped \
  -o "$OUT" "$TMP/mandel.o"

echo "built $OUT ($(wc -c <"$OUT" | tr -d ' ') bytes)"
