#!/bin/sh
# Compile the real binding implementation in isolation; never launch Neoproot/UML.
set -eu
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_dir=$(dirname -- "$script_dir")
CC=${CC:-clang}
build_dir=$(mktemp -d "${TMPDIR:-/tmp}/test-binding-index.XXXXXX")
trap 'rm -rf -- "$build_dir"' EXIT HUP INT TERM

# Keep the test limited to the two explicitly delegated files plus production
# binding.c. Function-section GC leaves unrelated tracer subsystems out.
$CC -D_GNU_SOURCE -std=c23 -O2 -g -Wall -Wextra -Wno-deprecated-declarations \
    -ffunction-sections -fdata-sections -I"$repo_dir/src" \
    "$script_dir/test-binding-index.c" "$repo_dir/src/path/binding.c" \
    -Wl,--gc-sections $(pkg-config --cflags --libs talloc) \
    -o "$build_dir/test-binding-index"
"$build_dir/test-binding-index"
if [ "${BINDING_INDEX_BENCH:-0}" = 1 ]; then
    "$build_dir/test-binding-index" --bench
fi
