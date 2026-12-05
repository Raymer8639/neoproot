#!/bin/sh
# Host and tracer regression tests; never modify installed Termux programs.
set -eu
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_dir=$(dirname -- "$script_dir")
build_dir=$(mktemp -d "${TMPDIR:-/tmp}/neoproot-upstream-20261205.XXXXXX")
trap 'rm -rf -- "$build_dir"' EXIT HUP INT TERM
probe="$build_dir/probe"
source="$build_dir/source"
PROOT=${PROOT:-$repo_dir/src/neoproot}
mkdir -p "$source"
printf x > "$source/marker"
"${CC:-clang}" -D_GNU_SOURCE -std=c23 -O2 -Wall -Wextra -I"$repo_dir/src" \
    "$script_dir/test-upstream-20261205.c" "$repo_dir/src/path/path.c" \
    "$repo_dir/src/execve/elf.c" -ffunction-sections -fdata-sections \
    -Wl,--gc-sections -ltalloc -o "$probe"
"$probe" unit "$build_dir/headers"
if [ "$(awk '$1 == "TracerPid:" { print $2 }' /proc/self/status)" != 0 ]; then
    printf '%s\n' 'SKIP: integration requires an untraced host' >&2
    exit 125
fi
for mode in filter all; do
    if [ "$mode" = all ]; then export PROOT_NO_SECCOMP=1; else unset PROOT_NO_SECCOMP; fi
    "$PROOT" -r / "$probe" chdir-errors
    "$PROOT" -0 -r / "$probe" chdir-errors
    "$PROOT" -r / -b "$source:/bind." "$probe" bind-dot
    "$PROOT" -0 -r / -b "$source:/bind." "$probe" bind-dot
    # This deliberately detaches the filesystem namespace while bindings
    # still exist, exercising side-specific binding list destructors.
    if [ "$mode" = all ]; then
        "$PROOT" -0 -r / -b "$source:/newroot" "$probe" chroot-bind
    fi
done
printf '%s\n' 'upstream 2026-12-05 compatibility tests: PASS'
