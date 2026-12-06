#!/bin/sh
# Run on an untraced host; this uses only a private temporary directory.
set -eu
PROOT=${PROOT:-../src/neoproot}
CC=${CC:-cc}
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BUILD=$(mktemp -d "${TMPDIR:-/tmp}/test-pipe-shadow.XXXXXX")
cleanup() { rm -rf -- "$BUILD"; }
trap cleanup EXIT INT TERM
if [ "$(awk '$1 == "TracerPid:" {print $2}' /proc/self/status)" != 0 ]; then
    echo 'SKIP: pipe-shadow integration requires an untraced host' >&2
    exit 125
fi
"$CC" -O2 -Wall -Wextra -o "$BUILD/pipe-shadow" "$SCRIPT_DIR/test-pipe-shadow.c"
for mode in filter all; do
    if [ "$mode" = all ]; then export PROOT_NO_SECCOMP=1; else unset PROOT_NO_SECCOMP; fi
    "$PROOT" -r / -b "$BUILD:/tmp/pipe-shadow-test" /tmp/pipe-shadow-test/pipe-shadow
done
