#!/bin/sh
# Checks AF_NETLINK flag preservation in both real and fallback sockets.
set -eu
PROOT=${PROOT:-../src/neoproot}
CC=${CC:-cc}
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BUILD=$(mktemp -d "${TMPDIR:-/tmp}/test-netlink-socket-flags.XXXXXX")
trap 'rm -rf -- "$BUILD"' EXIT INT TERM
if [ "$(awk '$1 == "TracerPid:" {print $2}' /proc/self/status)" != 0 ]; then
    echo 'SKIP: requires an untraced host' >&2
    exit 125
fi
"$CC" -O2 -Wall -Wextra -o "$BUILD/netlink-flags" \
    "$SCRIPT_DIR/test-netlink-socket-flags.c"
"$PROOT" -r / -b "$BUILD:/tmp/netlink-flags" /tmp/netlink-flags/netlink-flags
printf '%s\n' 'AF_NETLINK nonblocking/CLOEXEC flags: PASS'
