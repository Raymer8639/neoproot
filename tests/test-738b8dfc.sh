#!/bin/sh
# Exercise the Termux PRoot 605df1f Netlink lifecycle scenarios.
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PROOT=${PROOT:-$SCRIPT_DIR/../src/neoproot}
CC=${CC:-cc}
if [ "$(awk '$1 == "TracerPid:" {print $2}' /proc/self/status)" != 0 ]; then
    echo 'SKIP: requires an untraced host' >&2
    exit 125
fi
BUILD=$(mktemp -d "${TMPDIR:-/tmp}/test-netlink-fds.XXXXXX")
trap 'rm -f -- "$BUILD/netlink-fds" "$BUILD/netlink_deny.so"; rmdir -- "$BUILD"' EXIT
"$CC" -O2 -Wall -Wextra -pthread "$SCRIPT_DIR/netlink_fds.c" -o "$BUILD/netlink-fds"
if [ -n "${PREFIX:-}" ] && [ -d /system ]; then
    unset LD_PRELOAD
    fallback_marker='forcing AF_NETLINK emulation on Android'
else
    "$CC" -shared -fPIC "$SCRIPT_DIR/netlink_deny.c" -o "$BUILD/netlink_deny.so" -ldl
    LD_PRELOAD="$BUILD/netlink_deny.so"
    export LD_PRELOAD
    fallback_marker='AF_NETLINK .* denied by host'
fi
for scenario in threads copies forks exec thread-exec; do
    for mode in filter all; do
        if [ "$mode" = all ]; then export PROOT_NO_SECCOMP=1; else unset PROOT_NO_SECCOMP; fi
        if ! output=$(timeout 25 "$PROOT" -r / -v 1 "$BUILD/netlink-fds" "$scenario" 2>&1); then
            printf '%s\n' "$output" >&2
            exit 1
        fi
        if ! printf '%s\n' "$output" | grep -q "$fallback_marker"; then
            printf '%s\n' 'Netlink fallback was not exercised' "$output" >&2
            exit 1
        fi
        printf 'Netlink %s (%s): PASS\n' "$scenario" "$mode"
    done
done
