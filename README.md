[English](README.md) | [简体中文](README.zh-CN.md)

# neoproot

An ARM64-focused PRoot fork for Android/Termux containers. neoproot targets developers who run Debian/Ubuntu userspaces on phones and tablets, especially Node.js, pnpm, TypeScript, nvim, bwrap, and other syscall-heavy workflows.

GitHub Release assets are **ARM64 Linux (glibc)** CI builds. Termux needs a **local bionic** build; do not install those assets as `$PREFIX/bin/neoproot`.

> **Project status (2026-12-19):** neoproot's optimization has reached its practical limit — the remaining overhead is intrinsic to ptrace. Little meaningful work is left, so this repository may be updated only rarely (occasional bug fixes and small compatibility patches).

[![CI](https://github.com/Raymer8639/neoproot/actions/workflows/ci.yml/badge.svg)](https://github.com/Raymer8639/neoproot/actions/workflows/ci.yml)
![Platform](https://img.shields.io/badge/platform-ARM64%20%2F%20Android-blue)
![Language](https://img.shields.io/badge/language-C23%20%2F%20C%2B%2B23-orange)
![License](https://img.shields.io/badge/license-GPLv2-green)

## Contents

- [Install (one command)](#install-one-command)
- [Start in Termux (manual)](#start-in-termux-manual)
- [Why neoproot](#why-neoproot)
- [Supported environments](#supported-environments)
- [UML backend](#uml-backend-the-optional-second-execution-backend)
- [Backend selection and the command separator](#backend-selection-and-the-command-separator)
- [Performance evidence](#performance-evidence)
- [Build notes](#build-notes)
- [Contributing and support](#contributing-and-support)

Current release: **v6.0.5.0** (`x.y.z.a`). The fast backend speeds up lookups in large guest
binding tables, moves pipe inspection to `pipe2()` completion, and shares emulated Netlink
socket state across descriptor copies and threads. See the [CHANGELOG](CHANGELOG.md) for
verification results.

## Install (one command)

```sh
curl -fsSL https://github.com/Raymer8639/neoproot/releases/latest/download/install.sh | sh
```

On Termux it needs `pkg install clang make llvm binutils pkg-config libtalloc` and a couple of minutes for the bionic build; on ARM64 Linux it only downloads and verifies a binary.

The script detects the platform and does the right thing: on **Termux** it installs the build dependencies, builds the bionic binary from the tagged source, backs up the previous binary and installs the new one into `$PREFIX/bin`; on **ARM64 Linux** it downloads the release binary, verifies it against `SHA256SUMS`, and installs it into your `PATH`. It changes a guest rootfs only when you explicitly pass `--shim-rootfs`. Read [scripts/install.sh](scripts/install.sh) before piping it to a shell if you prefer; `sh scripts/install.sh --help` lists every option, including `--version`, `--prefix`, `--portable`, `--lang`, `--update` and the UM/shim toggles.

`neoproot-um` is installed (or refreshed) as a relative link to `neoproot`, because the supervisor is the same binary under another name; an older separate `neoproot-um` is kept as `neoproot-um.prev-<timestamp>` first, and an existing `uproot` alias is pointed at the new binary too.

## Start in Termux (manual)

Always build on the Termux host. Linux CI / Release files will not run correctly as the Termux Android binary.

```sh
pkg install clang make llvm binutils pkg-config libtalloc
git clone https://github.com/Raymer8639/neoproot.git
cd neoproot
sh install.sh

# Or build with Meson (GNUmakefile remains the reference implementation):
# Install meson+ninja with your package manager first.
CC=clang CXX=clang++ meson setup builddir
meson compile -C builddir
meson install -C builddir
```

The installer places `neoproot` in `$PREFIX/bin`.

### Install options (source build)

`sh install.sh --help` lists them; the ones that change what you get. This is the source installer in the repository; the one-command installer above is a different script (`scripts/install.sh`, shipped as the release asset `install.sh`) and takes `--version`, `--prefix`, `--portable`, `--lang`, `--update` and `--force` instead. It also fetches the UML runtime for you.

| Option | What it does |
| --- | --- |
| `--without-um` | Fast backend only. Leaves the UML supervisor and session daemon out of `neoproot` (402 K instead of 468 K) and does not install `neoproot-um`. `--backend=um` then says the build has no um backend. |
| `--with-um` | The default: `neoproot` can boot a filesystem image with `--backend=um`, and `neoproot-um` is installed. |
| `--with-shim` | The default: installs `libstatfast.so` to `$PREFIX/libexec/neoproot/`. |
| `--without-shim` | Do not install the stat shim. |
| `--shim-rootfs=DIR` | Also copy the shim into that container rootfs at `/opt/neoproot/libstatfast.so`, choosing the musl or glibc build from the guest loader. Repeatable. |
| `--shim-abi=ABI` | Force the guest ABI for `--shim-rootfs`: `musl` or `glibc`. Only needed when a rootfs has both loaders or neither. |
| `--um-kernel=FILE` | Kernel to install at `libexec/neoproot/um/linux-bionic`. |
| `--um-stub=FILE` | `stub_exe` that goes with that kernel. |
| `--um-net=FILE` | `umnet`, the `--net` runner. |
| `--um-passt=FILE` | `passt-bionic`, the DHCP server `--net` needs. |
| `-y`, `--non-interactive` | Take every default without asking. |

```sh
sh install.sh                                   # host install, UML + shim
sh install.sh --without-um                      # smallest neoproot
sh install.sh --shim-rootfs=/data/.../alarm     # shim into the container too
sh install.sh --shim-rootfs=/data/.../alpine    # musl build chosen by the loader
sh install.sh --shim-rootfs=DIR --shim-abi=musl # force the ABI for odd layouts
sh build.sh --without-um                        # build only, no install
```

### Updating an install

```sh
sh scripts/install.sh --update              # newest release, same prefix and options
sh scripts/install.sh --update --force      # reinstall even if the version matches
sh scripts/install.sh --update --prefix DIR # when the prefix is not the default
```

`--update` belongs to the one-command installer (the release asset); the source
installer has no `--update`. It replaces the binary and the UML runtime, retaining
the recorded prefix, portable choice and UM choice. A normal install writes those choices to
`<prefix>/libexec/neoproot/install-state`:

```
version=v6.0.4.1
prefix=/data/data/com.termux/files/usr
portable=0
with_um=1
um_kernel_tag=um-arm64-v0.4.1
um_passt_tag=v0.4.0
installed_at=2026-11-14T04:30:00Z
```

What that buys:

- **no questions.** The prefix, whether to keep the um backend, and whether
  the build is portable all come from the record.
- **nothing to do when current.** The version is compared against the record,
  not the file timestamp, so a restored backup or a copy does not look new.
  Runtime pins and all four executable runtime files must also be current.
- **the runtime can move on its own.** A kernel has its own tag; if only that
  changed, the binary is left alone and the runtime is refreshed on Termux and
  Linux alike. Missing or non-executable helpers are fetched again.
- **a stale `neoproot-um` is not left behind.** If the um backend was not
  installed, a leftover link from an earlier install is not resurrected.

To update using the v6.0.5.0 release installer directly:

```sh
curl -fsSL https://github.com/Raymer8639/neoproot/releases/download/v6.0.5.0/install.sh | sh -s -- --update --version v6.0.5.0
```

A failed runtime download preserves the old destination file and leaves runtime
pins unconfirmed so the next update retries. Guest shim paths are not saved in
the state: pass `--shim-rootfs DIR` for each guest being updated. The tracer and
guest shim must come from the same release; restart containers after updating.
Use `--force --shim-rootfs DIR` to refresh the shim when the tracer tag is already current.

Running with no state file is not an error: the update says so and proceeds,
because the file is a convenience, not the source of truth.

### Where the kernel and the network tools come from

`neoproot` is a supervisor: it `exec`s a kernel, and `--net` runs `umnet` and `passt`.
None of those are built or published here, because they are not this project:

| Artifact | Published by | Release |
| --- | --- | --- |
| `linux-bionic`, `linux-bionic-smp` | [linux-um-arm64](https://github.com/Raymer8639/linux-um-arm64) | `um-arm64-v0.4.1` |
| `stub_exe` | same release | |
| `umnet` | same release | |
| `passt-bionic` | same release (matched with the kernel) | |
| `passt-android-arm64` (fallback if the bundled passt cannot be fetched) | [passt-android](https://github.com/Raymer8639/passt-android) | `v0.4.0` |

Each project releases its own build. That is deliberate: compiling a kernel on
every neoproot commit would make this CI slow, and it would put the version of
one project inside the release notes of another.

The one-command installer (`scripts/install.sh`) fetches them into `<prefix>/libexec/neoproot/um/` and `neoproot` finds
them from its own path, so nothing needs exporting:

```
<prefix>/libexec/neoproot/um/
    linux-bionic     from linux-um-arm64
    stub_exe         from linux-um-arm64
    umnet            from linux-um-arm64
    passt-bionic     from linux-um-arm64 (matched with the kernel)
```

When you build from source, `sh install.sh` asks for the same four files instead;
`--um-kernel=`, `--um-stub=`, `--um-net=` and `--um-passt=` skip the questions.

This release pins UM `um-arm64-v0.4.1` and standalone passt `v0.4.0`. A kernel
has to agree with the `um-init`, `umnet` and `passt` it runs with, so
"latest" is not the right default; override with `NEOPROOT_UM_KERNEL_TAG` or
`NEOPROOT_UM_PASST_TAG` if you know the set you want.

The one-command installer downloads that runtime from the releases above, so
nothing has to be built to get started. Build the kernel from source only when
you need a configuration or device profile the published UP/SMP builds do not
cover -- linux-um-arm64's README is the starting point. The runtime projects
release and validate their own artifacts; the pins do not imply that every
UP/SMP or device configuration was retested for this Neoproot release.

### The stat shim configures itself

The shim is a **guest-ABI** library: installing it on the host does nothing for
the guest. Put it in the container with `--shim-rootfs` (or copy it to
`/opt/neoproot/libstatfast.so` yourself) and neoproot finds it on its own --
no `--stat-shim` needed -- as long as `--seccomp-notify` is on, which is
where its guest-side channel comes from. `NEOPROOT_NO_STAT_SHIM=1` turns the
automatic use off.

The guest libc has to match as well. With `--shim-rootfs`, the installer reads
the rootfs loader -- `lib/ld-musl-aarch64.so.1` means musl,
`lib/ld-linux-aarch64.so.1` or `lib64/ld-linux-aarch64.so.1` means glibc --
and copies the matching build: `libstatfast-musl.so` for Alpine/musl,
`libstatfast.so` for glibc. Both land as `/opt/neoproot/libstatfast.so`, the
one name the tracer discovers. `stat-shim/build.sh` builds the glibc variant;
`stat-shim/build-musl.sh` builds the musl one and needs network access to fetch
Alpine's musl headers. A rootfs with both loaders or neither is an error rather
than a guess: pass `--shim-abi=musl|glibc` to resolve it.

The one-command installer (`scripts/install.sh`, shipped as the release asset
`install.sh`) downloads the `libstatfast.so` or `libstatfast-musl.so` asset that
matches the guest loader; the release workflow builds both variants. Unknown or
mismatched ABIs, including bionic cache files, are refused. Releases published before that change have
no musl asset: the installer says so, and a musl root then needs the source
build above or a manual copy of the library into the rootfs.

```sh
# before: remember two flags and a guest path
neoproot --seccomp-notify --stat-shim=/opt/neoproot/libstatfast.so -r rootfs -- cmd

# after: install once
sh install.sh --shim-rootfs=rootfs

# then just
neoproot --seccomp-notify -r rootfs -- cmd
```

On **ARM64 Linux** (not Termux), download `neoproot` or the lower-instruction-set `neoproot-portable` from [Releases](https://github.com/Raymer8639/neoproot/releases), verify its SHA256, and install it in your `PATH`.

## Why neoproot

- Automatic Termux host setup: wake-lock, file-descriptor limits, and `LD_*` cleanup are handled by the `neoproot` launcher.
- link2symlink hard-link emulation works with pnpm and TypeScript/tsgo workflows that probe real paths through `/proc/<pid>/fd/<fd>`.
- High-frequency path operations avoid the fork's removed translation-thread-pool overhead, keeping nvim and package-manager workflows responsive.
- Optional `--seccomp-notify` (Linux 5.0+) emulates `newfstatat` via seccomp USER_NOTIF so directory metadata scans skip a ptrace stop. Kernel 4+ without the flag is unchanged.
- The stat shim (`stat-shim/README.md`) resolves `stat`/`lstat`/`statx` in-process in the guest (bind translation and fake_id0), keeping link2symlink results exact through a flag-gated USER_NOTIF fallback. It is picked up automatically when the shim is in the rootfs (`/opt/neoproot/libstatfast.so`) and `--seccomp-notify` is on; `--stat-shim=<guest-lib>` points at another copy and `NEOPROOT_NO_STAT_SHIM=1` turns it off.
- Built-in high-priority scheduling (`setpriority(-20)`) improves CPU availability without root access.
- Fixes include Chinese VNC exit hangs, logout/background-switch issues, and the misleading `signal 11` exit warning.
- The codebase uses a lean C23/C++23 implementation tuned for ARMv8.2, trading generic architecture coverage for ARM64 performance.

## Supported environments

- 64-bit ARM Linux (`aarch64` / ARMv8.2+), with Android/Termux as the primary target.
- Termux or an equivalent Android Linux environment, or an ARM64 Linux host.
- The optimized build is intentionally **not supported on x86_64**. Use an ARM64 machine for the published binaries.

## Container example

```sh
neoproot -0 -r /data/data/com.termux/files/home/rootfs \
    -b /dev -b /proc -b /sys -b /sdcard \
    /usr/bin/env -i HOME=/root TERM=${TERM} PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    /bin/bash --login
```

The command-line interface follows official PRoot conventions. You do not need to manually unset `LD_PRELOAD`, `LD_LIBRARY_PATH`, or `LD_BIND_NOW`; the launcher handles those variables before entering the guest.

## UML backend (the optional second execution backend)

neoproot has two execution backends. The default PRoot tracer -- selected when
`--backend` is omitted, or explicitly with `--backend=fast` -- translates paths
and user/group IDs with `ptrace` (plus optional seccomp USER_NOTIF) and needs no
root. The UML backend is the optional second execution backend: `--backend=um`
boots a separate UML guest kernel through the `neoproot-um` supervisor, so the
command runs on a real Linux kernel instead of behind syscall translation. It
must be started from an untraced Termux host process, not from inside an
existing PRoot container or sandbox.

### Root filesystem: ext4 by default for the UML backend

The UML backend is meant to be used with an **ext4 image + COW file**; the
default in the launcher and in the documentation examples. Measured on the
phone this was developed on, an ext4 root is faster than a hostfs root for
sequential IO -- 295 vs 242 MB/s for a 64 MiB write, 1.1 GB/s vs 672 MB/s for a
64 MiB read -- because hostfs pays a user-space round trip per operation while
the ext4 block layer batches inside the guest. Metadata-heavy work is the other
way (300 renames: 0.19 s hostfs vs 0.26 s ext4) but the absolute difference is a
few tens of milliseconds.

The decisive reason is correctness, not speed: a hostfs root passes host
ownership through unchanged, so files appear in the guest with the Termux app
uid and `chown` cannot succeed (the host process has no `CAP_CHOWN`). That
makes `apk add` print `Failed to set ownership ... Operation not permitted` for
every file. An ext4 root has real ownership inside the guest, so package
management works: `apk add sudo` completes with `OK: 10 MiB in 17 packages`.

A hostfs root remains available for the UML backend with `--hostfs` (the
launcher's flag), and is still what the PRoot-based backends use, because path
translation needs a directory tree rather than a filesystem image.
`-r`/`--rootfs` accepts either a host directory or an ext4 image. A directory is
exported to the guest as UML `hostfs`. A hostfs root is not isolated: file
ownership is the host's, passed through unchanged, so files owned by the Termux
app uid appear with that uid inside the guest and `chown` cannot succeed -- the
host process has no `CAP_CHOWN`, and changing a file's owner to another uid is
exactly what that capability is for. Anything that only installs files works
(writing, creating, deleting, chmod); anything that must re-own them does not,
which includes `apk add` (it reports `Failed to set ownership ... Operation not
permitted` for each file and still exits having written them). Use an ext4 image
when guest-side ownership matters. An ext4 image is mounted as the guest root
with a per-run temporary COW file that is deleted when the run ends; the base
image is never written. `--cow-file=PATH` keeps the COW file at `PATH` instead
(`PATH` must be absolute): it is created when missing, reused by the next run --
so that run sees what the previous one wrote -- and kept after the run.
`--cow-file` and `--readonly` are mutually exclusive; with `--readonly` an ext4
image is opened directly without a COW file. A COW file is tied to the image it
was created for (its header records the image's size and mtime), and a run
refuses to start when the file was made for a different image. The UML kernel
and `stub_exe` can be supplied with command-line options to `neoproot-um`, or
through these environment variables:

```sh
export NEOPROOT_UM_KERNEL=/path/to/linux-bionic
export NEOPROOT_UM_STUB=/path/to/stub_exe
neoproot --backend=um -r /path/to/rootfs -- /bin/sh
```

Build the kernel and stub with
[`build-bionic.sh`](https://github.com/Raymer8639/linux-um-arm64/blob/um-arm64/tools/um-arm64/harness/build-bionic.sh)
from [linux-um-arm64](https://github.com/Raymer8639/linux-um-arm64), and keep
them matched with the `um-init`, `umnet` and `passt` they are used with; a
mismatched set is not supported. `passt` is the companion built from
[passt-android](https://github.com/Raymer8639/passt-android). The optional
`config/smp.config` and `config/docker.config` fragments in that tree build
the SMP/container kernel profile used by `--cpus`.

### Syscall mode and boot output

The UML kernel's default userspace mode is `ptrace`. `--seccomp=auto` lets it
use the kernel's seccomp mode when the host allows it, and `--seccomp=on`
requires that mode; both are opt-in. In two historical device A/B runs on the same image,
kernel and probe, a syscall-heavy probe took 43-61 s with ptrace and 4.2-5.1 s
with seccomp: `getpid` fell from 158-221 to 12.5-13.0 us, `open`+`close`
from 501-503 to 14-50 us, and `read` from 209-222 to 5.9-13.7 us. Boot time
for a one-shot command moved much less (827 to 751 ms), because kernel startup
dominates that case. `--quiet`
passes `quiet loglevel=1` to the kernel and suppresses the boot log; it does
not change the syscall mode.

seccomp mode is **not** a security boundary. The kernel documentation states
that its filter is not restrictive enough: guest userspace can read and write
all physical memory and can trick the stub into disabling the timer signal.
Use it only with a guest you trust; the default stays `ptrace`.

### Measuring startup separately from execution

Fast syscall execution does not imply fast startup. A one-shot UM command
includes supervisor setup, a kernel boot, guest initialization and command
execution; a syscall loop inside an already running guest measures a different
interval. Historical figures in this README (including 827/751 ms, 10.1-13.7 s,
and session timings) came from different device/configuration experiments and
are not current latency guarantees or directly comparable measurements.

Use [tools/benchmark-first-output.py](tools/benchmark-first-output.py) on the
untraced host with Python 3.8+ (POSIX). Both commands are configurable JSON argv
arrays; no host shell expansion is performed. Replace these example paths and
supply the kernel/stub configuration required by your UM installation:

```sh
python3 tools/benchmark-first-output.py --runs=5 --timeout=60 \
  --fast-command '["neoproot","--backend=fast","-r","/path/to/rootfs","/bin/sh","-c","printf \"%s\\n\" \"$1\"","bench","{marker}"]' \
  --um-command '["neoproot","--backend=um","--rootfs=/path/to/rootfs.img","--cow-file=/path/to/rootfs.img.cow","--","/bin/sh","-c","printf \"%s\\n\" \"$1\"","bench","{marker}"]' \
  > first-output.jsonl
```

Put `{marker}` in a guest command that prints it as a separate stdout line
ending in LF (CRLF also works). The tool substitutes a fresh UUID marker for
every sample. Kernel boot lines, stderr, embedded marker text and an incomplete
line at EOF do not count. Do not print the marker from a host wrapper or enable
shell tracing: this is a guest-output protocol, not authentication of its source.
The tool drains both streams concurrently without copying logs to its own stdout.

Each JSONL row records the backend, sample, expanded argv, marker, byte counts,
removed environment variable names, and host-observed durations measured with `time.monotonic_ns`:

- `first_output_ms`: launch to receipt of the complete guest marker line.
- `total_ms`: launch to observed launcher exit, including UM shutdown; null if
  launch failed. Exit observation may lag by one polling interval (up to 50 ms
  plus host scheduling).
- `elapsed_ms`: the whole sample, including pipe draining and cleanup.

These are host observations, affected by pipe buffering and scheduling;
`total_ms - first_output_ms` is not pure guest execution time. A timeout may
retain a valid marker time but still invalidates the sample.

The default is five samples per backend, alternating fast/UM order each round,
with no hidden warmup; `--timeout` applies to each sample (30 seconds by default).
Record device, binary/kernel versions, rootfs/COW, syscall mode, CPU count and
cache conditions alongside the JSONL when comparing runs. Each command starts
in its own process group; timeout sends SIGKILL to that group and reaps the
launcher, including when descendants keep its pipes open after it exits.
Remaining group members are also killed at sample completion; commands must not
start persistent services or escape the group with setsid. The tool removes
`LD_PRELOAD`, `LD_AUDIT` and `NEOPROOT_STATSHIM_*` from the supplied child
environment and records their names; an outer tracer can still inject its own
environment, so run real benchmarks outside PRoot.

The tool exits 0 only if every sample has a complete marker, exit code 0 and no
timeout/error; it exits 1 for any failed sample, or 2 for invalid CLI arguments.
JSONL retains each launcher's raw Python returncode (negative for a signal),
positive signal number, timeout flag and launch/I/O error; failed samples must
not be averaged as successful timings. Run the host-only self-tests with
`python3 tests/test-benchmark-first-output.py -v`.

### CPUs and ext4 mount options

An SMP-enabled kernel can run more than one guest CPU: `--cpus=N` (1-64)
passes `ncpus=N` on the kernel command line, with a default of 1 so upgrading
the kernel does not silently change the CPU count of existing runs. Each guest
CPU is a host thread, and the kernel in use must have been built with
`CONFIG_SMP`; a uniprocessor kernel ignores the request. `--cpus` greater than
1 requires `--seccomp=auto` or `--seccomp=on`: ptrace userspace can drive only
one CPU thread, so the supervisor refuses the request instead of letting the
kernel clamp it after the caller has sized the workload for several CPUs.

`--rootflags=OPTS` passes extra ext4 mount options on the kernel command line,
for example `commit=60,data=writeback`. It is accepted only for an ext4 image;
`--readonly` always keeps `noload` first (replaying the journal would write the
base image) and appends the caller's options after it.

### Persistent sessions

A one-shot `--backend=um` run pays a full kernel boot per command. A historical
measurement on the development phone was 10.1-13.7 s; interactive shells feel
this startup cost on every launch. `neoproot-um session` boots the guest once
and keeps it:

```sh
# boot once; the guest stays up in the background
neoproot-um session start --rootfs=/path/to/rootfs.img \
                          --cow-file=/path/to/rootfs.img.cow

# one command per call: stdout, stderr and the exit status come back
neoproot-um session run --cwd=/work -- make -j4
neoproot-um session run -- /bin/sh -c 'exit 7'   # exits 7

neoproot-um session status
neoproot-um session stop
```

`start` takes the same root options as a one-shot run (`--rootfs`,
`--cow-file`, `--hostfs`, `--seccomp`, `--cpus`,
`--rootflags`); the command after `--` is ignored, because the commands
arrive later through `run`. `run` takes `--cwd=DIR` and
`--timeout=SECONDS`.

Historically measured on the same phone, one vCPU, ext4 root: **15.3 s** to start a session
and **0.54-0.68 s per command** afterwards. The break-even against one boot per
command is about three commands; a fifteen-command batch drops from roughly
178 s to 28 s.

Exit codes follow the shell convention: `124` on timeout, `126` when the working
directory cannot be entered, `127` when the command is not found, and
`128 + signal` when the caller is interrupted. A session stays usable after a
timed-out command.

One session per name: a second `start` exits `125` with `BUSY` instead of
queueing. The daemon ignores `SIGHUP` and `SIGPIPE`, so it outlives the shell
that started it; `stop` shuts the guest down and removes its state directory.
`session` is a front end of `neoproot-um`, not a mode of the one-shot command
line: the same binary decides whether this process becomes the daemon or a
client.

### Binds

Hostfs exposes the selected host directory directly to the guest; it is not a
security isolation boundary. Bind sources already inside that root can be
mapped with `-b host:guest[:ro]`; sources outside it, controlled targets such
as `/proc`, `/sys`, and `/dev`, and unsafe targets are rejected.

Ext4 mode accepts the same `-b host:guest[:ro]` syntax, with host paths as
sources: an ext4 guest has its own root, so there is no "inside the rootfs" to
restrict a source to. The guest init mounts each source -- itself a hostfs
mount, made read-only for `:ro` -- and a directory target must exist, or be
creatable, inside the guest; with `--readonly` the image cannot be modified, so
a target there must already exist. Ext4 mode requires `/um-init` from the
matching UM harness. The supervisor passes the `session-v1` protocol
parameters after mounting the guest's proc filesystem; the init script mounts
the temporary hostfs session at `/run/neoproot` and returns the command status
through that mount.

Binds need an init that knows how to mount them, and that is carried as an
explicit protocol feature rather than assumed:

- The supervisor writes the requested binds to `/run/neoproot/binds`, one
  record per line with tab-separated fields:
  `source<TAB>target<TAB>dir|file<TAB>ro|rw<TAB>name`. `source` is a hostfs
  mount option (a path relative to the kernel's `hostfs=` root), and `name` is
  the file name for a file bind and `-` for a directory bind.
- An init that implements them writes `/run/neoproot/init-features` before it
  runs the command, with `neoproot-init-protocol=2` and `feature=binds`.
- When binds were requested and that declaration is missing, the supervisor
  refuses to report success (`neoproot-um: the guest /um-init does not support
  binds`), and the generated wrapper refuses to run the command at all. A
  guest-side mount failure is reported through
  `/run/neoproot/protocol-error` and printed as `neoproot-um: guest init
  reported: ...`.

On an ext4 root, `-b` therefore requires an init implementing **init protocol
2** with the `binds` feature. An init that predates it -- including a legacy
`um-init` -- makes the run fail with `neoproot-um: the guest /um-init does not
support binds`; the command is not run with its binds silently missing.
[tests/um-init-ext4.sh](tests/um-init-ext4.sh) is the reference implementation
of that init, and [tests/stability-um-backend.sh](tests/stability-um-backend.sh)
installs it into the images it builds. The UM harness's own `um-init` needs the
same two additions before it can be used with `-b` on an ext4 root.

### Network

`--net` gives the guest a real IPv4 network through `umnet` + `passt`: DHCP,
DNS, ICMP and TCP work, and the guest's exit status still comes back through
the session protocol. `umnet` and `passt` are taken from `$PATH`, or from
`NEOPROOT_UM_NET` / `NEOPROOT_UM_PASST`. `--net-addr=` and
`--net-gateway=` override the guest address and gateway (default
`10.0.2.15/24` via `10.0.2.2`). The guest is told a nameserver only when
`--net-dns=<address>` is given with `--net`; by default `umnet` reads the
host's own resolver, and `--net-dns=none` announces none.

`--net` builds the **link**, not the guest's configuration of it: in UML the
guest owns its interfaces, and the DHCP server `passt` runs only answers a
client that asks. So `--net -- /bin/sh` alone comes up with `vec0` down, no
address and no route. Add `--net-auto` to have the guest side configured for
you -- `udhcpc` against the DHCP server first, then a static fallback using
`--net-addr=`/`--net-gateway=` if there is no client or no lease. It never
fails the run: a guest without a working network still starts its shell.
`--net-auto` implies `--net` and works for both root kinds: the script that
configures the guest is generated by the supervisor and run from the guest's
init either way.

```sh
neoproot --backend=um -r /path/to/rootfs --net-auto -- /bin/sh
```

The guest's loopback is brought up for every run, so `127.0.0.1` works without
any extra setup; only the rest of the network depends on `--net`.


IPv6 is available with `--net-ipv6`, which tells `umnet` to start its second,
IPv6-only `passt` helper:

```sh
neoproot --backend=um -r /path/to/rootfs --net --net-ipv6 -- /bin/sh
```

`--net-ipv6-addr=ADDR[/PLEN]` and `--net-ipv6-gw=ADDR` override the guest's
IPv6 address and gateway (default `fd00::2/64` and `fe80::1`); without them
`umnet`'s own defaults are used, so neoproot passes no value it would have to
guess. `--net-ipv6-dns=ADDR` announces an IPv6 resolver, `--net-ipv6-dns=none`
announces none, and by default `umnet` reads the host's resolver. The IPv6
options are a mode of `--net`, not a network of their own: without `--net` the
run fails with `neoproot-um: --net-ipv6 options require --net` rather than
starting a guest that was promised a stack it does not get.

IPv6 is a second helper rather than a dual-stack one, so that a `passt`
without prepatched IPv6 support -- which loses its IPv6 half on Android
because it opens `NETLINK_ROUTE` -- leaves IPv4 working. That helper needs a
UM harness built with the support; with an older one the run continues with
IPv4 only and says so.

### Console, lifetime and exit status

The guest console is attached to the caller's terminal, and terminal resizes
(SIGWINCH) are forwarded to the guest, so a full-screen tool started this way
sees the right window size.

The terminal is put into raw mode for the duration of the run and restored
afterwards. Without that, the guest's own line editor asks for the cursor
position (`ESC [ 6 n`), the answer is echoed back and `^[[r;cR` appears on
screen; typed input is echoed twice; and control characters are interpreted
by the host terminal before the guest sees them. Pipes and redirected files
are left untouched.

The guest command runs under a fresh session (`setsid -c`) for both root kinds,
so the console is its controlling terminal: `/dev/tty` opens, login shells stop
printing `can't access tty; job control turned off`, and Ctrl-C / Ctrl-Z reach
the guest's foreground process.

`--timeout=SECONDS` bounds a run (default 120). The supervisor catches
SIGINT/SIGTERM/SIGHUP/SIGQUIT, signals the UML process group with them, cleans
that group up, and returns a meaningful status:

- the guest's own exit status is returned unchanged;
- a timed-out run returns `124`;
- a forwarded signal returns `128 + signal` (`143` for SIGTERM);
- a guest session/init failure returns `125`, and failure to enter the
  requested working directory returns `126`.

A killed or panicking run no longer leaves a `~/.uml/<umid>` runtime directory
behind: the supervisor removes the directory once the kernel it names is gone.

### Current limits

- Hostfs exposes host paths directly and is not a security isolation boundary.
- Start UML mode from an untraced host process; it cannot be nested inside
  PRoot or another sandbox.
- The default guest kernel profile is uniprocessor. A separate SMP kernel
  (`CONFIG_SMP`) and `--cpus=N` are required for more than one CPU; `--cpus`
  greater than 1 also requires seccomp.
- The guest runs aarch64 userland only: the kernel is built with
  `CONFIG_COMPAT` off, so 32-bit ARM binaries do not run.
- Kernel, stub and `umnet` must come from matching
  [linux-um-arm64](https://github.com/Raymer8639/linux-um-arm64) builds;
  the guest `/um-init` must implement the session-v1/init-protocol-2 contract
  (reference: [`tests/um-init-ext4.sh`](tests/um-init-ext4.sh)).
  `passt-bionic` is the companion built from
  [passt-android](https://github.com/Raymer8639/passt-android).
- Ext4 roots have been exercised at 64 MB, 128 MB and 256 MB; other sizes are untested.

The pre-SMP on-device stability matrix is 18/18 PASS, covering hostfs with
and without `--net`, guest exit status 7 and 125, ext4 with and without
`--net`, ext4 `--readonly`, persistent and temporary COW files, read-write
and read-only binds, refusal of a legacy init, a missing bind target,
`--timeout`, and SIGTERM. See [tests/stability-um-backend.sh](tests/stability-um-backend.sh).

The 2026-10-24 SMP/Docker add-on was verified separately: 2 and 4 CPUs came
up, cgroup2 exposed `cpu io memory pids`, `unshare -p -f` and a USER_NS probe
succeeded, `--rootflags=commit=60,data=writeback` appeared in `/proc/mounts`,
and the `--seccomp=auto`/`--quiet` argv tests passed. The new argv/CLI tests
are in [tests/test-um-supervisor-seccomp-argv.sh](tests/test-um-supervisor-seccomp-argv.sh)
and [tests/test-um-supervisor-optimizations-argv.sh](tests/test-um-supervisor-optimizations-argv.sh).

## Backend selection and the command separator

When `--backend` is omitted, neoproot uses the default PRoot backend;
`--backend=fast` selects that same path explicitly.
`--backend=auto` prints its choice to stderr and decides in two steps.

First, the prerequisites: it selects the UML backend only when a kernel **and**
a stub are configured -- through `--kernel`/`--stub` (forwarded to the UML
supervisor, or given to `neoproot-um` directly) or a non-empty
`NEOPROOT_UM_KERNEL` / `NEOPROOT_UM_STUB` -- **and** a rootfs is given with
`-r`/`--rootfs`. Otherwise it uses the default PRoot path. It never probes
`PATH` or the filesystem for a kernel: the optional backend only switches
itself on when the caller has set it up. This is an invariant, not a
heuristic: a command that needs a kernel cannot make `auto` start one that is
not configured.

The rootfs decides as well, and this part is not a speed preference: PRoot
translates guest paths into host paths, so it needs a directory, while an ext4
image has no host paths and only the UML backend can boot it. When `-r` names
an image (or `--cow-file` is given) `auto` takes the UML backend whatever the
command is, and `--auto-um-commands` cannot override it:

```
neoproot: --backend=auto selected the um backend (the rootfs is a filesystem image, which only the um backend can use)
```

The other backends explain the same thing instead of failing on the image as if
it were a directory (or rejecting `--cow-file` as an unknown option):

```
neoproot: the rootfs is a filesystem image; only the um backend can use it.
neoproot: use --backend=um (or --backend=auto to select it), or pass a directory rootfs.
```

Second, within that limit, the command decides. PRoot stays the default,
because it is the fast path and most work is path translation; UML is chosen
only for a command that needs a real kernel -- a container runtime's control
plane, a mount, a namespace, a block device, a firewall, a packet filter:

```
docker dockerd podman podman-remote nerdctl containerd ctr runc crun
systemd-nspawn machinectl mount umount losetup swapon swapoff
unshare nsenter ip iptables nft bpftool
```

The default set is a list of names, not a guess. To replace it, use
`--auto-um-commands=LIST` (comma-separated basenames) or the equivalent
`NEOPROOT_UM_AUTO_COMMANDS` environment variable; the option wins when both
are given. An empty value means the default set, and `none` means "never
choose a backend by command":

```sh
neoproot --backend=auto --auto-um-commands=none -r /rootfs -- docker
NEOPROOT_UM_AUTO_COMMANDS=mycmd,other neoproot --backend=auto -r /rootfs -- mycmd
```

The command is the basename at the position where the guest command begins,
so `/usr/bin/docker` and `docker` are the same name. Simple wrappers are
looked through -- `env`, `sudo`, `command`, `exec`, `nohup`, `time` and
`stdbuf` -- including their `VAR=value` arguments and the options that take a
separate value, so `env FOO=1 docker` is judged as `docker`.

The boundary is deliberate and worth knowing: `sh -c 'docker run'` is `sh`
and stays on the default backend, because auto reads the argument vector and
does not parse guest shell code. A value packed into a combined short option
of a wrapper (`sudo -Eu root docker`) is skipped as one argument, so that
wrapper is not looked through. Everything else keeps working as before:
`--backend=fast`, `--backend=um` and the default ignore both the list and the
command.

Every outcome is reported, so `auto` is never silent about a downgrade:

```
neoproot: --backend=auto selected the um backend (command 'docker' needs a real kernel)
neoproot: --backend=auto selected the um backend (the rootfs is a filesystem image, which only the um backend can use)
neoproot: --backend=auto selected the default backend
neoproot: --backend=auto would use the um backend for 'docker', but no kernel/stub/rootfs is configured; using the default backend
neoproot: --backend=auto would use the um backend because the rootfs is a filesystem image, but no kernel/stub is configured; using the default backend
```

The `--` separator means the same thing on every backend:

```sh
neoproot -r /path/to/rootfs -- /bin/sh
```

The CLI consumes the separator once and does not forward it, so a backend that
does not know it never sees it, and the same command line can be reused with a
different `--backend` -- which is what `auto` needs. The UML dispatcher
restores the delimiter for the UML supervisor, whose own syntax requires it.
Omitting `--` also works, since the CLI already knows where the guest command
begins.

## Why there is no per-syscall hybrid

It is tempting to ask for a mode that "runs normal syscalls through neoproot and
sends the rest to UML". That cannot work, for a structural reason: the two
backends operate at different levels.

- PRoot is a tracer. The guest process is a host process; `ptrace` (and, for
  selected calls, seccomp USER_NOTIF) stops it at the syscall boundary, and
  neoproot rewrites paths, IDs and results before the host kernel runs the call.
- In UML mode the guest is a real kernel. The guest's syscalls are serviced
  inside the UML kernel and never appear as the same syscall on the host, so
  there is no intercepted host syscall to hand to neoproot or to route
  selectively.

A per-syscall split would therefore need one side to see calls it cannot see, or
a kernel-level interface that does not exist today. The supported granularity is
per invocation, or per process tree: choose a backend when the command starts.
That is exactly what `--backend=auto` does. Making this finer would require
deeper kernel changes and is outside neoproot.

This is not "not implemented yet": the architecture does not admit it, so it
should not be proposed again as a backlog item.

## Performance evidence

Measured on a Termux aarch64 device, Arch Linux ARM container, identical output in every mode. Stat-heavy work is what a container spends its time on, and that is what neoproot removes:

**`du -As /usr` (whole-tree metadata walk, output `4007438` in all modes)**

| Mode | Time | vs plain ptrace |
|------|------|-----------------|
| Plain ptrace path | 33.3 s | — |
| `--seccomp-notify` only | 31.2 s | 1.07x |
| **`--stat-shim` + `--seccomp-notify`** | **14.4 s** | **2.32x** |

Later releases cut the remaining ptrace stops further (`fcntl` is now traced only for the two fd-duplication commands), taking the same run from 15.7 s to 13.1 s, and 11-12 s on the device after deployment.

**Single `stat` call (µs/op, plain / notify / shim)**

| Call | plain | notify | shim |
|------|-------|--------|------|
| absolute path | 288.7 | 96.6 | **8.1** |
| dirfd-relative | 308.5 | 114.4 | **4.4** |
| `AT_FDCWD`-relative | 203.8 | 90.9 | 92.9 |
| raw `syscall(SYS_statx)` | 324.5 | 106.5 | **10.4** |

`AT_FDCWD`-relative names keep the tracer in the loop on purpose: the guest's cwd is virtual, so the shim re-issues them through the `--seccomp-notify` channel instead of guessing. That costs about the same as the plain path (103 vs 111 µs) while staying correct.

Compilation is unaffected (80-file `cc -O0` build: 18.2 / 18.5 / 18.3 s across the three modes); the wins are in process startup, parsing and header I/O.

The older sysbench workload, for reference:

| Load | vs official PRoot |
|------|-------------------|
| Low (primes <= 10000) | On par (within noise) |
| Medium-high (50000) | **Ahead by 2.9%** |
| Extreme (100000) | **Ahead by 7.2%** |

When reporting a result, include the device/SoC, Android and Termux versions, exact command, baseline version, and repeated measurements. Use the [performance report form](https://github.com/Raymer8639/neoproot/issues/new?template=performance_report.yml) so results can be compared.

## Build notes

- Default target: `-march=armv8.2-a+fp16+dotprod+lse+rcpc+simd+crc+crypto` (override with `MARCH=`).
- Portable releases use `-march=armv8-a -mtune=generic`; this relaxes CPU instructions but does not promise libc or kernel compatibility.
- Link options include ThinLTO, section garbage collection, identical-code folding, RELRO/NOW, and stripping.
- The build depends on `libtalloc` (Termux package: `talloc`). `upx` is optional.

## Related repositories

- [linux-um-arm64](https://github.com/Raymer8639/linux-um-arm64) — UML/arm64 kernel, `stub_exe`, `um-init`, `umnet` and the `passt-bionic` companion used by the UM backend. Its `config/smp.config` and `config/docker.config` fragments are the supported way to build the SMP/container kernel profile.
- [passt-android](https://github.com/Raymer8639/passt-android) — the Android/bionic `passt` source used by `umnet`.
- [termux/proot](https://github.com/termux/proot) — upstream PRoot fixes tracked by the fast backend.

## Project lineage

neoproot was renamed from `proot-scicat` / `uproot` and continues to track useful fixes from [termux/proot](https://github.com/termux/proot). The original implementation is [proot-me/proot](https://github.com/proot-me/proot); the direct fork ancestor is [scicat-team/proot-scicat](https://gitee.com/scicat-team/proot-scicat). See [CHANGELOG.md](CHANGELOG.md) for version history and attribution.

## Contributing and support

Maintainers may use AI tools to assist with research, drafting, coding, or review.
AI output is treated as untrusted input: maintainers remain responsible for
reviewing and testing changes before merge. See [CONTRIBUTING.md](CONTRIBUTING.md)
for expectations when submitting AI-assisted work.

- [Report a bug](https://github.com/Raymer8639/neoproot/issues/new?template=bug_report.yml)
- [Request a feature](https://github.com/Raymer8639/neoproot/issues/new?template=feature_request.yml)
- [Ask a usage question](https://github.com/Raymer8639/neoproot/discussions)
- Read [help.md](help.md), [SUPPORT.md](SUPPORT.md), [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md)

## Versioning

Versions are **x.y.z.a**: x for a change that breaks the way the project is used,
y for a large addition, z for a new feature, a for a fix. `v6.1.2.3` is the sixth
series, after one large addition and two features, with three fixes on top.

That is deliberate: the older `v5.x` numbers collided with the upstream PROOT
series and with each other, so "5.17" needed a qualifier to be unambiguous.
Earlier releases used the historical `-scicat` suffix; `v5.7.3` and later dropped it.

## License

GPLv2. The canonical text is in [LICENSE](LICENSE); [COPYING](COPYING) carries the original PRoot/CARE copyright notice from upstream.
