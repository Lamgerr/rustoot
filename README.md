# Rustoot

[![CI](https://github.com/Lamgerr/rustoot/actions/workflows/build.yml/badge.svg)](https://github.com/Lamgerr/rustoot/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/Lamgerr/rustoot)](https://github.com/Lamgerr/rustoot/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Platform](https://img.shields.io/badge/platform-Android%20%7C%20Linux-blue)

**The rootless Linux environment engine for Android that replaces proot.**
Rustoot installs real distro root filesystems (Debian, Ubuntu, Alpine,
Arch Linux ARM — or any local tarball) and runs programs inside them
**without per-syscall ptrace path translation and without invoking `proot`**.

```sh
rustoot install alpine
rustoot login alpine
rustoot run debian -- apt update
rustoot snapshot create debian before-upgrade
rustoot snapshot restore debian before-upgrade --yes
rustoot doctor
```

> 📚 **Deep dive:** [`v0.5.1.md`](v0.5.1.md) and
> [`v0.3.1.md`](v0.3.1.md) document the design, benchmarks, and
> limitations. [`CONCEPT.md`](CONCEPT.md) is the original
> concept; [`APOLOGY.txt`](APOLOGY.txt) records why an earlier
> proot-based design was rejected.

---

## Table of Contents

- [Why Rustoot](#why-rustoot)
- [Quick Start](#quick-start)
- [How It Works](#how-it-works)
- [Commands](#commands)
- [Performance](#performance-measured-on-device)
- [Compatibility](#compatibility)
- [Configuration](#configuration)
- [Limitations](#limitations)
- [Building](#building)
- [License](#license)

---

## Why Rustoot

`proot` rewrites every guest syscall with `ptrace` — correct, but every
`open()` pays a stop-and-go round trip through userspace. Modern kernels
offer better tools (namespaces, `openat2`, seccomp user-notification),
but **stock Android blocks all of them for apps**. Rustoot's design
starts from that measured reality (probed live, see `rustoot doctor`):

| Kernel mechanism | Stock Android 11 / kernel 4.19 | Consequence |
| :--- | :--- | :--- |
| `unshare` (user/mount/pid/net ns) | ❌ `EINVAL`/`EPERM` | No namespace isolation for apps |
| `openat2(RESOLVE_BENEATH)` | ❌ trapped by Android seccomp (SIGSYS) | Emulated containment instead |
| seccomp user-notification | ❌ `EINVAL` (needs kernel ≥ 5.0) | No kernel-mediated path rewriting |
| FUSE passthrough | ❌ needs Android 12+ / kernel ≥ 5.11 / privileges | Detected, not used |

So the default fast path is **guest `ld.so` + `LD_PRELOAD` shim**:
guest binaries run as ordinary userspace processes (the guest's own
`ld.so` loads the guest libc), and path translation happens inside
guest libc calls — no per-syscall kernel trapping. The custom ELF
loader is opt-in (`RUSTOOT_LOADER=native`) and still experimental.
A selective seccomp-TRACE prototype (`RUSTOOT_LOADER=trace`) covers
static/raw binaries that bypass the shim. Where namespaces *are*
available (rooted devices, desktop Linux), rustoot switches to a full
namespace + OverlayFS engine automatically.

## Quick Start

Download the release pair (binary + shim must stay together):

```sh
gh release download v0.5.7 -p 'rustoot-aarch64-linux-android' -p 'rustoot_shim-aarch64.so'
chmod +x rustoot-aarch64-linux-android
./rustoot-aarch64-linux-android --version

# Make `rustoot` available globally (Termux: $PREFIX/bin, else ~/.local/bin)
./rustoot-aarch64-linux-android setup
rustoot --version
```

Install and run a distro:

```sh
rustoot install alpine
rustoot login alpine
rustoot run alpine -- /bin/sh -c 'cat /etc/os-release'
rustoot run debian -- /bin/bash -c 'dpkg --print-architecture'
rustoot run debian -- apt update
```

> The loader finds `librustoot_shim.so` next to the binary (the release
> asset `rustoot_shim-aarch64.so` also works), in
> `$PREFIX/lib/rustoot/`, or via `RUSTOOT_SHIM=/path/to/lib.so`.

## How It Works

```
┌─────────────────────────────────────────────────────────────────┐
│ rustoot (manager)                                               │
│  install ──► download + verify ──► extract ──► seed ──► index  │
│  run ──────► engine selection (doctor probes)                  │
│      ├─► NAMESPACE ENGINE   unshare + pivot_root + OverlayFS   │
│      │                      + seccomp-bpf (permissive kernels) │
│      └─► INTERP + SHIM     default; guest ld.so + LD_PRELOAD   │
│              │                                                 │
│              ▼ exec guest interpreter                          │
│         guest ld.so ──► guest libc ──► librustoot_shim.so      │
│              (LD_PRELOAD: open/stat/execve/... rewritten       │
│               to host paths, raw syscalls, fake uid/gid)       │
│                                                                │
│          TRACE (opt-in)     seccomp RET_TRACE on path/exec     │
│              │              syscalls only; static/raw coverage │
│              ▼                                                 │
│         guest program ──► supervisor PTRACE_CONT               │
│                           (path args rewritten in tracee)       │
└─────────────────────────────────────────────────────────────────┘
        ▲ supervisor process (interp + trace engines):
          interp: ptrace used ONLY to skip 4 Android-trapped startup
          syscalls. trace: one stop per selected path syscall.
```

**Loader engine, step by step:**

1. Resolve the guest program (guest `PATH` search inside the rootfs jail).
2. Parse its ELF with `goblin`: interpreter, `DT_NEEDED`, `RUNPATH`.
3. Resolve every needed library inside the rootfs *before* exec —
   a missing library is a clear error, not a loader crash.
4. Exec the guest's own interpreter with host paths:
   `LD_LIBRARY_PATH=<host lib dirs>`, `LD_PRELOAD=<shim>`,
   `RUSTOOT_ROOTFS=<host rootfs>`. An **argv0 symlink**
   (`.argv0/<name> → binary`) preserves multicall dispatch (busybox).
5. Guest libc calls flow through the shim: absolute paths are
   rewritten to `<rootfs>/<guest path>`, relative paths resolve
   against a tracked logical guest cwd, symlinks are followed
   *inside* the rootfs, `execve` of guest programs/scripts is
   re-routed through their guest interpreters, and uid/gid are faked
   statefully (so e.g. apt's `_apt` sandbox checks pass).

**Android trap emulation:** Android's seccomp policy *traps*
(SIGSYS) `set_robust_list`, `rseq`, `clone3` and `openat2` — syscalls
glibc makes at startup that Bionic doesn't. glibc dies on them
(even a plain `ld.so` launch) unless someone intervenes. The
supervisor does, minimally: `set_robust_list` is swapped to `getpid`
(harmless success flow), the other three get `-ENOSYS` or a
`clone3→clone` register translation so glibc falls back gracefully.
In the default interp engine this is the only ptrace use — a handful of stops per process,
zero per-file-operation cost. Musl guests never trigger it.

**Supporting layers:** `openat2(RESOLVE_BENEATH)` jail for host-side
rootfs access (probed in a child — calling it in-process would be
SIGSYS-killed on Android; emulated containment below kernel 5.6),
seccomp-bpf profiles via `seccompiler`, an O(1) HashMap path index,
snapshot tree hashing with `memmap2`, and `doctor` live probes.

## Commands

| Command | Description |
| :--- | :--- |
| `install <distro> [--from-file <tar>] [--force] [--skip-checksum]` | Download, verify, extract, seed a distro |
| `run <distro> [cmd...]` / `login <distro>` | Run a command or login shell (`--workdir`, `--bind`, `--env`, `--user`, `--seccomp`, `--no-overlay`, `--netns`) |
| `list` / `remove <distro> --yes` | Inventory management |
| `snapshot create\|list\|restore\|delete\|verify [--parallel]` | Writable-layer snapshots with integrity hashes |
| `path <distro> <guest-path> [--rebuild]` | O(1) guest→host resolution via the index |
| `info [distro]` | Host + distro details |
| `doctor [--json]` | Live capability probes (namespaces, openat2, seccomp, user-notif, shim) |
| `config show\|set <key> <value>` | `seccomp_profile`, `keep_cache`, `force_loader`, `force_namespace`, `default_binds` |

**Install sources:** Alpine / Ubuntu / Arch Linux ARM tarballs over
HTTPS with SHA-256 verification; Debian trixie via anonymous OCI
registry pull (digest-verified layers — the same debuerreotype source
proot-distro uses); or `--from-file` for any local `.tar.gz`/`.tar.xz`.

## Performance (measured on-device)

Android 11 · kernel 4.19 · arm64 · Pico-style microbenchmarks vs bare
`proot` 5.1 on the same Alpine rootfs (warm caches, single runs of the
loop; see [`v0.3.1.md`](v0.3.1.md) for methodology and caveats):

| Workload | Rustoot loader | proot | Verdict |
| :--- | :--- | :--- | :--- |
| Process startup (`true` ×20) | 765 ms (38 ms/run) | 959 ms (48 ms/run) | **~20% faster** |
| Directory walk (`find /usr/lib`, ×5) | 218 ms | 276 ms | **~21% faster** |
| Append-write loop (300×`echo >>`, ×3) | 299 ms | 182 ms | ~1.6× slower ⚠️ |

The write-loop loss is real and understood: every shim `open()`
resolves the symlink chain with a `readlinkat` syscall plus string
work. Path-heavy namespaces that avoid per-file opens still win.
No other performance numbers are claimed without measurements.

## Compatibility

| Capability | Stock Android 4.19 | Rooted / permissive kernel |
| :--- | :--- | :--- |
| Userspace loader (dynamic guests) | ✅ primary engine | ✅ |
| Namespace + OverlayFS engine | ❌ blocked | ✅ |
| `openat2` jail | ⚠️ emulated | ✅ native (≥5.6) |
| seccomp user-notification | ❌ `EINVAL` | probe-dependent |
| FUSE passthrough | ❌ detected only | detection only |
| seccomp-bpf guest filter | ✅ pre-exec (best-effort; `strict` fail-closed) | ✅ |

## Configuration

Data directory (Termux default `$PREFIX/var/lib/rustoot`, override
with `--data-dir` / `RUSTOOT_HOME`):

```
distros/<name>/
├── rootfs/        # distro files (lower layer / loader root)
├── upper/ work/ merged/   # overlay layers (namespace engine)
├── snapshots/<name>/data/ # hardlink snapshot copies + meta.json
├── meta.json      # distro metadata
├── index.json     # O(1) path index
└── .argv0/        # argv0 symlinks for multicall binaries
cache/             # downloaded tarballs / OCI layers
config.toml        # seccomp_profile, force_loader, ...
```

Key environment variables: `RUSTOOT_HOME`, `RUSTOOT_CONFIG`,
`RUSTOOT_SHIM`, `RUSTOOT_FORCE_NS` / `RUSTOOT_FORCE_LOADER`,
`RUSTOOT_SHIM_DEBUG=1` (shim tracing), `RUSTOOT_TRACE_DEBUG=1`
(supervisor tracing), and `RUSTOOT_LOADER=interp|native|trace`
(default: `interp`; `native` is experimental; `trace` is the
static/raw-binary prototype).

## Limitations

- **apt-family binaries abort (exit 134)** on glibc guests under the
  loader on stock Android — silent abort after startup, root cause
  isolated to shim-adjacent code but not yet fixed. `bash`, `dpkg`,
  and coreutils work. Detailed status in [`v0.3.1.md`](v0.3.1.md).
- **Static binaries and raw-syscall programs** (Go-style direct
  `svc`) bypass the shim. `RUSTOOT_LOADER=trace` is the prototype for
  them: it translates a selected syscall set with `PTRACE_CONT` +
  `SECCOMP_RET_TRACE`. Current gaps: `getcwd` results still show host
  paths, and the prototype scratch page is a reserved page below the
  tracee stack (mmap injection is present as an experiment but falls
  back).
- **Native ELF loader** (`RUSTOOT_LOADER=native`) remains experimental:
  the default path is guest `ld.so` + shim. Do not set `native` on a
  production Termux setup yet.
- **`execl*` family** is not interposed (stable Rust limitation);
  `execve`/`execv`/`execvp` are.
- **`/proc`, `/dev`, `/sys`** pass through to the host; shared
  storage (`/sdcard`) is visible at the same path.
- Guest files are owned by your **host uid** on disk; uid/gid are
  faked faithfully inside the guest (stateful, including
  `getpwuid`/`getpwnam` against the guest `/etc/passwd`).
- `set_robust_list` is emulated, so kernel robust-futex wakeup on
  thread death is degraded for glibc guests (functionally silent).

## Benchmarks

`rustoot bench` runs `true`, `sh -c true`, `find /usr`, `grep -R`, and
`tar tf` under `interp`, `native`, and `trace`, records p50/p95/min,
peak RSS, exit code, and ptrace stop counts, and optionally compares an
external PRoot prefix (`--baseline-cmd 'proot-distro login debian --'`).
PRoot is only a benchmark comparator; rustoot has **no runtime proot
dependency**.

```sh
RUSTOOT_HOME=$HOME/.rustoot ./scripts/bench.sh \
  "$HOME/.rustoot/distros/debian/rootfs" bench.json 30
jq '.records[] | {workload,mode,p50_ms,peak_rss_kb,exit_code,stops}' bench.json
```

A local x86_64 Debian trixie run (30 reps) measured roughly 3.7 ms p50
for `true` in `interp` mode with **1 stop**, versus native's 20 ms /
2 stops. The trace engine is a prototype and is much slower on
recursive `find`/`grep`; the benchmark publishes that result instead of
hiding it. No PRoot comparison was measured in this environment (no
proot binary was installed); the harness supports one when available.

## Building

CI (`.github/workflows/build.yml`) runs the workspace tests and a
native **aarch64 Linux** integration job (mini rootfs fixture:
`/bin/true`, `/bin/sh`, `/bin/echo`, `find`, `head`), plus the
`aarch64-linux-android` release build (binary + shim) on every push to
`main`. Publishing a release is a step in the same workflow:

```sh
git tag v0.5.7 && git push origin v0.5.7
# attaches rustoot-aarch64-linux-android + rustoot_shim-aarch64.so
```

Local build (slow on-device, ~13 min release profile):

```sh
pkg install rust   # Termux
cargo build --release --workspace
# binary: target/release/rustoot · shim: target/release/librustoot_shim.so
```

## License

MIT — see `LICENSE` (project root) and crate manifests.
