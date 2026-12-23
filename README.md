# Rustoot

Rootless Linux environment engine for Android (Termux) — the alternative
to proot. Rustoot installs distro root filesystems (Debian (OCI registry pull, digest-verified), Ubuntu,
Alpine, Arch Linux ARM, or any local tarball) and runs programs inside
them **without proot** (no ptrace path translation).

```
rustoot install alpine
rustoot login alpine
rustoot run debian -- apt update
rustoot snapshot create debian before-upgrade
rustoot snapshot restore debian before-upgrade --yes
rustoot doctor
```

See `APOLOGY.txt` for why the previous proot-based fallback was a
failure, and `CONCEPT.md` for the design history.

## Engines (no proot anywhere)

| Engine | Mechanism | When |
| :--- | :--- | :--- |
| **Namespace** | `clone()`/`unshare()` user+mount+pid+uts+ipc(+net), `pivot_root`, OverlayFS, seccomp-bpf | Rooted devices, desktop Linux, permissive kernels |
| **Userspace loader** (default on stock Android) | goblin ELF analysis + DT_NEEDED resolution, guest interpreter exec, `LD_PRELOAD=librustoot_shim.so` path translation in guest libc (raw-syscall based), faked uid/gid | Stock Android (kernel 4.19+): ordinary userspace process, no namespaces required. `ptrace` is used only by the supervisor to skip the 4 syscalls Android's filter traps at glibc startup (`set_robust_list`, `rseq`, `clone3`, `openat2`) — never for path translation |

The loader resolves every needed library inside the rootfs *before*
spawn (missing library = clear error listing what was searched), then
execs the guest's own interpreter with host paths and a prepared
`LD_LIBRARY_PATH`. Guest libc calls (`open`, `stat`, `execve`, …) pass
through the Rust shim, which rewrites guest-absolute paths to
host paths under the rootfs, tracks a logical guest cwd, handles
shebang/`/usr/bin/env` scripts, and fakes the guest uid/gid. The
seccomp profile is installed in the guest child via `pre_exec`
(fail-closed for `strict`).

Supporting layers: `openat2(RESOLVE_BENEATH)` jail for host-side rootfs
access (native on kernel ≥5.6, containment emulated below; probed in a
child because Android traps unknown syscalls), O(1) HashMap path index,
goblin ELF preflight, snapshot tree hashing (mmap'd, parallel verify).

## Device support (probed live: Android 11, kernel 4.19, arm64)

| Capability | Stock Android 4.19 | Rooted / permissive kernel |
| :--- | :--- | :--- |
| Userspace loader (dynamic guests) | ✅ primary engine | ✅ |
| User/mount/pid namespaces | ❌ blocked (`EINVAL`/`EPERM`) | ✅ namespace engine |
| OverlayFS | ⚠️ needs namespaces (snapshots copy the writable layer instead) | ✅ |
| `openat2(RESOLVE_BENEATH)` | ⚠️ trapped by Android seccomp → emulated containment | ✅ native (≥5.6) |
| seccomp user-notification | ❌ `EINVAL` on 4.19 (needs ≥5.0; probed by `doctor`) | probe-dependent |
| FUSE passthrough | ❌ needs Android 12+ / kernel ≥5.11 / mount privilege (detected only) | detection only |
| seccomp-bpf guest filter | ✅ installed pre-exec in loader children (best-effort; `strict` fail-closed) | ✅ |

Run `rustoot doctor` for the live table on your device.

## Loader limitations (honest)

- **Static binaries** have no libc to interpose: they exec from the
  rootfs but their absolute opens see the host filesystem.
- **Raw-syscall programs** (Go-style direct `svc`, some Rust static
  binaries) bypass the shim the same way.
- **`execl*` family** is not interposed (Rust cannot define variadic
  functions on stable); `execve`/`execv`/`execvp` are.
- **`/proc`, `/dev`, `/sys`** pass through to the host (same view
  inside and out); `/sdcard` guests see shared storage.
- Guest files are owned by your host uid on disk; the shim fakes
  uid/gid/`getpwuid` guest-side (like `fakechroot`).
- The guest ld.so's own loading bypasses preloads by design — that is
  why rustoot resolves `DT_NEEDED` ahead of time via `LD_LIBRARY_PATH`.
- Android's seccomp policy traps `set_robust_list`/`rseq`/`clone3`/
  `openat2` with SIGSYS; glibc dies on them at startup (musl doesn't
  call them). The loader supervisor ptrace-skips exactly those four
  (fabricated return / `-ENOSYS` fallback) and nothing else.

## Commands

- `install <distro> [--from-file <tar>] [--force] [--skip-checksum]`
- `run <distro> [cmd...]` / `login <distro>` — `--workdir`, `--bind src[:dst[:ro|rw]]`, `--env K=V`, `--user`, `--seccomp`, `--no-overlay`, `--netns`
- `list`, `remove <distro> --yes`, `info [distro]`, `path <distro> <guest-path> [--rebuild]`
- `snapshot create|list|restore|delete|verify [--parallel]`
- `doctor [--json]`, `config show|set <key> <value>`

Data lives in `$PREFIX/var/lib/rustoot` on Termux (override with
`--data-dir` / `RUSTOOT_HOME`). The loader needs `librustoot_shim.so`
next to the `rustoot` binary (release pair) or in
`$PREFIX/lib/rustoot/`.

## Building / releases

CI (`.github/workflows/build.yml`) runs `cargo test` and builds
`aarch64-linux-android` (binary + `librustoot_shim.so`) on every push
to `main`. Publishing is a step in the same workflow:

```sh
git tag v0.3.0 && git push origin v0.3.0
```

That attaches `rustoot-aarch64-linux-android` and
`rustoot_shim-aarch64.so` to a GitHub Release. Keep the pair together:

```sh
gh release download v0.3.0 -p 'rustoot-*' -p 'rustoot_shim-*'
chmod +x rustoot-aarch64-linux-android
# keep the pair in the same directory (the loader finds
# librustoot_shim.so / rustoot_shim-aarch64.so next to the binary,
# or set RUSTOOT_SHIM=/path/to/librustoot_shim.so)
```

## License

MIT
