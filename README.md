# Rustoot

Rootless Linux environment engine for Android (Termux). Rustoot installs
real distro root filesystems (Debian, Ubuntu, Alpine, Arch Linux ARM, or
any local tarball) and runs programs inside them — using kernel namespaces
where the kernel allows it, and a `proot` fallback supervisor where it
doesn't.

```
rustoot install alpine
rustoot login alpine
rustoot run alpine -- apt update        # (debian/ubuntu guests)
rustoot snapshot create alpine before-upgrade
rustoot snapshot restore alpine before-upgrade --yes
rustoot doctor                           # live capability probe
```

## Hybrid Kernel Model

| Layer | Mechanism | Where it runs |
| :--- | :--- | :--- |
| Isolation (preferred) | `clone()`/`unshare()` user+mount+pid+uts+ipc(+net) namespaces, `pivot_root`, OverlayFS lower/upper/work | Rooted devices, desktop Linux, permissive kernels |
| Isolation (fallback) | `proot` ptrace path translation supervised by tokio (signal forwarding, exact exit codes) | Stock Android (the common case) |
| Path jail | `openat2(RESOLVE_BENEATH)` for all host-side rootfs access; child-process probe + canonicalization emulation on kernels < 5.6 | Everywhere; native on kernel ≥ 5.6 |
| Security | seccomp-bpf profiles (`strict`/`default`/`permissive`/`off`) via `seccompiler`, installed in the guest right before `execve` in namespace mode | Namespace engine (proot mode warns and skips — filtering proot's tracee would break translation) |
| Path index | In-memory `HashMap` index of the rootfs (persisted, fingerprint-validated) for O(1) guest-path resolution | `rustoot path`, command preflight |
| ELF preflight | `goblin` + `memmap2` header inspection before exec (architecture/interpreter) | Both engines |
| Snapshots | Hardlink copies of the writable layer + SHA-256 tree hash (`verify`, parallel hashing) | Both engines |

## Device support (verified live)

Probed on Android 11, kernel 4.19.127, arm64 (`rustoot doctor`):

| Capability | This device | Rooted / permissive kernel |
| :--- | :--- | :--- |
| Architecture images (arm64) | ✅ | ✅ |
| User/mount/pid/net namespaces | ❌ blocked (`EINVAL`/`EPERM`) | ✅ |
| OverlayFS | ⚠️ needs namespaces | ✅ |
| `openat2` | ⚠️ emulated (kernel < 5.6) | ✅ native (≥ 5.6) |
| FUSE passthrough | ❌ needs Android 12+ / kernel ≥ 5.11 / mount privilege (detected + reported only) | detection only |
| seccomp-bpf guest filter | ⚠️ namespace mode only | ✅ |
| **proot fallback (install/run/snapshots)** | ✅ **fully working** | ✅ |

This is standard Android behaviour: stock kernels deny unprivileged user
namespaces to apps (`u:r:untrusted_app_27`). No userspace tool can enable
them without root. Rustoot therefore never fakes isolation — `doctor`
reports exactly what the kernel permits, and `run` selects the engine
that actually works on the current device.

## Commands

- `install <distro> [--from-file <tar>] [--force] [--skip-checksum]` —
  HTTPS download, SHA-256 verification against upstream sums, extracted
  with device-node skipping and setuid stripping, seeded `/etc/resolv.conf`,
  `/etc/hosts`, passwd/group.
- `run <distro> [cmd...]` / `login <distro>` — `--workdir`, `--bind src[:dst[:ro|rw]]`,
  `--env K=V`, `--user`, `--seccomp`, `--no-overlay`, `--netns`.
- `list`, `remove <distro> --yes`, `info [distro]`, `path <distro> <guest-path> [--rebuild]`
- `snapshot create|list|restore|delete|verify [--parallel]`
- `doctor [--json]`, `config show|set <key> <value>`

Data lives in `$PREFIX/var/lib/rustoot` on Termux (override with
`--data-dir` / `RUSTOOT_HOME`): `distros/<name>/{rootfs,upper,work,merged,meta.json,index.json,snapshots/}`.

## Building

CI (`.github/workflows/build.yml`) runs `cargo test` and builds
`aarch64-linux-android` on every push to `main`. Publishing a release is
a single step in the same workflow:

```sh
git tag v0.2.1 && git push origin v0.2.1
```

That attaches `rustoot-aarch64-linux-android` (~4 MB, stripped) to a
GitHub Release. Local build (slow on-device, ~13 min release profile):

```sh
pkg install rust            # Termux
cargo build --release       # binary: target/release/rustoot
```

## Honest limitations

- The `< 1 MB` binary target in early concept drafts is not achievable
  with clap + TLS + xz + tokio; the release binary is ~4 MB stripped
  (< 5 MB budget met). It links Bionic on Android.
- `openat2` confines *rustoot's own* file access; it cannot by itself
  virtualize absolute paths for arbitrary guest binaries (that is what
  namespaces/proot do). The HashMap index accelerates rustoot's
  resolution, not guest syscalls (the kernel dentry cache already
  serves those).
- FUSE passthrough and network-namespace bridging require privileges
  stock Android denies; both are detected and reported, never faked.
- Guest `gcc`/`node`/`python3` run at proot speed on stock Android
  (~50–60% of native); near-native speed applies to the namespace
  engine on permissive kernels.

## License

MIT
