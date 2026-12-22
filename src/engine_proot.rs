//! Proot fallback engine argument construction (pure, unit-tested).
//!
//! Used on stock Android kernels where unprivileged namespaces are
//! blocked (verified live in `doctor`). Proot performs ptrace-based
//! path translation into the rootfs; rustoot supplies the rootfs,
//! device/proc/sys bindings, shared-storage binding, fake-root id and
//! the guest command via `sh -c 'exec "$@"'` so argv is preserved
//! byte-for-byte without quoting hazards.

use anyhow::Result;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bind {
    pub src: PathBuf,
    pub dst: String, // guest absolute path
    pub readonly: bool,
}

/// Parse `src[:dst[:ro|rw]]`. dst defaults to src when src is absolute.
pub fn parse_bind(s: &str) -> Result<Bind> {
    let parts: Vec<&str> = s.split(':').collect();
    let (src_s, dst_s, readonly) = match parts.as_slice() {
        [src] => (*src, *src, false),
        [src, dst] => (*src, *dst, false),
        [src, dst, mode] => {
            let ro = match *mode {
                "ro" | "readonly" => true,
                "rw" | "readwrite" => false,
                other => anyhow::bail!("invalid bind mode '{other}' in '{s}' (expected ro|rw)"),
            };
            (*src, *dst, ro)
        }
        _ => anyhow::bail!("invalid bind '{s}' (expected src[:dst[:ro|rw]])"),
    };
    let src = PathBuf::from(expand_home(src_s));
    if src_s.is_empty() {
        anyhow::bail!("empty bind source in '{s}'");
    }
    let dst = if dst_s.starts_with('/') {
        dst_s.to_string()
    } else {
        format!("/{dst_s}")
    };
    Ok(Bind { src, dst, readonly })
}

fn expand_home(s: &str) -> String {
    if let Some(rest) = s.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return format!("{home}/{rest}");
        }
    }
    if s == "~" {
        if let Ok(home) = std::env::var("HOME") {
            return home;
        }
    }
    s.to_string()
}

/// Default host bindings that make a guest usable on Android:
/// devices, proc, sysfs, shared storage, and the Termux home under
/// /root/host-home. Missing sources are skipped, never fatal.
pub fn default_binds() -> Vec<Bind> {
    let mut v: Vec<Bind> = Vec::new();
    for p in ["/dev", "/proc", "/sys"] {
        if Path::new(p).exists() {
            v.push(Bind {
                src: PathBuf::from(p),
                dst: p.to_string(),
                readonly: p == "/sys",
            });
        }
    }
    for p in ["/sdcard", "/storage/emulated/0"] {
        if Path::new(p).is_dir() {
            v.push(Bind {
                src: PathBuf::from(p),
                dst: p.to_string(),
                readonly: false,
            });
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let home_path = PathBuf::from(&home);
        if home_path.is_dir() {
            v.push(Bind {
                src: home_path,
                dst: "/root/host-home".to_string(),
                readonly: false,
            });
        }
    }
    // Host resolver config over the seeded guest copy when present.
    if let Ok(prefix) = std::env::var("PREFIX") {
        let resolv = Path::new(&prefix).join("etc/resolv.conf");
        if resolv.is_file() {
            v.push(Bind {
                src: resolv,
                dst: "/etc/resolv.conf".to_string(),
                readonly: true,
            });
        }
    }
    v
}

pub struct ProotSpec<'a> {
    pub rootfs: &'a Path,
    pub guest_cwd: &'a str,
    pub guest_shell: &'a str,
    /// "uid:gid" fakedated identity ("0:0" renders as proot -0).
    pub fake_id: &'a str,
    pub argv: &'a [String],
    pub binds: &'a [Bind],
}

/// Build the full proot argv (excluding argv[0] = "proot").
pub fn build_proot_args(spec: &ProotSpec) -> Vec<String> {
    let mut args: Vec<String> = Vec::new();
    args.push("-r".into());
    args.push(spec.rootfs.display().to_string());
    // Fake id so guest tools (apt/dpkg) see the requested identity
    // exactly like namespace mode maps it. Root uses proot's -0 alias.
    if spec.fake_id == "0:0" {
        args.push("-0".into());
    } else {
        args.push("-i".into());
        args.push(spec.fake_id.to_string());
    }
    // Working directory inside the guest.
    args.push("-w".into());
    args.push(spec.guest_cwd.to_string());
    for b in spec.binds {
        if !b.src.exists() {
            continue;
        }
        // proot bind syntax: src[:dst]; identical paths pass src only.
        if b.dst == b.src.display().to_string() {
            args.push("-b".into());
            args.push(b.src.display().to_string());
        } else {
            args.push("-b".into());
            args.push(format!("{}:{}", b.src.display(), b.dst));
        }
    }
    // Guest command.
    if spec.argv.is_empty() {
        // Interactive login shell.
        args.push(spec.guest_shell.to_string());
        args.push("-l".to_string());
    } else if spec.argv.len() == 1 && needs_shell(&spec.argv[0]) {
        args.push("/bin/sh".into());
        args.push("-c".into());
        args.push(spec.argv[0].clone());
    } else {
        // exec "$@" preserves argv exactly; guest /bin/sh does the PATH
        // lookup with the guest PATH we exported.
        args.push("/bin/sh".into());
        args.push("-c".into());
        args.push("exec \"$@\"".into());
        args.push("sh".into());
        for a in spec.argv {
            args.push(a.clone());
        }
    }
    args
}

fn needs_shell(s: &str) -> bool {
    s.contains(' ')
        || s.contains('\t')
        || s.contains('|')
        || s.contains(';')
        || s.contains('>')
        || s.contains('<')
        || s.contains('$')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bind_forms() {
        let b = parse_bind("/sdcard").unwrap();
        assert_eq!(b.src, PathBuf::from("/sdcard"));
        assert_eq!(b.dst, "/sdcard");
        assert!(!b.readonly);
        let b = parse_bind("/data/music:/music:ro").unwrap();
        assert_eq!(b.dst, "/music");
        assert!(b.readonly);
        let b = parse_bind("rel/path:guest").unwrap();
        assert_eq!(b.dst, "/guest");
        assert!(parse_bind("/a:/b:xx").is_err());
        assert!(parse_bind(":").is_err());
    }

    #[test]
    fn proot_args_login_and_exec() {
        let binds = vec![Bind {
            src: PathBuf::from("/dev"),
            dst: "/dev".into(),
            readonly: false,
        }];
        let rootfs = Path::new("/data/rootfs");
        let login = build_proot_args(&ProotSpec {
            rootfs,
            guest_cwd: "/root",
            guest_shell: "/bin/bash",
            fake_id: "0:0",
            argv: &[],
            binds: &binds,
        });
        assert!(login.contains(&"-r".to_string()));
        assert!(login.contains(&"/bin/bash".to_string()));
        assert!(login.contains(&"-l".to_string()));

        let exec = build_proot_args(&ProotSpec {
            rootfs,
            guest_cwd: "/",
            guest_shell: "/bin/bash",
            fake_id: "0:0",
            argv: &["echo".into(), "hi there".into()],
            binds: &binds,
        });
        // argv preserved verbatim after the exec shim.
        let pos = exec.iter().position(|a| a == "exec \"$@\"").unwrap();
        assert_eq!(exec[pos + 2], "echo");
        assert_eq!(exec[pos + 3], "hi there");

        let shellcmd = build_proot_args(&ProotSpec {
            rootfs,
            guest_cwd: "/",
            guest_shell: "/bin/bash",
            fake_id: "0:0",
            argv: &["apt update && apt -y upgrade".into()],
            binds: &binds,
        });
        assert!(shellcmd.contains(&"apt update && apt -y upgrade".to_string()));
    }
}
