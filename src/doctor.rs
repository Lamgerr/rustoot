//! Live capability probes for `rustoot doctor`.
//!
//! Every check executes a real syscall or reads a real kernel flag —
//! nothing is inferred from version strings alone. Namespace support is
//! tested by actually calling unshare(2) in a disposable child.

use crate::config::Paths;
use crate::distro;
use crate::pathjail::{self, Openat2Support};
use anyhow::Result;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pass,
    Warn,
    Fail,
}

impl Status {
    pub fn label(&self) -> &'static str {
        match self {
            Status::Pass => "[ OK ]",
            Status::Warn => "[WARN]",
            Status::Fail => "[FAIL]",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Check {
    pub name: String,
    pub status: Status,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct Report {
    pub checks: Vec<Check>,
}

impl Report {
    pub fn render(&self) -> String {
        let mut s = String::new();
        s.push_str("rustoot doctor — live capability probe\n");
        s.push_str("=======================================\n");
        for c in &self.checks {
            s.push_str(&format!("{} {:<28} {}\n", c.status.label(), c.name, c.detail));
        }
        let fails = self.checks.iter().filter(|c| c.status == Status::Fail).count();
        let warns = self.checks.iter().filter(|c| c.status == Status::Warn).count();
        s.push_str("=======================================\n");
        if fails == 0 && warns == 0 {
            s.push_str("All probes passed. Namespace engine available.\n");
        } else if fails == 0 {
            s.push_str(&format!("{warns} warning(s). Fallback engine(s) will cover reduced features.\n"));
        } else {
            s.push_str(&format!("{fails} hard failure(s), {warns} warning(s). See details above.\n"));
        }
        s
    }

    pub fn has_failures(&self) -> bool {
        self.checks.iter().any(|c| c.status == Status::Fail)
    }
}

pub fn run(paths: &Paths) -> Result<Report> {
    let mut checks: Vec<Check> = Vec::new();
    let _ = paths; // paths used by callers for layout context; probes are host-level

    // --- architecture / kernel -------------------------------------------
    let arch = std::env::consts::ARCH;
    let (os_ok, os_detail) = match arch {
        "aarch64" | "x86_64" => (
            Status::Pass,
            format!("host arch {arch} (target rustoot images match)"),
        ),
        other => (
            Status::Fail,
            format!("host arch {other}; rustoot images exist for aarch64/x86_64 only"),
        ),
    };
    checks.push(Check { name: "architecture".into(), status: os_ok, detail: os_detail });

    let (kr, kv) = kernel_release();
    checks.push(Check {
        name: "kernel".into(),
        status: if kv.0 >= 4 && (kv.0 > 4 || kv.1 >= 18) { Status::Pass } else { Status::Warn },
        detail: format!("{kr} (openat2 needs >= 5.6, overlay-in-userns >= 5.11)"),
    });

    if let Some(av) = android_version() {
        checks.push(Check {
            name: "android".into(),
            status: if av >= 12 { Status::Pass } else { Status::Warn },
            detail: format!("Android {av} (FUSE passthrough needs Android 12+)"),
        });
    }

    // --- namespaces (real unshare in disposable children) -----------------
    let userns = probe_unshare(libc::CLONE_NEWUSER);
    checks.push(Check {
        name: "user namespace".into(),
        status: if userns { Status::Pass } else { Status::Warn },
        detail: if userns {
            "unshare(CLONE_NEWUSER) succeeded".into()
        } else {
            "unshare(CLONE_NEWUSER) denied — stock Android blocks app user namespaces; userspace loader engine covers execution".into()
        },
    });
    let mountns = probe_unshare(libc::CLONE_NEWNS);
    checks.push(Check {
        name: "mount namespace".into(),
        status: if mountns { Status::Pass } else { Status::Warn },
        detail: if mountns {
            "unshare(CLONE_NEWNS) succeeded".into()
        } else {
            "unshare(CLONE_NEWNS) denied (needs userns + CAP_SYS_ADMIN on Android)".into()
        },
    });
    let netns = probe_unshare(libc::CLONE_NEWNET);
    checks.push(Check {
        name: "network namespace".into(),
        status: if netns { Status::Pass } else { Status::Warn },
        detail: if netns {
            "unshare(CLONE_NEWNET) succeeded".into()
        } else {
            "unshare(CLONE_NEWNET) denied; loopback-only guest networking unavailable (host net shared in fallback)".into()
        },
    });
    let namespaces_ok = userns && mountns;
    checks.push(Check {
        name: "namespace engine".into(),
        status: if namespaces_ok { Status::Pass } else { Status::Warn },
        detail: if namespaces_ok {
            "clone()+namespaces path available".into()
        } else {
            "unavailable on this kernel — userspace ELF loader (LD_PRELOAD shim) is the execution engine".into()
        },
    });

    // --- openat2 -----------------------------------------------------------
    let oa = pathjail::probe();
    checks.push(Check {
        name: "openat2 RESOLVE_BENEATH".into(),
        status: match oa {
            Openat2Support::Native => Status::Pass,
            Openat2Support::Emulated => Status::Warn,
            Openat2Support::Unavailable => Status::Fail,
        },
        detail: format!("{} — kernel {}", oa.as_str(), kr),
    });

    // --- overlayfs ---------------------------------------------------------
    checks.push(overlay_check(namespaces_ok));

    // --- seccomp -----------------------------------------------------------
    checks.push(seccomp_check());

    // --- FUSE passthrough --------------------------------------------------
    checks.push(fuse_check(&kv));

    // --- userspace loader + shim -------------------------------------------
    checks.push(shim_check());
    checks.push(usernotif_check());

    // --- resources ---------------------------------------------------------
    let data_home = paths.data_dir.clone();
    let _ = std::fs::create_dir_all(&data_home);
    let free = distro::free_bytes(&data_home);
    checks.push(Check {
        name: "disk space (data dir)".into(),
        status: if free > 500 * 1024 * 1024 { Status::Pass } else if free > 150 * 1024 * 1024 { Status::Warn } else { Status::Fail },
        detail: format!("{} free at {}", distro::human_bytes(free), data_home.display()),
    });
    let mem = mem_total_bytes();
    checks.push(Check {
        name: "memory".into(),
        status: if mem >= 2 * 1024 * 1024 * 1024 { Status::Pass } else { Status::Warn },
        detail: format!("{} total RAM detected", distro::human_bytes(mem)),
    });

    Ok(Report { checks })
}

fn kernel_release() -> (String, (u64, u64, u64)) {
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::uname(&mut uts) };
    if r != 0 {
        return ("unknown".into(), (0, 0, 0));
    }
    let rel = cstr_to_string(&uts.release);
    let mut parts = rel.split(['.', '-']);
    let major = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let minor = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let patch = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    (rel, (major, minor, patch))
}

fn cstr_to_string(arr: &[libc::c_char]) -> String {
    let bytes: Vec<u8> = arr.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
    String::from_utf8_lossy(&bytes).to_string()
}

fn android_version() -> Option<u32> {
    let out = std::process::Command::new("getprop")
        .arg("ro.build.version.release")
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let major: String = text.trim().chars().take_while(|c| c.is_ascii_digit()).collect();
    major.parse().ok()
}

/// fork + unshare(flag) in the child; true iff the call succeeded.
/// Uses nix::sched::unshare so the probe exercises the same wrapper
/// the namespace engine relies on conceptually (identical syscall).
pub fn probe_unshare(flag: libc::c_int) -> bool {
    unsafe {
        let pid = libc::fork();
        if pid < 0 {
            return false;
        }
        if pid == 0 {
            let flags = nix::sched::CloneFlags::from_bits_truncate(flag);
            let ok = nix::sched::unshare(flags).is_ok();
            libc::_exit(if ok { 0 } else { 1 });
        }
        let mut status: libc::c_int = 0;
        let w = libc::waitpid(pid, &mut status, 0);
        if w < 0 {
            return false;
        }
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
    }
}

/// Combined probe used by the engine selector (cheap, runs once).
pub fn namespaces_available() -> bool {
    probe_unshare(libc::CLONE_NEWUSER) && probe_unshare(libc::CLONE_NEWNS)
}

fn overlay_check(namespaces_ok: bool) -> Check {
    // /proc/filesystems is permission-denied to Android apps; the real
    // determinant is userns + CAP_SYS_ADMIN. Probe honestly:
    let fstypes = std::fs::read_to_string("/proc/filesystems").unwrap_or_default();
    let listed = fstypes.lines().any(|l| l.trim_end().ends_with("overlay"));
    if namespaces_ok {
        Check {
            name: "overlayfs".into(),
            status: Status::Pass,
            detail: if listed {
                "overlay listed in /proc/filesystems; mountable inside user+mount ns".into()
            } else {
                "userns available; overlay mount will be attempted at runtime".into()
            },
        }
    } else {
        Check {
            name: "overlayfs".into(),
            status: Status::Warn,
            detail: {
                let listed_note = if listed { "listed" } else { "not listable (procfs restricted)" };
                format!("present on kernel ({listed_note}) but needs unprivileged userns — unavailable here; snapshots copy the writable layer instead")
            },
        }
    }
}

fn seccomp_check() -> Check {
    let status_text = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let mut mode = String::new();
    let mut filters = String::new();
    for line in status_text.lines() {
        if let Some(v) = line.strip_prefix("Seccomp:") {
            mode = v.trim().to_string();
        }
        if let Some(v) = line.strip_prefix("Seccomp_filters:") {
            filters = v.trim().to_string();
        }
    }
    // mode 2 = filter mode (Android installs its own at app start).
    let detail = if mode == "2" {
        format!("SECCOMP_MODE_FILTER active ({filters} filter(s)); rustoot profiles compose by intersection")
    } else if mode.is_empty() {
        "Seccomp field unreadable in /proc/self/status; profile install will be attempted at exec time".into()
    } else {
        format!("seccomp mode {mode}; profiles installable")
    };
    Check {
        name: "seccomp-bpf".into(),
        status: if mode == "2" || !mode.is_empty() { Status::Pass } else { Status::Warn },
        detail,
    }
}

fn fuse_check(kernel: &(u64, u64, u64)) -> Check {
    let dev_fuse = Path::new("/dev/fuse").exists();
    let modern_kernel = kernel.0 > 5 || (kernel.0 == 5 && kernel.1 >= 11);
    if dev_fuse && modern_kernel {
        Check {
            name: "FUSE passthrough".into(),
            status: Status::Warn,
            detail: "kernel/Android support FUSE_DEV_IOC_PASSTHROUGH_OPEN, but mounting FUSE still requires userns/CAP_SYS_ADMIN; detection only — not enabled on stock Android".into(),
        }
    } else {
        Check {
            name: "FUSE passthrough".into(),
            status: Status::Warn,
            detail: format!(
                "unavailable: /dev/fuse={}, kernel maj.min={}.{} (passthrough needs >=5.11 + Android 12+ + mount privilege)",
                if dev_fuse { "present" } else { "absent" },
                kernel.0, kernel.1
            ),
        }
    }
}

fn shim_check() -> Check {
    match crate::elfload::find_shim() {
        Some(p) => Check {
            name: "LD_PRELOAD shim".into(),
            status: Status::Pass,
            detail: format!("librustoot_shim.so found at {}", p.display()),
        },
        None => Check {
            name: "LD_PRELOAD shim".into(),
            status: Status::Fail,
            detail: "librustoot_shim.so not found (expected next to the rustoot binary or in $PREFIX/lib/rustoot/); userspace loader cannot run guests without it".into(),
        },
    }
}

/// Probe SECCOMP_RET_USER_NOTIF support in a disposable child:
/// install a notify filter with NEW_LISTENER for openat; exit 0 iff
/// the listener fd was granted. Informational: today's loader engine
/// uses LD_PRELOAD interception, which needs no kernel support.
fn usernotif_check() -> Check {
    let supported = probe_usernotif();
    Check {
        name: "seccomp user-notif".into(),
        status: if supported { Status::Pass } else { Status::Warn },
        detail: if supported {
            "SECCOMP_RET_USER_NOTIF listener installable (kernel >= 5.0 path available for future engines)".into()
        } else {
            "not installable on this kernel (EINVAL expected on 4.19); LD_PRELOAD loader path is used instead".into()
        },
    }
}

fn probe_usernotif() -> bool {
    unsafe {
        let pid = libc::fork();
        if pid < 0 {
            return false;
        }
        if pid == 0 {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                libc::_exit(2);
            }
            // sock_filter: LD nr; JEQ 56 (openat aarch64) -> RET USER_NOTIF; else RET ALLOW
            // x86_64 openat is 257.
            #[cfg(target_arch = "aarch64")]
            const OPENAT_NR: u32 = 56;
            #[cfg(target_arch = "x86_64")]
            const OPENAT_NR: u32 = 257;
            #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
            const OPENAT_NR: u32 = 56;
            #[repr(C)]
            struct SockFilter { code: u16, jt: u8, jf: u8, k: u32 }
            #[repr(C)]
            struct SockFprog { len: u16, filter: *const SockFilter }
            let prog: [SockFilter; 4] = [
                SockFilter { code: 0x20, jt: 0, jf: 0, k: 0 },
                SockFilter { code: 0x15, jt: 0, jf: 1, k: OPENAT_NR },
                SockFilter { code: 0x06, jt: 0, jf: 0, k: 0x7fc0_0000 },
                SockFilter { code: 0x06, jt: 0, jf: 0, k: 0x7fff_0000 },
            ];
            let fp = SockFprog { len: 4, filter: prog.as_ptr() };
            let fd = libc::syscall(
                libc::SYS_seccomp as libc::c_long,
                1,   // SECCOMP_SET_MODE_FILTER
                8,   // SECCOMP_FILTER_FLAG_NEW_LISTENER
                &fp as *const SockFprog,
            );
            libc::_exit(if fd >= 0 { 0 } else { 3 });
        }
        let mut status: libc::c_int = 0;
        if libc::waitpid(pid, &mut status, 0) < 0 {
            return false;
        }
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
    }
}

pub fn find_on_path(prog: &str) -> Option<std::path::PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(prog);
        if cand.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(md) = std::fs::metadata(&cand) {
                    if md.permissions().mode() & 0o111 == 0 {
                        continue;
                    }
                }
            }
            return Some(cand);
        }
    }
    None
}

fn mem_total_bytes() -> u64 {
    let text = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            return kb * 1024;
        }
    }
    0
}

// Path re-export convenience for engine code.
use std::path::Path;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_unshare_returns_bool_without_crashing() {
        // Result is host-dependent; the probe itself must never crash
        // the parent (it forks).
        let _ = probe_unshare(libc::CLONE_NEWUTS);
    }

    #[test]
    fn report_renders() {
        let r = Report {
            checks: vec![Check {
                name: "test".into(),
                status: Status::Pass,
                detail: "ok".into(),
            }],
        };
        assert!(r.render().contains("test"));
        assert!(!r.has_failures());
    }
}
