//! Namespace engine: clone/unshare + pivot_root + overlayfs + seccomp.
//!
//! Process topology (classic two-fork pattern):
//!   rustoot (parent) ──fork──> child ──fork──> grandchild (PID 1 in new ns)
//! `unshare(CLONE_NEWPID)` only affects children, hence the second fork.
//! The parent writes uid_map/gid_map for the child through
//! /proc/<pid>/ after the child signals (byte 'U') that unshare worked;
//! the child then waits for the parent's ready byte before forking the
//! PID-1 grandchild, which performs mounts, pivot_root, seccomp, execve.
//!
//! Failures before execve are reported on an error pipe prefixed with
//! `ENGINE:` (mounts/unshare/setup — caller may fall back to proot) or
//! `EXEC:` (the guest binary itself failed to exec — no fallback, same
//! result would occur under proot).

use crate::config::SeccompProfileName;
use crate::engine_mounts as mounts;
use crate::binds::Bind;
use anyhow::Result;
use std::ffi::CString;
use std::io::Write;
use std::os::unix::io::{FromRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};

#[derive(Debug)]
pub struct PreExec {
    pub message: String,
    /// true for ENGINE failures (fallback allowed), false for EXEC.
    pub fallback_ok: bool,
}

impl std::fmt::Display for PreExec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for PreExec {}

#[derive(Clone)]
pub struct NamespaceSpec {
    pub distro_name: String,
    pub hostname: String,
    /// Host paths.
    pub lower_dir: PathBuf,
    pub upper_dir: PathBuf,
    pub work_dir: PathBuf,
    pub merged_dir: PathBuf,
    pub use_overlay: bool,
    /// Guest absolute paths / argv.
    pub guest_shell: String,
    pub guest_cwd: String,
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    pub binds: Vec<Bind>,
    pub seccomp: SeccompProfileName,
    pub want_netns: bool,
    pub guest_uid: u32,
    pub guest_gid: u32,
}

static PENDING_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn record_signal(sig: libc::c_int) {
    PENDING_SIGNAL.store(sig, Ordering::SeqCst);
}

fn install_forward_handler() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = record_signal as *const () as usize;
        sa.sa_flags = 0; // no SA_RESTART: waitpid must EINTR so we can forward
        libc::sigemptyset(&mut sa.sa_mask);
        for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
}

fn make_pipe() -> (RawFd, RawFd) {
    let mut fds = [0i32; 2];
    let r = unsafe { libc::pipe2(fds.as_mut_ptr(), 0) };
    assert_eq!(r, 0, "pipe2 failed: {}", std::io::Error::last_os_error());
    (fds[0], fds[1])
}

fn write_all_fd(fd: RawFd, bytes: &[u8]) {
    let mut off = 0;
    while off < bytes.len() {
        let n = unsafe { libc::write(fd, bytes[off..].as_ptr() as *const libc::c_void, bytes.len() - off) };
        if n <= 0 {
            break;
        }
        off += n as usize;
    }
}

fn read_exact_byte(fd: RawFd) -> Option<u8> {
    let mut b = [0u8; 1];
    let n = unsafe { libc::read(fd, b.as_mut_ptr() as *mut libc::c_void, 1) };
    if n == 1 {
        Some(b[0])
    } else {
        None
    }
}

fn preexec_exit(err_fd: RawFd, code: i32, prefix: &str, msg: &str) -> ! {
    let text = format!("{prefix}{msg}\n");
    write_all_fd(err_fd, text.as_bytes());
    unsafe { libc::_exit(code) }
}

/// Blocking namespace execution. Returns the guest exit code.
/// Err(PreExec) means the guest never started.
pub fn run(spec: &NamespaceSpec) -> Result<i32, PreExec> {
    unsafe {
        // Pipes: err (child->parent text), up (child->parent 'U'/'E'),
        // down (parent->child ready byte).
        let (err_r, err_w) = make_pipe();
        let (up_r, up_w) = make_pipe();
        let (down_r, down_w) = make_pipe();

        install_forward_handler();
        let pid = libc::fork();
        if pid < 0 {
            return Err(PreExec {
                message: format!("fork failed: {}", std::io::Error::last_os_error()),
                fallback_ok: true,
            });
        }
        if pid == 0 {
            // ---- child (namespace creator) ----
            libc::close(err_r);
            libc::close(up_r);
            libc::close(down_w);
            child_main(spec, err_w, up_w, down_r);
        }
        // ---- parent ----
        libc::close(err_w);
        libc::close(up_w);
        libc::close(down_r);

        // Wait for unshare outcome byte.
        let first = read_exact_byte(up_r);
        if first != Some(b'U') {
            let msg = read_all_fd(err_r);
            reap(pid);
            libc::close(err_r);
            libc::close(up_r);
            libc::close(down_w);
            return Err(PreExec {
                message: if msg.is_empty() {
                    "child failed before uid mapping (unshare denied)".into()
                } else {
                    strip_prefix(&msg)
                },
                fallback_ok: true,
            });
        }
        // Write uid/gid maps for the child.
        let euid = libc::geteuid();
        let egid = libc::getegid();
        let map_ok = write_proc_file(pid, "setgroups", "deny")
            && write_proc_file(pid, "uid_map", &format!("{} {euid} 1\n", spec.guest_uid))
            && write_proc_file(pid, "gid_map", &format!("{} {egid} 1\n", spec.guest_gid));
        if !map_ok {
            let _ = libc::kill(pid, libc::SIGKILL);
            let msg = read_all_fd(err_r);
            reap(pid);
            libc::close(err_r);
            libc::close(up_r);
            libc::close(down_w);
            return Err(PreExec {
                message: format!(
                    "writing uid_map/gid_map for child {pid} failed{}",
                    if msg.is_empty() { String::new() } else { format!(": {}", strip_prefix(&msg)) }
                ),
                fallback_ok: true,
            });
        }
        write_all_fd(down_w, b"R");
        libc::close(down_w);
        libc::close(up_r);

        // Supervise child, forwarding recorded signals.
        let code = supervise(pid);
        let msg = read_all_fd(err_r);
        libc::close(err_r);
        if !msg.is_empty() {
            let fallback = msg.starts_with("ENGINE:");
            return Err(PreExec {
                message: strip_prefix(&msg),
                fallback_ok: fallback,
            });
        }
        Ok(code)
    }
}

fn strip_prefix(msg: &str) -> String {
    let t = msg.trim();
    t.strip_prefix("ENGINE:")
        .or_else(|| t.strip_prefix("EXEC:"))
        .unwrap_or(t)
        .trim()
        .to_string()
}

fn read_all_fd(fd: RawFd) -> String {
    let mut s = String::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n <= 0 {
            break;
        }
        s.push_str(&String::from_utf8_lossy(&buf[..n as usize]));
    }
    s
}

fn reap(pid: libc::pid_t) {
    let mut st: libc::c_int = 0;
    unsafe { libc::waitpid(pid, &mut st, 0) };
}

fn supervise(pid: libc::pid_t) -> i32 {
    loop {
        let mut st: libc::c_int = 0;
        let w = unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) };
        if w == pid {
            return status_to_code(st);
        }
        if w < 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                forward_pending(pid);
                continue;
            }
            // Reaped elsewhere or zombie raced; blocking wait finishes it.
            reap(pid);
            return 1;
        }
        forward_pending(pid);
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

fn forward_pending(target: libc::pid_t) {
    let sig = PENDING_SIGNAL.swap(0, Ordering::SeqCst);
    if sig != 0 {
        unsafe { libc::kill(target, sig) };
    }
}

fn status_to_code(st: libc::c_int) -> i32 {
    unsafe {
        if libc::WIFEXITED(st) {
            libc::WEXITSTATUS(st)
        } else if libc::WIFSIGNALED(st) {
            128 + libc::WTERMSIG(st)
        } else {
            1
        }
    }
}

fn write_proc_file(pid: libc::pid_t, name: &str, content: &str) -> bool {
    let path = format!("/proc/{pid}/{name}");
    std::fs::write(&path, content).is_ok()
}

/// Child body: unshare, signal parent, fork PID-1 grandchild.
fn child_main(spec: &NamespaceSpec, err_w: RawFd, up_w: RawFd, down_r: RawFd) -> ! {
    unsafe {
        // Become process-group leader so the parent can signal us alone.
        libc::setpgid(0, 0);
        let mut flags = libc::CLONE_NEWUSER
            | libc::CLONE_NEWNS
            | libc::CLONE_NEWUTS
            | libc::CLONE_NEWIPC
            | libc::CLONE_NEWPID;
        if spec.want_netns {
            flags |= libc::CLONE_NEWNET;
        }
        if libc::unshare(flags) != 0 {
            let e = std::io::Error::last_os_error();
            write_all_fd(err_w, format!("ENGINE:unshare(namespaces) failed: {e}\n").as_bytes());
            write_all_fd(up_w, b"E");
            libc::_exit(125);
        }
        write_all_fd(up_w, b"U");
        libc::close(up_w);
        // Wait until the parent has written the id mappings.
        match read_exact_byte(down_r) {
            Some(b'R') => {}
            _ => preexec_exit(err_w, 125, "ENGINE:", "parent exited before id mapping"),
        }
        libc::close(down_r);

        let gpid = libc::fork();
        if gpid < 0 {
            preexec_exit(err_w, 125, "ENGINE:", &format!("fork PID1 failed: {}", std::io::Error::last_os_error()));
        }
        if gpid != 0 {
            // Intermediate child: reap grandchild, forward signals.
            install_forward_handler();
            loop {
                let mut st: libc::c_int = 0;
                let w = libc::waitpid(gpid, &mut st, 0);
                if w == gpid {
                    libc::_exit(status_to_code(st));
                }
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::EINTR) {
                    forward_pending(gpid);
                    continue;
                }
                libc::_exit(1);
            }
        }
        // Grandchild == PID 1 in the new namespace.
        grandchild_main(spec, err_w);
    }
}

fn grandchild_main(spec: &NamespaceSpec, err_w: RawFd) -> ! {
    macro_rules! fail {
        ($msg:expr) => {
            preexec_exit(err_w, 125, "ENGINE:", &format!("{}", $msg))
        };
    }
    unsafe {
        // Hostname (UTS namespace).
        if let Ok(cn) = CString::new(spec.hostname.as_str()) {
            let _ = libc::sethostname(cn.as_ptr(), cn.as_bytes().len());
        }
        if spec.want_netns {
            bring_loopback_up();
        }
        // Private mount propagation first.
        if let Err(e) = mounts::make_private_root() {
            fail!(format!("make-rprivate /: {e:#}"));
        }
        for d in [&spec.upper_dir, &spec.work_dir, &spec.merged_dir] {
            if let Err(e) = std::fs::create_dir_all(d) {
                fail!(format!("creating {}: {e}", d.display()));
            }
        }
        if spec.use_overlay {
            if let Err(e) = mounts::mount_overlay(
                &spec.lower_dir,
                &spec.upper_dir,
                &spec.work_dir,
                &spec.merged_dir,
            ) {
                fail!(format!(
                    "overlay mount (lower={} upper={} work={}): {e:#}",
                    spec.lower_dir.display(),
                    spec.upper_dir.display(),
                    spec.work_dir.display()
                ));
            }
        } else if let Err(e) = mounts::bind_mount(&spec.lower_dir, &spec.merged_dir, false) {
            fail!(format!("bind rootfs: {e:#}"));
        }

        let merged = spec.merged_dir.clone();
        let setup = |guest_rel: &str| -> PathBuf { merged.join(guest_rel.trim_start_matches('/')) };

        // Pseudo-filesystems.
        if let Err(e) = std::fs::create_dir_all(setup("/proc")) {
            fail!(format!("mkdir proc: {e}"));
        }
        if let Err(e) = mounts::mount_proc(&setup("/proc")) {
            fail!(format!("mount proc: {e:#}"));
        }
        for (src, dst, ro) in [
            (PathBuf::from("/sys"), "/sys".to_string(), true),
            (PathBuf::from("/dev"), "/dev".to_string(), false),
        ] {
            if src.exists() {
                let _ = std::fs::create_dir_all(setup(&dst));
                if let Err(e) = mounts::bind_mount(&src, &setup(&dst), ro) {
                    fail!(format!("bind {dst}: {e:#}"));
                }
            }
        }
        if Path::new("/dev/pts").exists() {
            let _ = std::fs::create_dir_all(setup("/dev/pts"));
            let _ = mounts::bind_mount(Path::new("/dev/pts"), &setup("/dev/pts"), false);
        }
        let _ = std::fs::create_dir_all(setup("/run"));
        let _ = mounts::mount_tmpfs(&setup("/run"), 64);
        // /tmp: fresh tmpfs keeps guest temp writes out of snapshots.
        let _ = std::fs::create_dir_all(setup("/tmp"));
        let _ = mounts::mount_tmpfs(&setup("/tmp"), 256);

        // User binds (config defaults + --bind).
        for b in &spec.binds {
            if !b.src.exists() {
                continue;
            }
            let target = setup(&b.dst);
            if b.src.is_dir() {
                let _ = std::fs::create_dir_all(&target);
            } else {
                if let Some(parent) = target.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let _ = std::fs::File::create(&target);
            }
            if let Err(e) = mounts::bind_mount(&b.src, &target, b.readonly) {
                fail!(format!("bind {} -> {}: {e:#}", b.src.display(), b.dst));
            }
        }

        // Rootfs switch.
        let pivoted = mounts::pivot_into(&merged).is_ok();
        if !pivoted {
            let c = match CString::new(merged.as_os_str().as_encoded_bytes()) {
                Ok(c) => c,
                Err(_) => fail!("merged path contains NUL"),
            };
            if libc::chroot(c.as_ptr()) != 0 {
                fail!(format!("pivot_root and chroot both failed (pivot err above, chroot: {})", std::io::Error::last_os_error()));
            }
            let slash = CString::new("/").unwrap();
            let _ = libc::chdir(slash.as_ptr());
        }

        // Working directory (guest absolute, now "/" is the guest root).
        mkdir_p(&spec.guest_cwd);
        let cwd_c = CString::new(spec.guest_cwd.as_str()).unwrap_or_else(|_| CString::new("/").unwrap());
        if libc::chdir(cwd_c.as_ptr()) != 0 {
            let slash = CString::new("/").unwrap();
            let _ = libc::chdir(slash.as_ptr());
        }

        // Identity: drop to the requested guest uid/gid (mapped inside
        // the user namespace by the parent). Root stays 0.
        let _ = libc::setgid(spec.guest_gid);
        let _ = libc::setuid(spec.guest_uid);
        let _ = libc::setgid(spec.guest_gid);

        // Seccomp (fail closed only for the strict profile).
        match crate::seccomp::install(&spec.seccomp) {
            Ok(()) => {}
            Err(e) => {
                if matches!(spec.seccomp, SeccompProfileName::Strict) {
                    preexec_exit(err_w, 125, "ENGINE:", &format!("seccomp strict install failed: {e}"));
                }
                let _ = writeln_warn(&format!("rustoot: warning: seccomp ({}) not applied: {e}", spec.seccomp.as_str()));
            }
        }

        exec_guest(spec, err_w);
    }
}

fn writeln_warn(msg: &str) -> std::io::Result<()> {
    let mut err = unsafe { std::fs::File::from_raw_fd(libc::STDERR_FILENO) };
    let r = writeln!(err, "{msg}");
    std::mem::forget(err);
    r
}

fn mkdir_p(guest_abs: &str) {
    let mut cur = PathBuf::from("/");
    for part in guest_abs.split('/').filter(|s| !s.is_empty() && *s != ".") {
        cur.push(part);
        let _ = std::fs::create_dir(&cur);
    }
}

fn bring_loopback_up() {
    // Manual ifreq ABI (16-byte name + flags) avoids libc union-field
    // differences between glibc and Bionic headers.
    #[repr(C)]
    struct IfreqFlags {
        name: [u8; 16],
        flags: u16,
        _pad: [u8; 22],
    }
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        if fd < 0 {
            return;
        }
        let mut req: IfreqFlags = std::mem::zeroed();
        req.name[..2].copy_from_slice(b"lo");
        // libc::ioctl's request type differs (u64 on glibc, c_int on
        // Bionic); syscall(SYS_ioctl, ..) with a c_ulong request is
        // uniform across both. SIOCGIFFLAGS/SIOCSIFFLAGS fit easily.
        let get = libc::SIOCGIFFLAGS as libc::c_ulong;
        let set = libc::SIOCSIFFLAGS as libc::c_ulong;
        if libc::syscall(libc::SYS_ioctl, fd, get, &mut req as *mut IfreqFlags) == 0 {
            req.flags |= (libc::IFF_UP | libc::IFF_RUNNING) as u16;
            let _ = libc::syscall(libc::SYS_ioctl, fd, set, &req as *const IfreqFlags);
        }
        libc::close(fd);
    }
}

/// Resolve + execve the guest program. Never returns on success.
fn exec_guest(spec: &NamespaceSpec, err_w: RawFd) -> ! {
    unsafe {
        let (prog_guest, mut argv_strs): (String, Vec<String>) = if spec.argv.is_empty() {
            let shell = spec.guest_shell.clone();
            let base = shell.rsplit('/').next().unwrap_or("sh");
            let mut a = vec![shell.clone()];
            if base == "bash" || base == "zsh" {
                a.push("-l".to_string());
            }
            (shell, a)
        } else if spec.argv.len() == 1 && needs_shell_str(&spec.argv[0]) {
            ("/bin/sh".to_string(), vec!["/bin/sh".into(), "-c".into(), spec.argv[0].clone()])
        } else {
            (spec.argv[0].clone(), spec.argv.clone())
        };

        let resolved = resolve_in_guest(&prog_guest, spec);
        let prog_c = match CString::new(resolved.as_str()) {
            Ok(c) => c,
            Err(_) => preexec_exit(err_w, 125, "EXEC:", "program path contains NUL"),
        };
        let argv_c: Vec<CString> = argv_strs
            .drain(..)
            .map(|s| CString::new(s).unwrap_or_else(|_| CString::new("").unwrap()))
            .collect();
        let mut argv_ptrs: Vec<*const libc::c_char> =
            argv_c.iter().map(|c| c.as_ptr()).collect();
        argv_ptrs.push(std::ptr::null());
        let env_c: Vec<CString> = spec
            .env
            .iter()
            .map(|(k, v)| CString::new(format!("{k}={v}")).unwrap_or_else(|_| CString::new("").unwrap()))
            .collect();
        let mut env_ptrs: Vec<*const libc::c_char> =
            env_c.iter().map(|c| c.as_ptr()).collect();
        env_ptrs.push(std::ptr::null());

        // Reset Rust-runtime SIGPIPE ignore for guest semantics.
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        libc::execve(prog_c.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr());
        let e = std::io::Error::last_os_error();
        preexec_exit(
            err_w,
            125,
            "EXEC:",
            &format!("execve {resolved} failed: {e}"),
        );
    }
}

fn needs_shell_str(s: &str) -> bool {
    s.contains(' ') || s.contains('\t') || s.contains('|') || s.contains(';') || s.contains('>') || s.contains('<') || s.contains('$')
}

fn resolve_in_guest(prog: &str, spec: &NamespaceSpec) -> String {
    if prog.contains('/') {
        return prog.to_string();
    }
    // Guest PATH from the spec env (we exported the guest PATH there).
    let guest_path = spec
        .env
        .iter()
        .find(|(k, _)| k == "PATH")
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into());
    for dir in guest_path.split(':').filter(|d| !d.is_empty()) {
        let cand = format!("{}/{prog}", dir.trim_end_matches('/'));
        let c = CString::new(cand.as_str()).unwrap();
        if unsafe { libc::access(c.as_ptr(), libc::X_OK) } == 0 {
            return cand;
        }
    }
    prog.to_string()
}

#[allow(dead_code)]
fn _unused(_: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signal_record_roundtrip() {
        PENDING_SIGNAL.store(0, Ordering::SeqCst);
        record_signal(libc::SIGTERM);
        assert_eq!(PENDING_SIGNAL.load(Ordering::SeqCst), libc::SIGTERM);
        PENDING_SIGNAL.store(0, Ordering::SeqCst);
    }

    #[test]
    fn guest_path_resolution_logic() {
        // Pure check of the shell-detection helper used by exec_guest.
        assert!(needs_shell_str("apt update"));
        assert!(!needs_shell_str("ls"));
    }
}
