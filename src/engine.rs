//! Engine selection and the tokio process supervisor.
//!
//! Selection order:
//!   1. namespace engine when the kernel allows it (rooted/permissive),
//!   2. userspace loader engine otherwise (stock Android — the common
//!      case): goblin-planned interpreter exec + LD_PRELOAD shim.
//! There is deliberately NO proot path: replaces-the-engine is the
//! project premise (see APOLOGY.txt for why the old fallback was a
//! failure, not a feature).
//!
//! The supervisor spawns children with inherited stdio, forwards
//! SIGINT/SIGTERM/SIGHUP/SIGQUIT, propagates the exact exit status
//! (128+n for signals), and installs the seccomp profile in the child
//! via pre_exec (fail-closed for `strict`, best-effort otherwise).

use crate::binds::Bind;
use crate::config::{Config, SeccompProfileName};
use crate::doctor;
use crate::engine_namespace::{self, NamespaceSpec, PreExec};
use crate::state::DistroMeta;
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::process::Stdio;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineKind {
    Namespace,
    Loader,
}

impl EngineKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Namespace => "namespace",
            Self::Loader => "loader",
        }
    }
}

pub struct RunRequest {
    pub meta: DistroMeta,
    pub rootfs_host: PathBuf,
    pub upper_host: PathBuf,
    pub work_host: PathBuf,
    pub merged_host: PathBuf,
    pub argv: Vec<String>,
    pub guest_cwd: String,
    pub extra_env: Vec<(String, String)>,
    pub binds: Vec<Bind>,
    pub seccomp: SeccompProfileName,
    pub want_netns: bool,
    pub no_overlay: bool,
    pub user: UserInfo,
}

#[derive(Debug, Clone)]
pub struct UserInfo {
    pub uid: u32,
    pub gid: u32,
    pub name: String,
    pub home: String,
}

pub fn root_user() -> UserInfo {
    UserInfo {
        uid: 0,
        gid: 0,
        name: "root".into(),
        home: "/root".into(),
    }
}

/// Resolve `--user` (name, numeric uid, or "root") against the guest
/// /etc/passwd. Numeric uids without a passwd entry get gid=uid and a
/// conventional home.
pub fn resolve_user(rootfs: &std::path::Path, arg: &str) -> Result<UserInfo> {
    let passwd = rootfs.join("etc/passwd");
    let text = std::fs::read_to_string(&passwd).unwrap_or_default();
    let mut by_uid: Option<UserInfo> = None;
    for line in text.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 7 {
            continue;
        }
        let (Ok(uid), Ok(gid)) = (f[2].parse::<u32>(), f[3].parse::<u32>()) else {
            continue;
        };
        let info = UserInfo {
            uid,
            gid,
            name: f[0].to_string(),
            home: if f[5].is_empty() { "/".into() } else { f[5].to_string() },
        };
        if f[0] == arg {
            return Ok(info);
        }
        if f[2] == arg {
            by_uid = Some(info);
        }
    }
    if let Some(u) = by_uid {
        return Ok(u);
    }
    if let Ok(uid) = arg.parse::<u32>() {
        if uid == 0 {
            return Ok(root_user());
        }
        return Ok(UserInfo {
            uid,
            gid: uid,
            name: uid.to_string(),
            home: format!("/home/{uid}"),
        });
    }
    if arg == "root" {
        return Ok(root_user());
    }
    anyhow::bail!("unknown guest user '{arg}' (not in {}/etc/passwd and not numeric)", rootfs.display())
}

pub fn guest_env(meta: &DistroMeta, hostname: &str, extra: &[(String, String)], user: &UserInfo) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = vec![
        ("PATH".into(), "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into()),
        ("HOME".into(), user.home.clone()),
        ("USER".into(), user.name.clone()),
        ("LOGNAME".into(), user.name.clone()),
        ("SHELL".into(), meta.shell.clone()),
        ("HOSTNAME".into(), hostname.to_string()),
        ("RUSTOOT".into(), "1".into()),
        ("RUSTOOT_DISTRO".into(), meta.name.clone()),
    ];
    if let Ok(term) = std::env::var("TERM") {
        if !term.is_empty() {
            env.push(("TERM".into(), term));
        }
    }
    if let Ok(lang) = std::env::var("LANG") {
        if !lang.is_empty() {
            env.push(("LANG".into(), lang));
        }
    }
    // User --env pairs win over defaults.
    for (k, v) in extra {
        if let Some(slot) = env.iter_mut().find(|(ek, _)| ek == k) {
            slot.1 = v.clone();
        } else {
            env.push((k.clone(), v.clone()));
        }
    }
    env
}

fn env_flag(name: &str) -> bool {
    std::env::var(name).map(|v| v == "1" || v.eq_ignore_ascii_case("true")).unwrap_or(false)
}

pub fn select_engine(cfg: &Config) -> EngineKind {
    if cfg.force_loader || env_flag("RUSTOOT_FORCE_LOADER") || env_flag("RUSTOOT_FORCE_PROOT") {
        return EngineKind::Loader;
    }
    if cfg.force_namespace || env_flag("RUSTOOT_FORCE_NS") {
        return EngineKind::Namespace;
    }
    if doctor::namespaces_available() {
        EngineKind::Namespace
    } else {
        EngineKind::Loader
    }
}

/// Execute a guest command. Returns the guest exit code.
pub async fn execute(req: RunRequest, cfg: &Config) -> Result<i32> {
    // Ensure the guest working directory exists (host side).
    let _ = std::fs::create_dir_all(req.rootfs_host.join(req.guest_cwd.trim_start_matches('/')));

    let hostname = format!("rustoot-{}", req.meta.name);
    let env = guest_env(&req.meta, &hostname, &req.extra_env, &req.user);
    let kind = select_engine(cfg);

    match kind {
        EngineKind::Namespace => {
            let spec = NamespaceSpec {
                distro_name: req.meta.name.clone(),
                hostname: hostname.clone(),
                lower_dir: req.rootfs_host.clone(),
                upper_dir: req.upper_host.clone(),
                work_dir: req.work_host.clone(),
                merged_dir: req.merged_host.clone(),
                use_overlay: !req.no_overlay && req.meta.writable_layer == "overlay",
                guest_shell: req.meta.shell.clone(),
                guest_cwd: req.guest_cwd.clone(),
                argv: req.argv.clone(),
                env: env.clone(),
                binds: req.binds.clone(),
                seccomp: req.seccomp.clone(),
                want_netns: req.want_netns,
                guest_uid: req.user.uid,
                guest_gid: req.user.gid,
            };
            let cfg_fallback = cfg.force_namespace || env_flag("RUSTOOT_FORCE_NS");
            match engine_namespace::run(&spec) {
                Ok(code) => Ok(code),
                Err(PreExec { message, fallback_ok }) if fallback_ok && !cfg_fallback => {
                    log::warn!("namespace engine could not start guest ({message}); falling back to userspace loader");
                    eprintln!("rustoot: namespace engine unavailable ({message}); using userspace loader");
                    crate::engine_loader::run_loader(&req, &env).await
                }
                Err(PreExec { message, .. }) => {
                    anyhow::bail!("namespace engine failed before exec: {message}");
                }
            }
        }
        EngineKind::Loader => crate::engine_loader::run_loader(&req, &env).await,
    }
}

/// Trap-skipper wait loop (used when the child was TRACEME'd).
///
/// Android's app seccomp policy TRAPS (SIGSYS) syscalls glibc makes
/// at startup (set_robust_list, rseq, clone3, openat2). A stacked
/// seccomp filter cannot downgrade TRAP, and the LD_PRELOAD shim's
/// SIGSYS handler installs too late (glibc TLS setup precedes preload
/// constructors). So the supervisor ptrace-traces ONLY the initial
/// exec and signal stops: trapped syscalls are skipped in registers
/// with a fabricated return (0 for set_robust_list, -ENOSYS for the
/// probe-style calls glibc falls back from). No syscall tracing, no
/// path translation here - that remains the shim's job. Overhead is
/// one stop per trapped call, typically a handful per process.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn wait_traced(pid: i32) -> i32 {
    use std::os::raw::c_void;
    let debug = std::env::var_os("RUSTOOT_TRACE_DEBUG").is_some();
    let mut stop_pending: Option<i32> = None;
    loop {
        let mut status: libc::c_int = 0;
        let w = unsafe { libc::waitpid(pid, &mut status, 0) };
        if w < 0 {
            match std::io::Error::last_os_error().raw_os_error() {
                Some(libc::EINTR) => continue,
                _ => return 1,
            }
        }
        if unsafe { libc::WIFEXITED(status) } {
            return unsafe { libc::WEXITSTATUS(status) };
        }
        if unsafe { libc::WIFSIGNALED(status) } {
            return 128 + unsafe { libc::WTERMSIG(status) };
        }
        if !unsafe { libc::WIFSTOPPED(status) } {
            continue;
        }
        let sig = unsafe { libc::WSTOPSIG(status) };
        if debug {
            eprintln!("[trace] stop sig={sig}");
        }
        if sig == libc::SIGSYS {
            // Read registers, fake the return, skip the syscall insn.
            #[repr(C)]
            struct Regs { v: [u64; 34] }
            let mut regs = Regs { v: [0; 34] };
            let mut iov = libc::iovec {
                iov_base: &mut regs as *mut Regs as *mut c_void,
                iov_len: core::mem::size_of::<Regs>(),
            };
            let get = unsafe {
                libc::ptrace(libc::PTRACE_GETREGSET, pid as libc::pid_t, 1usize as *mut c_void, &mut iov as *mut libc::iovec as *mut c_void)
            };
            if get == 0 {
                #[cfg(target_arch = "aarch64")]
                let (nr_i, ret_i, pc_i) = (8usize, 0usize, 32usize);
                #[cfg(target_arch = "x86_64")]
                let (nr_i, ret_i, pc_i) = (15usize, 10usize, 16usize);
                #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
                let (nr_i, ret_i, pc_i) = (8usize, 0usize, 32usize);
                let nr = regs.v[nr_i] as i64;
                let fake: Option<u64> = match nr {
                    283 => Some(0),                    // set_robust_list
                    293 | 435 | 437 => Some((-38i64) as u64), // rseq/clone3/openat2 -> ENOSYS
                    _ => None,
                };
                if debug {
                    eprintln!("[trace] SIGSYS nr={nr} fake={fake:?} get={get}");
                }
                if let Some(f) = fake {
                    regs.v[ret_i] = f;
                    regs.v[pc_i] += if cfg!(target_arch = "x86_64") { 2 } else { 4 };
                    let mut iov2 = libc::iovec {
                        iov_base: &mut regs as *mut Regs as *mut c_void,
                        iov_len: core::mem::size_of::<Regs>(),
                    };
                    let setr = unsafe {
                        libc::ptrace(libc::PTRACE_SETREGSET, pid as libc::pid_t, 1usize as *mut c_void, &mut iov2 as *mut libc::iovec as *mut c_void)
                    };
                    if setr != 0 {
                        // Register write failed: delivering SIGSYS (die)
                        // beats re-trapping forever.
                        if debug {
                            eprintln!("[trace] SETREGSET failed");
                        }
                        unsafe { libc::ptrace(libc::PTRACE_CONT, pid as libc::pid_t, core::ptr::null_mut::<c_void>(), sig as *mut c_void) };
                        continue;
                    }
                    stop_pending = None;
                    unsafe { libc::ptrace(libc::PTRACE_CONT, pid as libc::pid_t, core::ptr::null_mut::<c_void>(), core::ptr::null_mut::<c_void>()) };
                    continue;
                }
            }
            // Unknown trap: deliver SIGSYS (process dies as it would untraced).
            unsafe { libc::ptrace(libc::PTRACE_CONT, pid as libc::pid_t, core::ptr::null_mut::<c_void>(), sig as *mut c_void) };
        } else if sig == libc::SIGTRAP {
            // Exec trap / breakpoint: suppress and continue.
            unsafe { libc::ptrace(libc::PTRACE_CONT, pid as libc::pid_t, core::ptr::null_mut::<c_void>(), core::ptr::null_mut::<c_void>()) };
        } else if sig == libc::SIGSTOP || sig == libc::SIGTSTP || sig == libc::SIGTTIN || sig == libc::SIGTTOU {
            // Group-stop: first report injects the stop signal, the
            // second (group-stop complete) continues with 0 and parks
            // in waitpid until SIGCONT - no busy loop.
            if stop_pending == Some(sig) {
                stop_pending = None;
                unsafe { libc::ptrace(libc::PTRACE_CONT, pid as libc::pid_t, core::ptr::null_mut::<c_void>(), core::ptr::null_mut::<c_void>()) };
            } else {
                stop_pending = Some(sig);
                unsafe { libc::ptrace(libc::PTRACE_CONT, pid as libc::pid_t, core::ptr::null_mut::<c_void>(), sig as *mut c_void) };
            }
        } else {
            unsafe { libc::ptrace(libc::PTRACE_CONT, pid as libc::pid_t, core::ptr::null_mut::<c_void>(), sig as *mut c_void) };
        }
    }
}

/// Spawn a child under the tokio supervisor with inherited stdio,
/// signal forwarding, proxy-env passthrough, and (for the loader
/// engine) the seccomp profile installed in the child via pre_exec.
/// `program` is the host path to exec; `argv[0]` becomes the child's
/// argv0 exactly (guest-path conventions handled by the caller).
pub async fn spawn_supervised(
    program: &Path,
    argv: &[String],
    env: &[(String, String)],
    cwd_host: &Path,
    seccomp: &SeccompProfileName,
) -> Result<i32> {
    use std::os::unix::process::CommandExt;

    let mut cmd = std::process::Command::new(program);
    cmd.env_clear()
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .current_dir(cwd_host);
    if !argv.is_empty() {
        cmd.arg0(&argv[0]);
        cmd.args(&argv[1..]);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
    // Host-side environment the guest legitimately inherits beyond the
    // curated set (proxy settings for apt/curl inside the guest).
    for var in ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "no_proxy", "NO_PROXY"] {
        if let Ok(v) = std::env::var(var) {
            cmd.env(var, v);
        }
    }

    // Trap-skipper: TRACEME in the child so the supervisor can skip
    // Android-filter-trapped startup syscalls (see wait_traced).
    // Result byte travels back over a pipe (pre_exec-safe write).
    let (report_r, report_w) = {
        let mut fds = [0i32; 2];
        let r = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
        if r != 0 {
            (-1, -1)
        } else {
            (fds[0], fds[1])
        }
    };
    let traced_ok = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    if report_w >= 0 {
        let flag = traced_ok.clone();
        // SAFETY: pre_exec child between fork and exec; only ptrace(2)
        // and a pipe write(2) - both async-signal-safe.
        unsafe {
            cmd.pre_exec(move || {
                let r = libc::ptrace(libc::PTRACE_TRACEME, 0, core::ptr::null_mut::<libc::c_void>(), core::ptr::null_mut::<libc::c_void>());
                let ok = r == 0;
                let byte: u8 = if ok { b'T' } else { b'F' };
                libc::write(report_w, &byte as *const u8 as *const libc::c_void, 1);
                libc::close(report_w);
                let _ = flag;
                Ok(())
            });
        }
    }

    // Seccomp in the child (pre_exec): the BPF program is built in the
    // parent; the closure only issues prctl+seccomp syscalls.
    if !matches!(seccomp, SeccompProfileName::Off) {
        let prog = crate::seccomp::build_program(seccomp)
            .map_err(|e| anyhow::anyhow!("seccomp build failed: {e}"))?;
        let strict = matches!(seccomp, SeccompProfileName::Strict);
        let profile_name = seccomp.as_str().to_string();
        // SAFETY: pre_exec runs in the forked child before exec. The
        // closure captures only owned data (the BPF Vec) and performs
        // syscalls plus one fd-2 write on the best-effort path.
        unsafe {
            cmd.pre_exec(move || {
                let r = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
                if r != 0 {
                    let e = std::io::Error::last_os_error();
                    if strict {
                        return Err(e);
                    }
                    warn_fd2(&format!("rustoot: warning: PR_SET_NO_NEW_PRIVS failed ({e}); seccomp profile '{profile_name}' not applied\n"));
                    return Ok(());
                }
                match seccompiler::apply_filter(&prog) {
                    Ok(()) => Ok(()),
                    Err(e) => {
                        if strict {
                            Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, format!("seccomp install failed: {e}")))
                        } else {
                            warn_fd2(&format!("rustoot: warning: seccomp profile '{profile_name}' not applied: {e}\n"));
                            Ok(())
                        }
                    }
                }
            });
        }
    }

    let mut child = tokio::process::Command::from(cmd)
        .spawn()
        .with_context(|| format!("spawning {}", program.display()))?;

    let is_traced = if report_r >= 0 {
        unsafe { libc::close(report_w) };
        let mut b = [0u8; 1];
        let n = unsafe { libc::read(report_r, b.as_mut_ptr() as *mut libc::c_void, 1) };
        unsafe { libc::close(report_r) };
        n == 1 && b[0] == b'T'
    } else {
        false
    };
    let _ = traced_ok;

    #[cfg(unix)]
    let forward_handles: Vec<tokio::task::AbortHandle> = {
        let mut handles = Vec::new();
        if let Some(pid) = child.id().map(|id| id as i32) {
            use tokio::signal::unix::{signal, SignalKind};
            let kinds: [(SignalKind, i32); 4] = [
                (SignalKind::interrupt(), libc::SIGINT),
                (SignalKind::terminate(), libc::SIGTERM),
                (SignalKind::hangup(), libc::SIGHUP),
                (SignalKind::quit(), libc::SIGQUIT),
            ];
            for (kind, signo) in kinds {
                if let Ok(mut stream) = signal(kind) {
                    handles.push(
                        tokio::spawn(async move {
                            while stream.recv().await.is_some() {
                                unsafe { libc::kill(pid, signo) };
                            }
                        })
                        .abort_handle(),
                    );
                }
            }
        }
        handles
    };
    #[cfg(not(unix))]
    let forward_handles: Vec<tokio::task::AbortHandle> = Vec::new();

    let code = if is_traced {
        match child.id() {
            Some(pid) => {
                // NOTE: tokio owns the Child handle; wait_traced drives
                // waitpid directly. SIGCHLD handling must not race:
                // tokio's wait would reap too, so we never call it here.
                let pid_i = pid as i32;
                // tokio's Child drop does not reap (kill_on_drop is
                // false by default) and we never call .wait() on this
                // branch, so driving waitpid ourselves is race-free.
                // Blocking loop runs on the blocking pool.
                match tokio::task::spawn_blocking(move || wait_traced(pid_i)).await {
                    Ok(code) => code,
                    Err(_) => 1,
                }
            }
            None => 1,
        }
    } else {
        let status = child.wait().await.context("waiting for guest child")?;
        match status.code() {
            Some(c) => c,
            None => {
                #[cfg(unix)]
                {
                    use std::os::unix::process::ExitStatusExt;
                    match status.signal() {
                        Some(sig) => 128 + sig,
                        None => 1,
                    }
                }
                #[cfg(not(unix))]
                {
                    1
                }
            }
        }
    };
    for h in &forward_handles {
        h.abort();
    }
    Ok(code)
}

fn warn_fd2(msg: &str) {
    unsafe {
        let bytes = msg.as_bytes();
        libc::write(libc::STDERR_FILENO, bytes.as_ptr() as *const libc::c_void, bytes.len());
    }
}
