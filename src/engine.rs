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
use anyhow::Result;
use std::path::{Path, PathBuf};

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
// ---------------------------------------------------------------------------
// Dedicated supervisor process + trap-skipper
//
// spawn_supervised forks a single-purpose supervisor process. The
// supervisor forks the guest (TRACEME), then owns the wait loop:
//  - trapped startup syscalls (Android filter SIGSYS: set_robust_list,
//    rseq, clone3, openat2) are skipped in registers with a fabricated
//    return - the ONLY ptrace use; no path translation happens here;
//  - signals forwarded by rustoot land on the supervisor, which
//    forwards them to the guest and resumes waiting;
//  - the guest exit code returns over a pipe (no waitpid races with
//    the tokio runtime's own child handling in the parent).
// Between fork and exec the guest child only issues raw syscalls
// (no allocation), as a forked child of a multithreaded parent must.
// ---------------------------------------------------------------------------

static SUP_PENDING: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

extern "C" fn sup_record(sig: libc::c_int) {
    SUP_PENDING.store(sig, std::sync::atomic::Ordering::SeqCst);
}

fn sup_install_handlers() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = sup_record as usize;
        sa.sa_flags = 0; // no SA_RESTART: waitpid must EINTR for forwarding
        libc::sigemptyset(&mut sa.sa_mask);
        for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
}

fn sup_write(s: &str) {
    unsafe {
        libc::write(2, s.as_ptr() as *const libc::c_void, s.len());
    }
}

fn sup_log_dec(prefix: &str, v: i64) {
    // Allocation-free decimal formatting into a stack buffer.
    let mut buf = [0u8; 128];
    let mut n = 0usize;
    for b in prefix.bytes() {
        buf[n] = b;
        n += 1;
    }
    let neg = v < 0;
    let mut uv = if neg { (-v) as u64 } else { v as u64 };
    if neg {
        buf[n] = b'-';
        n += 1;
    }
    let mut tmp = [0u8; 20];
    let mut tn = 0usize;
    if uv == 0 {
        tmp[0] = b'0';
        tn = 1;
    } else {
        while uv > 0 {
            tmp[tn] = b'0' + (uv % 10) as u8;
            tn += 1;
            uv /= 10;
        }
    }
    for i in (0..tn).rev() {
        buf[n] = tmp[i];
        n += 1;
    }
    buf[n] = b'\n';
    n += 1;
    unsafe {
        libc::write(2, buf.as_ptr() as *const libc::c_void, n);
    }
}

fn sup_log_hex(prefix: &str, v: u64) {
    let mut buf = [0u8; 128];
    let mut n = 0usize;
    for b in prefix.bytes() {
        buf[n] = b;
        n += 1;
    }
    buf[n] = b'0';
    buf[n + 1] = b'x';
    n += 2;
    let mut started = false;
    for i in (0..16).rev() {
        let d = ((v >> (i * 4)) & 0xf) as u8;
        if d != 0 || started || i == 0 {
            buf[n] = if d < 10 { b'0' + d } else { b'a' + d - 10 };
            n += 1;
            started = true;
        }
    }
    buf[n] = b'\n';
    n += 1;
    unsafe {
        libc::write(2, buf.as_ptr() as *const libc::c_void, n);
    }
}

/// Supervisor wait loop (traced mode: waitpid(-1) so grandchildren
/// created by the guest are traced too - their startup traps need
/// the same skipping, e.g. bash pipelines exec'ing glibc helpers).
/// Returns the MAIN guest's exit code (128+sig when signalled).
fn sup_wait_traced(main_guest: i32, debug: bool, mut trace: Option<crate::engine_trace::TraceCtx>) -> i32 {
    use std::os::raw::c_void;
    #[cfg(target_arch = "aarch64")]
    const NR_ROBUST: i64 = 99;
    #[cfg(target_arch = "x86_64")]
    const NR_ROBUST: i64 = 283;
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    const NR_ROBUST: i64 = 99;
    #[cfg(target_arch = "aarch64")]
    const NR_RSEQ: i64 = 293;
    #[cfg(target_arch = "x86_64")]
    const NR_RSEQ: i64 = 334;
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    const NR_RSEQ: i64 = 293;
    #[cfg(target_arch = "aarch64")]
    const NR_GETPID: i64 = 172;
    #[cfg(target_arch = "x86_64")]
    const NR_GETPID: i64 = 39;
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    const NR_GETPID: i64 = 172;
    #[cfg(target_arch = "aarch64")]
    const NR_CLONE: i64 = 220;
    #[cfg(target_arch = "x86_64")]
    const NR_CLONE: i64 = 56;
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    const NR_CLONE: i64 = 220;
    #[cfg(target_arch = "aarch64")]
    let (nr_i, ret_i, pc_i, sp_i) = (8usize, 0usize, 32usize, 31usize);
    #[cfg(target_arch = "x86_64")]
    let (nr_i, ret_i, pc_i, sp_i) = (15usize, 10usize, 16usize, 19usize);
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    let (nr_i, ret_i, pc_i, sp_i) = (8usize, 0usize, 32usize, 31usize);

    let mut options_done = false;
    let mut stop_pending: Option<(i32, i32)> = None;
    let mut total_stops: u64 = 0;
    loop {
        let mut status: libc::c_int = 0;
        let w = unsafe { libc::waitpid(-1, &mut status, libc::WUNTRACED) };
        if w < 0 {
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if e == libc::EINTR {
                let sig = SUP_PENDING.swap(0, std::sync::atomic::Ordering::SeqCst);
                if sig != 0 {
                    unsafe { libc::kill(main_guest, sig) };
                }
                continue;
            }
            return 1;
        }
        let pid = w;
        if unsafe { libc::WIFEXITED(status) } {
            if pid == main_guest {
                if debug {
                    sup_log_dec("[trace] total_stops=", total_stops as i64);
                }
                return unsafe { libc::WEXITSTATUS(status) };
            }
            continue;
        }
        if unsafe { libc::WIFSIGNALED(status) } {
            if pid == main_guest {
                if debug {
                    sup_log_dec("[trace] total_stops=", total_stops as i64);
                }
                return 128 + unsafe { libc::WTERMSIG(status) };
            }
            continue;
        }
        if !unsafe { libc::WIFSTOPPED(status) } {
            continue;
        }
        total_stops += 1;
        let cont = |p: i32, sign: i32| unsafe {
            libc::ptrace(
                libc::PTRACE_CONT,
                p,
                core::ptr::null_mut::<c_void>(),
                sign as *mut c_void,
            )
        };
        let sig = unsafe { libc::WSTOPSIG(status) };
        let event = (status >> 16) as u32;
        if debug && event != 0 {
            sup_log_dec("[trace] event=", event as i64);
        }
        if debug {
            sup_log_dec("[trace] stop pid-sig=", sig as i64);
        }
        if event == libc::PTRACE_EVENT_SECCOMP as u32 {
            if let Some(t) = trace.as_ref() {
                crate::engine_trace::handle_seccomp(pid, t);
            }
            stop_pending = None;
            cont(pid, 0);
            continue;
        }
        if event == libc::PTRACE_EVENT_EXEC as u32 {
            if let Some(t) = trace.as_mut() {
                t.on_exec(pid);
            }
            stop_pending = None;
            cont(pid, 0);
            continue;
        }
        if sig == libc::SIGTRAP {
            if !options_done && pid == main_guest {
                if let Some(t) = trace.as_mut() {
                    t.ensure_options(pid);
                } else {
                    // Trace forks/clones from now on (grandchildren traps).
                    unsafe {
                        libc::ptrace(
                            libc::PTRACE_SETOPTIONS,
                            pid,
                            core::ptr::null_mut::<c_void>(),
                            (libc::PTRACE_O_TRACECLONE
                                | libc::PTRACE_O_TRACEFORK
                                | libc::PTRACE_O_TRACEVFORK) as *mut c_void,
                        )
                    };
                }
                options_done = true;
            }
            if let Some(t) = trace.as_mut() {
                t.ensure_scratch(pid);
            }
            stop_pending = None;
            cont(pid, 0);
            continue;
        }
        if sig == libc::SIGSYS {
            #[repr(C)]
            struct Regs {
                v: [u64; 34],
            }
            let mut regs = Regs { v: [0; 34] };
            let mut iov = libc::iovec {
                iov_base: &mut regs as *mut Regs as *mut c_void,
                iov_len: core::mem::size_of::<Regs>(),
            };
            let get = unsafe {
                libc::ptrace(
                    libc::PTRACE_GETREGSET,
                    pid,
                    1usize as *mut c_void,
                    &mut iov as *mut libc::iovec as *mut c_void,
                )
            };
            let mut handled = false;
            if get == 0 {
                let nr = regs.v[nr_i] as i64;
                if debug {
                    sup_log_dec("[trace] SIGSYS nr=", nr);
                }
                if nr == NR_ROBUST {
                    // Swap to getpid; let the svc execute harmlessly.
                    regs.v[nr_i] = NR_GETPID as u64;
                    let mut iov2 = libc::iovec {
                        iov_base: &mut regs as *mut Regs as *mut c_void,
                        iov_len: core::mem::size_of::<Regs>(),
                    };
                    handled = unsafe {
                        libc::ptrace(
                            libc::PTRACE_SETREGSET,
                            pid,
                            1usize as *mut c_void,
                            &mut iov2 as *mut libc::iovec as *mut c_void,
                        )
                    } == 0;
                } else if nr == 435 {
                    // clone3 -> clone translation in registers.
                    // clone_args layout: flags(0) pidfd(8) child_tid(16)
                    // parent_tid(24) exit_signal(32) stack(40)
                    // stack_size(48) tls(56) ... (u64 words)
                    let base = regs.v[0];
                    let mut words = [0u64; 9];
                    for i in 0..9usize {
                        let v = unsafe {
                            libc::ptrace(
                                libc::PTRACE_PEEKDATA,
                                pid,
                                (base as *mut c_void).add(i * 8),
                                core::ptr::null_mut::<c_void>(),
                            )
                        };
                        words[i] = v as u64;
                    }
                    let flags = words[0] | (words[4] & 0xff);
                    let stack_top = if words[6] != 0 {
                        words[5].wrapping_add(words[6])
                    } else {
                        words[5]
                    };
                    regs.v[ret_i] = flags;
                    #[cfg(target_arch = "aarch64")]
                    {
                        regs.v[1] = stack_top;
                        regs.v[2] = words[3];
                        regs.v[3] = words[2];
                        regs.v[4] = words[7];
                    }
                    #[cfg(target_arch = "x86_64")]
                    {
                        // clone(rdi=flags, rsi=stack, rdx=ptid, r10=ctid, r8=tls)
                        // regs indices: rdi=5? user_regs x86_64: r15..r12,rbp,rbx,r11,r10,r9,r8 =
                        // indices 0..9, rax=10, rcx=11, rdx=12, rsi=13, rdi=14
                        regs.v[14] = flags;
                        regs.v[13] = stack_top;
                        regs.v[12] = words[3];
                        regs.v[9] = words[2];
                        regs.v[8] = words[7];
                    }
                    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
                    {
                        regs.v[1] = stack_top;
                        regs.v[2] = words[3];
                        regs.v[3] = words[2];
                        regs.v[4] = words[7];
                    }
                    regs.v[nr_i] = NR_CLONE as u64;
                    let mut iov2 = libc::iovec {
                        iov_base: &mut regs as *mut Regs as *mut c_void,
                        iov_len: core::mem::size_of::<Regs>(),
                    };
                    handled = unsafe {
                        libc::ptrace(
                            libc::PTRACE_SETREGSET,
                            pid,
                            1usize as *mut c_void,
                            &mut iov2 as *mut libc::iovec as *mut c_void,
                        )
                    } == 0;
                } else if nr == NR_RSEQ || nr == 437 {
                    regs.v[ret_i] = (-38i64) as u64;
                    regs.v[pc_i] += if cfg!(target_arch = "x86_64") { 2 } else { 4 };
                    let mut iov2 = libc::iovec {
                        iov_base: &mut regs as *mut Regs as *mut c_void,
                        iov_len: core::mem::size_of::<Regs>(),
                    };
                    handled = unsafe {
                        libc::ptrace(
                            libc::PTRACE_SETREGSET,
                            pid,
                            1usize as *mut c_void,
                            &mut iov2 as *mut libc::iovec as *mut c_void,
                        )
                    } == 0;
                } else {
                    regs.v[ret_i] = (-38i64) as u64;
                    regs.v[pc_i] += if cfg!(target_arch = "x86_64") { 2 } else { 4 };
                    let mut iov2 = libc::iovec {
                        iov_base: &mut regs as *mut Regs as *mut c_void,
                        iov_len: core::mem::size_of::<Regs>(),
                    };
                    handled = unsafe {
                        libc::ptrace(
                            libc::PTRACE_SETREGSET,
                            pid,
                            1usize as *mut c_void,
                            &mut iov2 as *mut libc::iovec as *mut c_void,
                        )
                    } == 0;
                }
            }
            stop_pending = None;
            if handled {
                cont(pid, 0);
            } else {
                cont(pid, sig);
            }
            continue;
        }
        if sig == libc::SIGSTOP && pid == main_guest && !options_done {
            if let Some(t) = trace.as_mut() {
                t.ensure_options(pid);
                options_done = true;
                cont(pid, 0);
                continue;
            }
        }
        if sig == libc::SIGSTOP
            || sig == libc::SIGTSTP
            || sig == libc::SIGTTIN
            || sig == libc::SIGTTOU
        {
            if stop_pending == Some((pid, sig)) {
                stop_pending = None;
                cont(pid, 0);
                unsafe { libc::kill(pid, libc::SIGCONT) };
            } else {
                stop_pending = Some((pid, sig));
                cont(pid, sig);
            }
            continue;
        }
        if sig == libc::SIGSEGV
            && (debug || std::env::var_os("RUSTOOT_NATIVE_DEBUG").is_some())
        {
            #[repr(C)]
            struct Regs {
                v: [u64; 34],
            }
            let mut regs = Regs { v: [0; 34] };
            let mut iov = libc::iovec {
                iov_base: &mut regs as *mut Regs as *mut c_void,
                iov_len: core::mem::size_of::<Regs>(),
            };
            let mut si: libc::siginfo_t = unsafe { core::mem::zeroed() };
            if unsafe {
                libc::ptrace(
                    libc::PTRACE_GETSIGINFO,
                    pid,
                    core::ptr::null_mut::<c_void>(),
                    &mut si as *mut libc::siginfo_t as *mut c_void,
                )
            } == 0
            {
                let addr = unsafe { *((&si as *const libc::siginfo_t as *const u8).add(16) as *const usize) };
                sup_log_hex("[trace] SIGSEGV addr=", addr as u64);
                sup_log_hex("[trace] SIGSEGV code=", si.si_code as u64);
            }
            if unsafe {
                libc::ptrace(
                    libc::PTRACE_GETREGSET,
                    pid,
                    1usize as *mut c_void,
                    &mut iov as *mut libc::iovec as *mut c_void,
                )
            } == 0
            {
                sup_log_hex("[trace] SIGSEGV pc=", regs.v[pc_i]);
                sup_log_hex("[trace] SIGSEGV sp=", regs.v[sp_i]);
                #[cfg(target_arch = "aarch64")]
                sup_log_hex("[trace] SIGSEGV lr=", regs.v[30]);
                #[cfg(target_arch = "aarch64")]
                {
                    sup_log_hex("[trace] SIGSEGV x0=", regs.v[0]);
                    sup_log_hex("[trace] SIGSEGV x21=", regs.v[21]);
                    sup_log_hex("[trace] SIGSEGV x22=", regs.v[22]);
                    sup_log_hex("[trace] SIGSEGV x23=", regs.v[23]);
                    let pc = regs.v[pc_i];
                    if let Ok(maps) = std::fs::read_to_string(format!("/proc/{pid}/maps")) {
                        for line in maps.lines() {
                            let range = match line.split_whitespace().next() { Some(r) => r, None => continue };
                            let (lo, hi) = match range.split_once('-') { Some(v) => v, None => continue };
                            let lo = u64::from_str_radix(lo, 16).unwrap_or(0);
                            let hi = u64::from_str_radix(hi, 16).unwrap_or(0);
                            if pc >= lo && pc < hi {
                                sup_write("[trace] SIGSEGV pc-map: ");
                                sup_write(line);
                                sup_write("\n");
                                break;
                            }
                        }
                    }
                }
                #[cfg(target_arch = "x86_64")]
                {
                    sup_log_hex("[trace] SIGSEGV rbp=", regs.v[4]);
                    sup_log_hex("[trace] SIGSEGV rbx=", regs.v[5]);
                    sup_log_hex("[trace] SIGSEGV r15=", regs.v[0]);
                    sup_log_hex("[trace] SIGSEGV r14=", regs.v[1]);
                    sup_log_hex("[trace] SIGSEGV r13=", regs.v[2]);
                    sup_log_hex("[trace] SIGSEGV r12=", regs.v[3]);
                    sup_log_hex("[trace] SIGSEGV rsi=", regs.v[13]);
                    sup_log_hex("[trace] SIGSEGV rdi=", regs.v[14]);
                    sup_log_hex("[trace] SIGSEGV rdx=", regs.v[12]);
                    sup_log_hex("[trace] SIGSEGV rax=", regs.v[10]);
                    for (tag, addr_i) in [("ret", 19usize), ("envarr", 0usize), ("enventry", 4usize)] {
                        let w = unsafe {
                            libc::ptrace(
                                libc::PTRACE_PEEKDATA,
                                pid,
                                regs.v[addr_i] as *mut c_void,
                                core::ptr::null_mut::<c_void>(),
                            )
                        };
                        sup_log_hex(&format!("[trace] {tag}="), w as u64);
                    }
                }
            }
        }
        stop_pending = None;
        cont(pid, sig);
    }
}

/// Untraced supervisor wait (TRACEME unavailable): plain waitpid on
/// the main guest only, forwarding recorded signals.
fn sup_wait_plain(main_guest: i32) -> i32 {
    loop {
        let mut status: libc::c_int = 0;
        let w = unsafe { libc::waitpid(main_guest, &mut status, 0) };
        if w < 0 {
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if e == libc::EINTR {
                let sig = SUP_PENDING.swap(0, std::sync::atomic::Ordering::SeqCst);
                if sig != 0 {
                    unsafe { libc::kill(main_guest, sig) };
                }
                continue;
            }
            return 1;
        }
        if unsafe { libc::WIFEXITED(status) } {
            return unsafe { libc::WEXITSTATUS(status) };
        }
        if unsafe { libc::WIFSIGNALED(status) } {
            return 128 + unsafe { libc::WTERMSIG(status) };
        }
    }
}

fn sup_wait(guest: i32, traced: bool, debug: bool, trace: Option<crate::engine_trace::TraceCtx>) -> i32 {
    if traced {
        sup_wait_traced(guest, debug, trace)
    } else {
        sup_wait_plain(guest)
    }
}

/// Spawn a guest under the dedicated supervisor process.
/// `program` is the host path to exec; `argv[0]` is the child's argv0.
/// Returns the guest exit code.
pub async fn spawn_supervised(
    program: &Path,
    argv: &[String],
    env: &[(String, String)],
    cwd_host: &Path,
    seccomp: &SeccompProfileName,
    native: Option<crate::native_loader::NativeRequest>,
    trace: Option<crate::engine_trace::TraceConfig>,
) -> Result<i32> {
    use std::ffi::CString;
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::sync::Arc;

    // Full environment (curated guest env + proxy passthrough).
    let mut full_env: Vec<(String, String)> = env.to_vec();
    for var in ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "no_proxy", "NO_PROXY"] {
        if let Ok(v) = std::env::var(var) {
            full_env.push((var.to_string(), v));
        }
    }

    let prog_c = CString::new(program.as_os_str().as_encoded_bytes())
        .map_err(|_| anyhow::anyhow!("program path contains NUL"))?;
    let cwd_c = CString::new(cwd_host.as_os_str().as_encoded_bytes())
        .map_err(|_| anyhow::anyhow!("cwd contains NUL"))?;
    let argv_owned: Vec<CString> = argv
        .iter()
        .map(|a| CString::new(a.clone()).unwrap_or_default())
        .collect();
    let env_owned: Vec<CString> = full_env
        .iter()
        .map(|(k, v)| CString::new(format!("{k}={v}")).unwrap_or_default())
        .collect();

    let seccomp_prog: Option<seccompiler::BpfProgram> =
        if matches!(seccomp, SeccompProfileName::Off) {
            None
        } else {
            Some(
                crate::seccomp::build_program(seccomp)
                    .map_err(|e| anyhow::anyhow!("seccomp build failed: {e}"))?,
            )
        };
    let strict = matches!(seccomp, SeccompProfileName::Strict);
    let debug = std::env::var_os("RUSTOOT_TRACE_DEBUG").is_some();

    let sup_pid = Arc::new(AtomicI32::new(0));

    // Signal forwarding -> supervisor pid (it forwards to the guest).
    #[cfg(unix)]
    let forward_handles: Vec<tokio::task::AbortHandle> = {
        let mut handles = Vec::new();
        {
            use tokio::signal::unix::{signal, SignalKind};
            let kinds: [(SignalKind, i32); 4] = [
                (SignalKind::interrupt(), libc::SIGINT),
                (SignalKind::terminate(), libc::SIGTERM),
                (SignalKind::hangup(), libc::SIGHUP),
                (SignalKind::quit(), libc::SIGQUIT),
            ];
            for (kind, signo) in kinds {
                if let Ok(mut stream) = signal(kind) {
                    let shared = sup_pid.clone();
                    handles.push(
                        tokio::spawn(async move {
                            while stream.recv().await.is_some() {
                                let pid = shared.load(Ordering::SeqCst);
                                if pid > 0 {
                                    unsafe { libc::kill(pid, signo) };
                                }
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

    let sup_for_blocking = sup_pid.clone();
    let joined = tokio::task::spawn_blocking(move || -> i32 {
        use std::os::raw::c_void;
        // Pointers valid across fork (COW snapshot of this thread).
        let argv_ptrs: Vec<*const libc::c_char> = argv_owned
            .iter()
            .map(|c| c.as_ptr())
            .chain(core::iter::once(core::ptr::null()))
            .collect();
        let env_ptrs: Vec<*const libc::c_char> = env_owned
            .iter()
            .map(|c| c.as_ptr())
            .chain(core::iter::once(core::ptr::null()))
            .collect();

        // Pipes: sync (guest -> supervisor traced byte),
        // result (supervisor -> us guest exit code),
        // err (guest -> supervisor native-loader failure marker).
        let mut sync_fds = [0i32; 2];
        let mut res_fds = [0i32; 2];
        let mut err_fds = [0i32; 2];
        if unsafe { libc::pipe2(sync_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0
            || unsafe { libc::pipe2(res_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0
            || unsafe { libc::pipe2(err_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0
        {
            return 1;
        }
        let sup = unsafe { libc::fork() };
        if sup < 0 {
            return 1;
        }
        if sup == 0 {
            // ---- supervisor process (single-threaded from here) ----
            sup_install_handlers();
            let mut attempt_native = native.is_some();
            let trace_enabled = trace.is_some();
            let mut trace_ctx = trace.map(crate::engine_trace::TraceCtx::new);
            let code = loop {
                let guest = unsafe { libc::fork() };
                if guest == 0 {
                    // ---- guest child: raw syscalls only until exec ----
                    let tr = unsafe {
                        libc::ptrace(
                            libc::PTRACE_TRACEME,
                            0,
                            core::ptr::null_mut::<c_void>(),
                            core::ptr::null_mut::<c_void>(),
                        )
                    };
                    let byte: u8 = if tr == 0 { b'T' } else { b'F' };
                    unsafe {
                        libc::write(sync_fds[1], &byte as *const u8 as *const c_void, 1);
                        libc::close(sync_fds[0]);
                        libc::close(res_fds[0]);
                        libc::close(res_fds[1]);
                        libc::chdir(cwd_c.as_ptr());
                    }
                    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
                    if trace_enabled {
                        let r = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
                        if r != 0 {
                            sup_write("rustoot: trace: PR_SET_NO_NEW_PRIVS failed\n");
                            unsafe { libc::_exit(125) };
                        }
                        // Stop once so the supervisor can enable
                        // PTRACE_O_TRACESECCOMP before execve is
                        // filtered. Without this the first filtered
                        // execve would become SIGSYS.
                        unsafe { libc::raise(libc::SIGSTOP) };
                        if let Err(e) = crate::engine_trace::install_filter() {
                            let mut buf = String::from("rustoot: trace filter install failed: ");
                            buf.push_str(&format!("{e}\n"));
                            sup_write(&buf);
                            unsafe { libc::_exit(125) };
                        }
                    } else if let Some(prog) = &seccomp_prog {
                        let r = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
                        if r != 0 {
                            if strict {
                                sup_write("rustoot: seccomp strict: PR_SET_NO_NEW_PRIVS failed\n");
                                unsafe { libc::_exit(125) };
                            }
                            sup_write("rustoot: warning: PR_SET_NO_NEW_PRIVS failed; seccomp not applied\n");
                        } else if let Err(e) = seccompiler::apply_filter(prog) {
                            if strict {
                                let mut buf = String::from("rustoot: seccomp strict install failed: ");
                                buf.push_str(&format!("{e}\n"));
                                sup_write(&buf);
                                unsafe { libc::_exit(125) };
                            }
                            let mut buf = String::from("rustoot: warning: seccomp not applied: ");
                            buf.push_str(&format!("{e}\n"));
                            sup_write(&buf);
                        }
                    }
                    if attempt_native {
                        if let Some(nreq) = &native {
                            match crate::native_loader::enter(nreq) {
                                Ok(()) => unsafe { libc::_exit(126) },
                                Err(e) => {
                                    let mut buf = String::from("rustoot: native loader failed, falling back: ");
                                    buf.push_str(&e);
                                    buf.push('\n');
                                    sup_write(&buf);
                                    unsafe {
                                        libc::write(err_fds[1], b"E".as_ptr() as *const c_void, 1);
                                        libc::_exit(125);
                                    }
                                }
                            }
                        }
                    }
                    unsafe {
                        libc::execve(prog_c.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr());
                    }
                    let err = std::io::Error::last_os_error();
                    let mut buf = String::from("rustoot: execve failed: ");
                    buf.push_str(&format!("{err}\n"));
                    sup_write(&buf);
                    unsafe { libc::_exit(127) };
                }
                if guest < 0 {
                    break 1;
                }
                // Supervisor: read traced byte from this guest attempt.
                let mut byte = [0u8; 1];
                let n = unsafe { libc::read(sync_fds[0], byte.as_mut_ptr() as *mut c_void, 1) };
                let traced = n == 1 && byte[0] == b'T';
                let c = sup_wait(guest, traced, debug, trace_ctx.take());
                if attempt_native && c == 125 {
                    // Native loader pre-jump failure? Respawn via interp.
                    let mut pfd = libc::pollfd {
                        fd: err_fds[0],
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let pr = unsafe { libc::poll(&mut pfd, 1, 200) };
                    let mut is_err = false;
                    if pr > 0 {
                        let mut eb = [0u8; 1];
                        let nr = unsafe { libc::read(err_fds[0], eb.as_mut_ptr() as *mut c_void, 1) };
                        is_err = nr == 1 && eb[0] == b'E';
                    }
                    if is_err {
                        sup_write("rustoot: native loader declined, using interp\n");
                        attempt_native = false;
                        continue;
                    }
                }
                break c;
            };
            let le = code.to_le_bytes();
            unsafe {
                libc::close(sync_fds[0]);
                libc::close(sync_fds[1]);
                libc::close(err_fds[0]);
                libc::close(err_fds[1]);
                let mut off = 0;
                while off < 4 {
                    let w = libc::write(res_fds[1], le[off..].as_ptr() as *const c_void, 4 - off);
                    if w <= 0 {
                        break;
                    }
                    off += w as usize;
                }
                libc::close(res_fds[1]);
                libc::_exit(0);
            }
        }
        // ---- parent (blocking thread) ----
        sup_for_blocking.store(sup, Ordering::SeqCst);
        unsafe {
            libc::close(sync_fds[0]);
            libc::close(sync_fds[1]);
            libc::close(err_fds[0]);
            libc::close(err_fds[1]);
            libc::close(res_fds[1]);
        }
        let mut code_buf = [0u8; 4];
        let mut got = 0usize;
        while got < 4 {
            let n = unsafe { libc::read(res_fds[0], code_buf[got..].as_mut_ptr() as *mut c_void, 4 - got) };
            if n <= 0 {
                break;
            }
            got += n as usize;
        }
        unsafe { libc::close(res_fds[0]) };
        // Best-effort reap of the supervisor (exit code already in pipe).
        let mut st: libc::c_int = 0;
        unsafe { libc::waitpid(sup, &mut st, libc::WNOHANG) };
        if got == 4 {
            i32::from_le_bytes(code_buf)
        } else {
            1
        }
    })
    .await;

    for h in &forward_handles {
        h.abort();
    }
    match joined {
        Ok(code) => Ok(code),
        Err(_) => Ok(1),
    }
}
