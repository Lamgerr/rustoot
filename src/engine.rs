//! Engine selection and the tokio process supervisor.
//!
//! Selection order:
//!   1. namespace engine when the kernel allows it (rooted/permissive),
//!   2. proot fallback otherwise (stock Android — the common case),
//! with RUSTOOT_FORCE_PROOT / RUSTOOT_FORCE_NS / config overrides.
//! The proot supervisor runs on tokio: it spawns the child with
//! inherited stdio, forwards SIGINT/SIGTERM/SIGHUP/SIGQUIT, and
//! propagates the exact exit status (128+n for signals).

use crate::config::{Config, SeccompProfileName};
use crate::doctor;
use crate::engine_namespace::{self, NamespaceSpec, PreExec};
use crate::engine_proot::{self, Bind, ProotSpec};
use crate::state::DistroMeta;
use anyhow::{Context, Result};
use std::path::PathBuf;
use std::process::Stdio;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineKind {
    Namespace,
    Proot,
}

impl EngineKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Namespace => "namespace",
            Self::Proot => "proot",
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
    /// true when the user explicitly passed --seccomp (controls the
    /// proot-mode advisory so default runs stay quiet).
    pub seccomp_explicit: bool,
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
    if cfg.force_proot || env_flag("RUSTOOT_FORCE_PROOT") {
        return EngineKind::Proot;
    }
    if cfg.force_namespace || env_flag("RUSTOOT_FORCE_NS") {
        return EngineKind::Namespace;
    }
    if doctor::namespaces_available() {
        EngineKind::Namespace
    } else {
        EngineKind::Proot
    }
}

/// Execute a guest command. Returns the guest exit code.
pub async fn execute(req: RunRequest, cfg: &Config) -> Result<i32> {
    // Ensure the guest working directory exists (host side) for proot;
    // the namespace engine also creates it after pivot_root.
    let _ = std::fs::create_dir_all(req.rootfs_host.join(req.guest_cwd.trim_start_matches('/')));

    let hostname = format!("rustoot-{}", req.meta.name);
    let env = guest_env(&req.meta, &hostname, &req.extra_env, &req.user);
    let kind = select_engine(cfg);

    // ELF preflight for direct commands (both engines benefit: clear
    // architecture errors instead of kernel Exec-format noise).
    if !req.argv.is_empty() {
        preflight_elf(&req)?;
    }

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
                    log::warn!("namespace engine could not start guest ({message}); falling back to proot");
                    eprintln!("rustoot: namespace engine unavailable ({message}); using proot fallback");
                    run_proot(&req, &env).await
                }
                Err(PreExec { message, .. }) => {
                    anyhow::bail!("namespace engine failed before exec: {message}");
                }
            }
        }
        EngineKind::Proot => run_proot(&req, &env).await,
    }
}

fn preflight_elf(req: &RunRequest) -> Result<()> {
    // Resolve argv[0] inside the rootfs jail when it is a path or a
    // PATH-resolvable name; unresolvable names are left to exec to report.
    let prog = &req.argv[0];
    let host_path: Option<PathBuf> = if prog.contains('/') {
        let guest_abs = if prog.starts_with('/') { prog.clone() } else { format!("/{}", prog.trim_start_matches("./")) };
        let jail = crate::pathjail::Jail::open_root(&req.rootfs_host).ok();
        jail.and_then(|j| j.lexical_join(&guest_abs).ok())
    } else {
        // search guest PATH through the index-free jail check
        let mut found = None;
        for dir in ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"] {
            let cand = format!("{dir}/{prog}");
            if req.rootfs_host.join(cand.trim_start_matches('/')).is_file() {
                found = Some(req.rootfs_host.join(cand.trim_start_matches('/')));
                break;
            }
        }
        found
    };
    let Some(host_path) = host_path else {
        return Ok(());
    };
    if let Ok(Some(info)) = crate::elfcheck::inspect(&host_path) {
        if let Some(why) = crate::elfcheck::incompatibility(&info) {
            anyhow::bail!("cannot run '{}' in distro '{}': {why} (binary: {})", prog, req.meta.name, host_path.display());
        }
    }
    Ok(())
}

async fn run_proot(req: &RunRequest, env: &[(String, String)]) -> Result<i32> {
    let proot_bin = doctor::find_on_path("proot")
        .ok_or_else(|| anyhow::anyhow!("proot binary not found on PATH; install with `pkg install proot` (namespace engine is unavailable on this kernel)"))?;

    if req.seccomp_explicit && !matches!(req.seccomp, SeccompProfileName::Off) {
        eprintln!(
            "rustoot: warning: seccomp profile '{}' is not applied in proot fallback mode (guest syscalls reach proot's tracer); use the namespace engine (rooted/permissive kernel) for kernel-enforced filtering",
            req.seccomp.as_str()
        );
    }

    let fake_id = format!("{}:{}", req.user.uid, req.user.gid);
    let args = engine_proot::build_proot_args(&ProotSpec {
        rootfs: &req.rootfs_host,
        guest_cwd: &req.guest_cwd,
        guest_shell: &req.meta.shell,
        fake_id: &fake_id,
        argv: &req.argv,
        binds: &req.binds,
    });

    let mut cmd = tokio::process::Command::new(&proot_bin);
    cmd.args(&args)
        .env_clear()
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    for (k, v) in env {
        cmd.env(k, v);
    }
    // Host-side environment the guest legitimately inherits beyond the
    // curated set above (proxy settings, CA bundles for curl/apt).
    for var in ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "no_proxy", "NO_PROXY"] {
        if let Ok(v) = std::env::var(var) {
            cmd.env(var, v);
        }
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning {} (proot fallback)", proot_bin.display()))?;

    // Signal forwarding: one tokio task per signal kind translates
    // supervisor signals (Ctrl-C, SIGTERM, ...) to the proot child pid
    // with the *same* signal number, preserving guest exit semantics.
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

    let status = child.wait().await.context("waiting for proot child")?;
    for h in &forward_handles {
        h.abort();
    }
    Ok(match status.code() {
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
    })
}

