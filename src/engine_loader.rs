//! Userspace loader engine: no ptrace, no proot, no namespaces needed.
//!
//! Flow: goblin-plan the guest binary (interpreter + DT_NEEDED
//! resolution) -> spawn the guest interpreter (or the binary itself
//! when static) under the tokio supervisor with
//! LD_PRELOAD=librustoot_shim.so, LD_LIBRARY_PATH=<host lib dirs>,
//! RUSTOOT_ROOTFS and a curated guest environment. The guest ld.so
//! loads the guest libc; guest libc calls then pass through the shim
//! for path translation. Everything runs as an ordinary userspace
//! process — exactly what stock Android permits.

use crate::elfload::{self, PlanKind};
use crate::engine::RunRequest;
use anyhow::{Context, Result};
use std::path::PathBuf;

pub fn shim_required_error() -> String {
    "loader: librustoot_shim.so not found. Install the release pair \
     (rustoot + librustoot_shim.so side by side), set RUSTOOT_SHIM, or \
     place it in $PREFIX/lib/rustoot/".to_string()
}

/// Execute via the userspace loader. Returns the guest exit code.
pub async fn run_loader(req: &RunRequest, env: &[(String, String)]) -> Result<i32> {
    // Login shell / single-string shell command synthesis (same argv
    // semantics as namespace mode, planned through the loader).
    let argv: Vec<String> = if req.argv.is_empty() {
        let shell = req.meta.shell.clone();
        let base = shell.rsplit('/').next().unwrap_or("sh");
        if base == "bash" || base == "zsh" {
            vec![shell, "-l".to_string()]
        } else {
            vec![shell]
        }
    } else if req.argv.len() == 1 && needs_shell_str(&req.argv[0]) {
        vec!["/bin/sh".to_string(), "-c".to_string(), req.argv[0].clone()]
    } else {
        req.argv.clone()
    };

    let plan = elfload::plan(&req.rootfs_host, &argv, &req.guest_cwd)
        .with_context(|| format!("loader: planning guest command in '{}'", req.meta.name))?;

    let mut cmd_env: Vec<(String, String)> = env.to_vec();
    // Logical guest cwd + host translation roots for the shim.
    cmd_env.push(("RUSTOOT_ROOTFS".into(), req.rootfs_host.display().to_string()));
    cmd_env.push(("RUSTOOT_GUEST_CWD".into(), req.guest_cwd.clone()));
    cmd_env.push(("RUSTOOT_GUEST_UID".into(), req.user.uid.to_string()));
    cmd_env.push(("RUSTOOT_GUEST_GID".into(), req.user.gid.to_string()));
    cmd_env.push(("RUSTOOT_GUEST_SHELL".into(), req.meta.shell.clone()));
    if let Ok(home) = std::env::var("HOME") {
        cmd_env.push(("RUSTOOT_HOST_HOME".into(), home));
    }
    for key in ["RUSTOOT_SHIM_DEBUG", "RUSTOOT_NATIVE_DEBUG"] {
        if let Ok(v) = std::env::var(key) {
            cmd_env.push((key.into(), v));
        }
    }

    // Mode selection: interp+shim (guest ld.so) is the default: broad
    // compatibility and ~zero per-syscall ptrace stops.
    // RUSTOOT_LOADER=native opts into the experimental custom loader.
    // RUSTOOT_LOADER=trace selects the selective seccomp-TRACE engine.
    let loader_env = std::env::var("RUSTOOT_LOADER").unwrap_or_default();
    // The TRACE engine cannot translate every path a dynamic glibc
    // program needs; keep it for static binaries unless the user
    // explicitly opts in to the experimental dynamic path.
    let trace_requested = loader_env == "trace";
    let trace_dynamic = std::env::var_os("RUSTOOT_TRACE_DYNAMIC").is_some();
    let trace_mode = trace_requested
        && (matches!(&plan.kind, PlanKind::Static) || trace_dynamic);
    let is_musl = is_musl_plan(&plan);
    let want_native = !is_musl
        && !matches!(plan.kind, PlanKind::Static)
        && loader_env == "native";
    let mut native_req: Option<crate::native_loader::NativeRequest> = None;
    let mut trace_cfg: Option<crate::engine_trace::TraceConfig> = None;

    match &plan.kind {
        PlanKind::Static => {
            // No ld.so, no shim: exec the host path directly. Static
            // path translation requires the trace engine.
            if trace_mode {
                trace_cfg = Some(crate::engine_trace::TraceConfig {
                    rootfs: req.rootfs_host.clone(),
                    guest_cwd: req.guest_cwd.clone(),
                });
            } else {
                eprintln!("rustoot: static binary runs without path translation; use RUSTOOT_LOADER=trace (Phase E)");
            }
            remove_keys(&mut cmd_env, &["LD_PRELOAD", "LD_LIBRARY_PATH"]);
        }
        PlanKind::Dynamic { .. } | PlanKind::Script { .. } => {
            if trace_mode {
                remove_keys(&mut cmd_env, &["LD_PRELOAD"]);
                let mut lib_dirs: Vec<PathBuf> = plan.lib_dirs_host.clone();
                if let PlanKind::Dynamic { resolved_libs, .. } = &plan.kind {
                    for lib in resolved_libs {
                        if let Some(parent) = lib.parent() {
                            if !lib_dirs.contains(&parent.to_path_buf()) {
                                lib_dirs.push(parent.to_path_buf());
                            }
                        }
                    }
                }
                let ld_path = lib_dirs
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(":");
                cmd_env.push(("LD_LIBRARY_PATH".into(), ld_path));
                trace_cfg = Some(crate::engine_trace::TraceConfig {
                    rootfs: req.rootfs_host.clone(),
                    guest_cwd: req.guest_cwd.clone(),
                });
            } else {
            let shim = elfload::find_shim().ok_or_else(|| anyhow::anyhow!(shim_required_error()))?;
            if want_native {
                // Native loader maps the shim itself as a preload
                // object; no LD_PRELOAD env needed.
                let mut lib_dirs: Vec<PathBuf> = plan.lib_dirs_host.clone();
                if let PlanKind::Dynamic { resolved_libs, .. } = &plan.kind {
                    for lib in resolved_libs {
                        if let Some(parent) = lib.parent() {
                            if !lib_dirs.contains(&parent.to_path_buf()) {
                                lib_dirs.push(parent.to_path_buf());
                            }
                        }
                    }
                }
                let ld_path = lib_dirs
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(":");
                cmd_env.push(("LD_LIBRARY_PATH".into(), ld_path));
                if let Some(soname) = guest_libc_soname(&plan) {
                    cmd_env.push(("RUSTOOT_GUEST_LIBC_PATH".into(), soname));
                }
                native_req = Some(crate::native_loader::NativeRequest {
                    rootfs: req.rootfs_host.clone(),
                    guest_prog: plan.guest_program.clone(),
                    // Native loader jumps directly to the guest binary -
                    // argv[0] = guest program, rest = user args. No host
                    // path needed (that's an ld.so convention).
                    argv: std::iter::once(plan.guest_program.clone())
                        .chain(argv.iter().skip(1).cloned())
                        .collect(),
                    env: cmd_env.clone(),
                    shim: Some(shim),
                    guest_uid: req.user.uid,
                    guest_gid: req.user.gid,
                    guest_cwd: req.guest_cwd.clone(),
                });
            } else {
                cmd_env.push(("LD_PRELOAD".into(), shim.display().to_string()));
                if let Some(soname) = guest_libc_soname(&plan) {
                    cmd_env.push(("RUSTOOT_GUEST_LIBC_PATH".into(), soname));
                }
                let mut lib_dirs: Vec<PathBuf> = plan.lib_dirs_host.clone();
                if let PlanKind::Dynamic { resolved_libs, .. } = &plan.kind {
                    for lib in resolved_libs {
                        if let Some(parent) = lib.parent() {
                            if !lib_dirs.contains(&parent.to_path_buf()) {
                                lib_dirs.push(parent.to_path_buf());
                            }
                        }
                    }
                }
                let ld_path = lib_dirs
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(":");
                cmd_env.push(("LD_LIBRARY_PATH".into(), ld_path));
            }
            }
        }
    }

    let cwd_host = req
        .rootfs_host
        .join(req.guest_cwd.trim_start_matches('/'));
    let _ = std::fs::create_dir_all(&cwd_host);

    crate::engine::spawn_supervised(&plan.host_program, &plan.argv, &cmd_env, &cwd_host, &req.seccomp, native_req, trace_cfg).await
}


/// Soname of the guest libc (for shim handle-scoped dlsym):
/// the resolved libc from DT_NEEDED, else the interpreter itself
/// (musl's ld.so *is* its libc; its soname is libc.musl-*).
fn guest_libc_soname(plan: &crate::elfload::ExecPlan) -> Option<String> {
    let is_libc = |p: &PathBuf| {
        let n = p
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        n.starts_with("libc.musl") || n == "libc.so.6" || n.starts_with("libc-")
    };
    let base = |p: &PathBuf| {
        p.file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default()
    };
    if let PlanKind::Dynamic { resolved_libs, interp_host, .. } = &plan.kind {
        if let Some(lib) = resolved_libs.iter().find(|p| is_libc(p)) {
            return Some(base(lib));
        }
        return Some(base(interp_host));
    }
    if let PlanKind::Script { interp_host, .. } = &plan.kind {
        return Some(base(interp_host));
    }
    None
}


fn is_musl_plan(plan: &crate::elfload::ExecPlan) -> bool {
    match &plan.kind {
        crate::elfload::PlanKind::Dynamic { interp_guest, resolved_libs, .. } => {
            interp_guest.contains("musl")
                || resolved_libs.iter().any(|p| {
                    p.file_name()
                        .map(|f| f.to_string_lossy().contains("musl"))
                        .unwrap_or(false)
                })
        }
        crate::elfload::PlanKind::Script { interp_guest, .. } => {
            interp_guest.contains("musl")
        }
        crate::elfload::PlanKind::Static => false,
    }
}

fn remove_keys(env: &mut Vec<(String, String)>, keys: &[&str]) {
    env.retain(|(k, _)| !keys.contains(&k.as_str()));
}

fn needs_shell_str(s: &str) -> bool {
    s.contains(' ')
        || s.contains('\t')
        || s.contains('|')
        || s.contains(';')
        || s.contains('>')
        || s.contains('<')
        || s.contains('$')
}
