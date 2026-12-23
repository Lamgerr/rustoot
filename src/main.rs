//! rustoot — rootless Linux environment engine for Android (Termux).
//!
//! Hybrid Kernel Model (see CONCEPT.md):
//!  * `openat2(RESOLVE_BENEATH)` path jail for all host-side rootfs
//!    access (native on kernel >= 5.6, emulated with containment
//!    checks on older kernels such as Android's 4.19),
//!  * seccomp-bpf profiles (seccompiler) installed in the guest just
//!    before exec in namespace mode,
//!  * namespace engine (clone + user/mount/pid/uts/ipc/net namespaces,
//!    pivot_root, overlayfs) where the kernel permits it,
//!  * userspace loader engine (ELF interpreter exec + LD_PRELOAD
//!    shim path translation) on stock Android kernels that block
//!    unprivileged namespaces — no proot anywhere,
//!  * FUSE-passthrough and other Android-12+ features are detected by
//!    `doctor` and reported honestly when the kernel lacks them.

mod cli;
mod config;
mod distro;
mod doctor;
mod elfcheck;
mod binds;
mod bench;
mod elfload;
mod engine;
mod engine_loader;
mod engine_trace;
mod native_loader;
mod engine_mounts;
mod engine_namespace;
mod error;
mod pathindex;
mod pathjail;
mod rootfs;
mod seccomp;
mod snapshot;
mod state;

use anyhow::{Context, Result};
use clap::Parser;
use cli::{Command, SnapshotAction};
use config::{Config, Paths, SeccompProfileName};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match real_main().await {
        Ok(code) => {
            if code <= 255 && code >= 0 {
                ExitCode::from(code as u8)
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(1)
        }
    }
}

async fn real_main() -> Result<i32> {
    let args = cli::Cli::parse();
    if let Some(dir) = &args.data_dir {
        std::env::set_var("RUSTOOT_HOME", dir);
    }
    init_logging(args.verbose);

    let paths = Paths::detect();
    paths.ensure_layout()?;
    let cfg = paths.load_config()?;

    match args.command {
        Command::Install(a) => cmd_install(&paths, &cfg, a).await,
        Command::Setup { prefix, force } => cmd_setup(prefix.as_deref(), force),
        Command::Run(a) => cmd_run(&paths, &cfg, a).await,
        Command::Login(a) => cmd_run(&paths, &cfg, a).await,
        Command::List => cmd_list(&paths),
        Command::Remove { distro, yes } => cmd_remove(&paths, &distro, yes),
        Command::Snapshot { action } => cmd_snapshot(&paths, action).await,
        Command::Doctor { json } => cmd_doctor(&paths, json),
        Command::Info { distro } => cmd_info(&paths, distro.as_deref()),
        Command::Path { distro, guest_path, rebuild } => {
            cmd_path(&paths, &distro, &guest_path, rebuild)
        }
        Command::Config { action } => cmd_config(&paths, &cfg, action),
        Command::Bench(a) => crate::bench::run(&a),
    }
}

fn init_logging(verbose: u8) {
    let filter = if std::env::var_os("RUST_LOG").is_some() {
        None
    } else {
        Some(match verbose {
            0 => "warn",
            1 => "rustoot=info,warn",
            _ => "rustoot=debug,warn",
        })
    };
    let mut builder = env_logger::Builder::from_env(env_logger::Env::default());
    if let Some(f) = filter {
        builder.filter_level(match f {
            "warn" => log::LevelFilter::Warn,
            _ => log::LevelFilter::Info,
        });
        if verbose >= 2 {
            builder.filter_level(log::LevelFilter::Debug);
        }
    }
    let _ = builder.try_init();
}

// ---------------------------------------------------------------------------
// setup / global command
// ---------------------------------------------------------------------------

fn cmd_setup(prefix_arg: Option<&str>, force: bool) -> Result<i32> {
    use std::os::unix::fs::PermissionsExt;

    let exe = std::env::current_exe().context("locating the running rustoot binary")?;
    let shim = elfload::find_shim()
        .ok_or_else(|| anyhow::anyhow!(engine_loader::shim_required_error()))?;
    let prefix = match prefix_arg {
        Some(p) => PathBuf::from(p),
        None => match std::env::var_os("PREFIX") {
            Some(p) if !p.is_empty() => PathBuf::from(p),
            _ => std::env::var_os("HOME")
                .map(|h| PathBuf::from(h).join(".local"))
                .ok_or_else(|| anyhow::anyhow!("cannot determine install prefix; pass --prefix"))?,
        },
    };
    let bin_dir = prefix.join("bin");
    let lib_dir = prefix.join("lib/rustoot");
    std::fs::create_dir_all(&bin_dir)?;
    std::fs::create_dir_all(&lib_dir)?;
    let exe_dst = bin_dir.join("rustoot");
    let shim_dst = lib_dir.join("librustoot_shim.so");

    let copy = |src: &Path, dst: &Path| -> Result<()> {
        if src == dst {
            return Ok(());
        }
        if dst.exists() && !force {
            anyhow::bail!("{} already exists (use --force to overwrite)", dst.display());
        }
        let tmp = dst.with_extension(format!("tmp-{}", std::process::id()));
        std::fs::copy(src, &tmp).with_context(|| format!("copying {} -> {}", src.display(), tmp.display()))?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
        std::fs::rename(&tmp, dst).with_context(|| format!("installing {}", dst.display()))?;
        Ok(())
    };
    copy(&exe, &exe_dst)?;
    copy(&shim, &shim_dst)?;

    println!("Installed rustoot:");
    println!("  binary: {}", exe_dst.display());
    println!("  shim  : {}", shim_dst.display());
    let path = std::env::var("PATH").unwrap_or_default();
    if !path.split(':').any(|p| Path::new(p) == bin_dir) {
        println!();
        println!("Add this to your shell profile, then reopen the shell:");
        println!("  export PATH=\"{}:$PATH\"", bin_dir.display());
    }
    println!();
    println!("Try: rustoot list");
    Ok(0)
}

// ---------------------------------------------------------------------------
// install
// ---------------------------------------------------------------------------

async fn cmd_install(paths: &Paths, cfg: &Config, a: cli::InstallArgs) -> Result<i32> {
    snapshot::validate_name(&a.distro, "distro")?;
    let name = a.distro.clone();
    let meta_path = paths.meta_file(&name);
    if meta_path.exists() && !a.force {
        anyhow::bail!(
            "distro '{name}' is already installed (use --force to reinstall, or `rustoot remove {name}` first)"
        );
    }

    let from_file = a.from_file.as_ref().map(PathBuf::from);
    let spec_opt: Option<distro::DistroSpec> = match &from_file {
        Some(_) => None,
        None => Some(distro::find(&name)?),
    };

    // Resolve the archive(s) to extract from (OCI specs pull layers).
    let mut extra_layers: Vec<(PathBuf, String)> = Vec::new();
    let (archive_path, kind, archive_sha, source_url, approx_need) = match (&from_file, &spec_opt) {
        (Some(file), None) => {
            if !file.is_file() {
                anyhow::bail!("archive not found: {}", file.display());
            }
            let kind = distro::ArchiveKind::from_path(file)?;
            let sha = distro::sha256_file(file)?;
            let size = std::fs::metadata(file)?.len();
            (file.clone(), kind, Some(sha), format!("file://{}", file.display()), size.saturating_mul(4).max(200 * 1024 * 1024))
        }
        (None, Some(spec)) if spec.oci.is_some() => {
            let oci = spec.oci.unwrap();
            let layers = distro::download_oci_layers(&oci, &paths.cache_dir, false)?;
            let (first_path, first_digest) = layers[0].clone();
            for extra in layers.iter().skip(1) {
                extra_layers.push(extra.clone());
            }
            let need = spec.approx_extracted_bytes.saturating_mul(2);
            (
                first_path,
                distro::ArchiveKind::TarGz,
                Some(first_digest.clone()),
                format!("oci://docker.io/{}:{}@sha256:{first_digest}", oci.repo, oci.tag),
                need,
            )
        }
        (None, Some(spec)) => {
            let fname = distro::cache_file_for(spec);
            let cache_path = paths.cache_dir.join(fname);
            let need = spec.approx_extracted_bytes.saturating_mul(2);
            let sha = ensure_registry_archive(spec, &cache_path, a.skip_checksum)?;
            (cache_path, spec.kind, sha, spec.archive_url.to_string(), need)
        }
        _ => unreachable!(),
    };

    distro::ensure_space(&paths.data_dir, approx_need)
        .map_err(|e| anyhow::anyhow!("{e} (free a few hundred MB and retry)"))?;

    let distro_dir = paths.distro_dir(&name);
    std::fs::create_dir_all(&distro_dir)?;
    if a.force {
        // Keep snapshots/ (user data) but reset the live layers.
        for sub in ["rootfs", "upper", "work", "merged"] {
            let p = distro_dir.join(sub);
            if p.exists() {
                std::fs::remove_dir_all(&p)?;
            }
        }
        let _ = std::fs::remove_file(&meta_path);
        let _ = std::fs::remove_file(distro_dir.join("index.json"));
    }

    let tmp_rootfs = distro_dir.join(format!("rootfs.tmp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_rootfs);
    eprintln!("rustoot: extracting {} ...", archive_path.display());
    let stats = match rootfs::extract(&archive_path, &tmp_rootfs, kind) {
        Ok(s) => s,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&tmp_rootfs);
            return Err(e);
        }
    };
    eprintln!(
        "rustoot: extracted {} files, {} dirs, {} symlinks ({} device nodes skipped — engines bind /dev at runtime)",
        stats.files, stats.dirs, stats.symlinks, stats.skipped_devices
    );
    for (layer_path, _digest) in &extra_layers {
        eprintln!("rustoot: extracting additional OCI layer {} ...", layer_path.display());
        rootfs::extract(layer_path, &tmp_rootfs, kind)
            .with_context(|| format!("extracting layer {}", layer_path.display()))?;
    }

    let actions = rootfs::seed_rootfs(&tmp_rootfs)?;
    for act in &actions {
        log::info!("seed: {act}");
    }

    let rootfs_final = paths.rootfs_dir(&name);
    if rootfs_final.exists() {
        std::fs::remove_dir_all(&rootfs_final)?;
    }
    std::fs::rename(&tmp_rootfs, &rootfs_final)
        .context("moving extracted rootfs into place")?;

    for d in [paths.upper_dir(&name), paths.work_dir(&name), paths.merged_dir(&name)] {
        std::fs::create_dir_all(&d)?;
    }

    let shell_candidates: &[&str] = spec_opt
        .as_ref()
        .map(|s| s.shell_candidates)
        .unwrap_or(&["/bin/bash", "/bin/zsh", "/bin/sh"]);
    let shell = rootfs::detect_shell(&rootfs_final, shell_candidates);

    let engine = engine::select_engine(cfg);
    let meta = state::DistroMeta {
        name: name.clone(),
        display_name: spec_opt
            .as_ref()
            .map(|s| s.display_name.to_string())
            .unwrap_or_else(|| name.clone()),
        version: spec_opt
            .as_ref()
            .map(|s| s.version.to_string())
            .unwrap_or_else(|| "custom (--from-file)".into()),
        arch: distro::host_arch()?,
        installed_at_unix: state::now_unix(),
        archive_url: source_url,
        archive_sha256: archive_sha,
        size_bytes: state::dir_size_bytes(&rootfs_final),
        shell,
        writable_layer: if engine == engine::EngineKind::Namespace {
            "overlay".into()
        } else {
            "rootfs".into()
        },
        snapshot_count: 0,
    };
    meta.save(paths)?;

    if let Err(e) = pathindex::PathIndex::load_or_build(&rootfs_final, true) {
        log::warn!("path index build failed (non-fatal): {e:#}");
    }

    let is_oci = spec_opt.as_ref().map(|s| s.oci.is_some()).unwrap_or(false);
    if !cfg.keep_cache && from_file.is_none() && !is_oci {
        let _ = std::fs::remove_file(&archive_path);
    }

    println!("Installed '{}' ({} {})", meta.name, meta.display_name, meta.version);
    println!("  rootfs : {}", rootfs_final.display());
    println!("  shell  : {} (writable layer: {}, engine: {})", meta.shell, meta.writable_layer, engine.as_str());
    println!("  size   : {}", distro::human_bytes(meta.size_bytes));
    if let Some(sha) = &meta.archive_sha256 {
        println!("  sha256 : {sha}");
    }
    println!("Run it with: rustoot login {}", meta.name);
    Ok(0)
}

/// Download (or reuse cached) registry archive and verify its SHA-256.
/// Returns the verified/recorded hash.
fn ensure_registry_archive(
    spec: &distro::DistroSpec,
    cache_path: &Path,
    skip_checksum: bool,
) -> Result<Option<String>> {
    let filename = cache_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();

    let mut downloaded = false;
    if cache_path.is_file() {
        eprintln!("rustoot: using cached archive {}", cache_path.display());
    } else {
        eprintln!("rustoot: downloading {} ({}) ...", spec.archive_url, spec.version);
        distro::download(spec.archive_url, cache_path, false)
            .with_context(|| format!("downloading {}", spec.archive_url))?;
        downloaded = true;
    }

    if skip_checksum {
        eprintln!("rustoot: WARNING: --skip-checksum given; archive integrity relies on TLS only");
        return Ok(distro::sha256_file(cache_path).ok());
    }

    match distro::fetch_expected_sha256(spec, &filename) {
        Ok(Some(expected)) => {
            if distro::verify_hash(cache_path, &expected).is_err() {
                let actual = distro::sha256_file(cache_path).unwrap_or_default();
                if downloaded {
                    anyhow::bail!(
                        "checksum mismatch for {} (expected {expected}, sha256 {actual}; tampered or corrupted download)",
                        cache_path.display()
                    );
                }
                eprintln!("rustoot: cached archive checksum mismatch; re-downloading ...");
                let _ = std::fs::remove_file(cache_path);
                distro::download(spec.archive_url, cache_path, false)?;
                distro::verify_hash(cache_path, &expected).map_err(|e| {
                    anyhow::anyhow!("checksum mismatch after re-download: {e}")
                })?;
            }
            Ok(distro::sha256_file(cache_path).ok())
        }
        Ok(None) => {
            if spec.require_checksum {
                anyhow::bail!(
                    "could not find a SHA-256 entry for {filename} at {:?}; refusing unverified install (retry with --skip-checksum to override)",
                    spec.checksums_url
                );
            }
            eprintln!("rustoot: WARNING: no upstream SHA-256 published for {}; relying on TLS", spec.name);
            Ok(distro::sha256_file(cache_path).ok())
        }
        Err(e) => {
            if spec.require_checksum {
                anyhow::bail!(
                    "checksum fetch failed ({e:#}); refusing unverified install (retry with --skip-checksum to override)"
                );
            }
            eprintln!("rustoot: WARNING: checksum fetch failed ({e:#}); continuing unverified for {}", spec.name);
            Ok(distro::sha256_file(cache_path).ok())
        }
    }
}

// ---------------------------------------------------------------------------
// run / login
// ---------------------------------------------------------------------------

async fn cmd_run(paths: &Paths, cfg: &Config, a: cli::RunArgs) -> Result<i32> {
    snapshot::validate_name(&a.distro, "distro")?;
    let meta = state::DistroMeta::load(paths, &a.distro).with_context(|| {
        format!(
            "distro '{}' is not installed (install it with: rustoot install {})",
            a.distro, a.distro
        )
    })?;
    let rootfs_host = paths.rootfs_dir(&a.distro);
    if !rootfs_host.is_dir() {
        anyhow::bail!(
            "distro '{}' metadata exists but rootfs {} is missing; reinstall with `rustoot install {} --force`",
            a.distro,
            rootfs_host.display(),
            a.distro
        );
    }

    let user = engine::resolve_user(&rootfs_host, a.user.as_deref().unwrap_or("root"))?;
    let workdir = resolve_workdir(a.workdir.as_deref());
    let mut extra_env: Vec<(String, String)> = Vec::new();
    for e in &a.env {
        let Some((k, v)) = e.split_once('=') else {
            anyhow::bail!("invalid --env '{e}' (expected KEY=VAL)");
        };
        if k.is_empty() {
            anyhow::bail!("invalid --env '{e}' (empty key)");
        }
        extra_env.push((k.to_string(), v.to_string()));
    }
    let mut binds: Vec<Bind> = Vec::new();
    pushes_binds(&mut binds, &cfg.default_binds)?;
    binds.extend(binds::default_binds());
    for b in &a.binds {
        binds.push(binds::parse_bind(b)?);
    }
    let seccomp = match &a.seccomp {
        Some(s) => SeccompProfileName::parse(s)?,
        None => cfg.seccomp_profile.clone(),
    };

    rootfs::ensure_runtime_layout(&rootfs_host);
    rootfs::ensure_guest_apt_hosts(&rootfs_host);
    let req = engine::RunRequest {
        meta,
        rootfs_host,
        upper_host: paths.upper_dir(&a.distro),
        work_host: paths.work_dir(&a.distro),
        merged_host: paths.merged_dir(&a.distro),
        argv: a.command.clone(),
        guest_cwd: workdir,
        extra_env,
        binds,
        seccomp,
        want_netns: a.netns,
        no_overlay: a.no_overlay,
        user,
    };
    let code = engine::execute(req, cfg).await?;
    Ok(code)
}

use binds::Bind;

fn pushes_binds(out: &mut Vec<Bind>, specs: &[String]) -> Result<()> {
    for s in specs {
        match binds::parse_bind(s) {
            Ok(b) => out.push(b),
            Err(e) => log::warn!("ignoring invalid default_binds entry '{s}': {e:#}"),
        }
    }
    Ok(())
}

fn resolve_workdir(explicit: Option<&str>) -> String {
    if let Some(w) = explicit {
        if w.starts_with('/') {
            w.to_string()
        } else {
            format!("/{w}")
        }
    } else if let (Ok(cwd), Ok(home)) = (std::env::current_dir(), std::env::var("HOME")) {
        let home_path = PathBuf::from(&home);
        if let Ok(rel) = cwd.strip_prefix(&home_path) {
            if rel.as_os_str().is_empty() {
                "/root/host-home".into()
            } else {
                format!("/root/host-home/{}", rel.display())
            }
        } else {
            "/root".into()
        }
    } else {
        "/root".into()
    }
}

// ---------------------------------------------------------------------------
// list / remove / info / path
// ---------------------------------------------------------------------------

fn cmd_list(paths: &Paths) -> Result<i32> {
    let metas = state::DistroMeta::list_installed(paths)?;
    if metas.is_empty() {
        println!("No distros installed. Install one with: rustoot install <distro>");
        println!("Available: {}", distro::available_names().join(", "));
        return Ok(0);
    }
    println!("{:<16} {:<28} {:<10} {:<10} {}", "NAME", "VERSION", "SIZE", "LAYER", "SNAPSHOTS");
    for m in &metas {
        let snaps = snapshot::list(paths, &m.name).map(|v| v.len()).unwrap_or(0);
        println!(
            "{:<16} {:<28} {:<10} {:<10} {}",
            m.name,
            truncate(&m.version, 27),
            distro::human_bytes(m.size_bytes),
            m.writable_layer,
            snaps
        );
    }
    Ok(0)
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let t: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{t}…")
    }
}

fn cmd_remove(paths: &Paths, name: &str, yes: bool) -> Result<i32> {
    snapshot::validate_name(name, "distro")?;
    let dir = paths.distro_dir(name);
    if !dir.is_dir() {
        anyhow::bail!("distro '{name}' is not installed ({})", dir.display());
    }
    // Safety: canonical distro dir must be a direct child of distros dir.
    let canon_dir = dir.canonicalize()?;
    let canon_base = paths.distros_dir.canonicalize()?;
    if canon_dir.parent() != Some(canon_base.as_path()) {
        anyhow::bail!("refusing to remove {}: outside the rustoot data dir", dir.display());
    }
    if !confirm(&format!("Remove distro '{name}' and all its snapshots?"), yes)? {
        println!("Aborted.");
        return Ok(0);
    }
    std::fs::remove_dir_all(&dir).with_context(|| format!("removing {}", dir.display()))?;
    println!("Removed distro '{name}'.");
    Ok(0)
}

fn cmd_info(paths: &Paths, distro: Option<&str>) -> Result<i32> {
    let (os, release) = uname_info();
    println!("rustoot {} — host summary", env!("CARGO_PKG_VERSION"));
    println!("  OS/arch    : {} {} ({})", os, release, std::env::consts::ARCH);
    println!("  data dir   : {}", paths.data_dir.display());
    println!("  config     : {}", paths.config_file.display());
    println!("  openat2    : {}", pathjail::probe().as_str());
    println!("  namespaces : {}", if doctor::namespaces_available() { "available" } else { "blocked (userspace loader)" });
    match distro {
        None => {
            let metas = state::DistroMeta::list_installed(paths)?;
            println!("  installed  : {} distro(s)", metas.len());
            for m in &metas {
                println!("    - {} ({})", m.name, m.version);
            }
        }
        Some(name) => {
            let meta = state::DistroMeta::load(paths, name)?;
            let rootfs_host = paths.rootfs_dir(name);
            let idx_file = pathindex::PathIndex::index_file(&rootfs_host);
            let idx_entries: Option<usize> = std::fs::read_to_string(&idx_file)
                .ok()
                .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                .and_then(|v| v.get("entries").and_then(|e| e.as_object().map(|o| o.len())));
            println!();
            println!("Distro '{}'", meta.name);
            println!("  display/version : {} / {}", meta.display_name, meta.version);
            println!("  arch            : {}", meta.arch);
            println!("  installed       : {}", state::format_unix(meta.installed_at_unix));
            println!("  source          : {}", meta.archive_url);
            println!("  archive sha256  : {}", meta.archive_sha256.as_deref().unwrap_or("(unverified)"));
            println!("  rootfs size     : {}", distro::human_bytes(meta.size_bytes));
            println!("  shell           : {}", meta.shell);
            println!("  writable layer  : {}", meta.writable_layer);
            println!("  rootfs path     : {}", rootfs_host.display());
            println!("  snapshots       : {}", snapshot::list(paths, name).map(|v| v.len()).unwrap_or(0));
            match idx_entries {
                Some(n) => println!("  path index      : {} entries ({})", n, idx_file.display()),
                None => println!("  path index      : (not built; `rustoot path` builds it on demand)"),
            }
        }
    }
    Ok(0)
}

fn uname_info() -> (String, String) {
    unsafe {
        let mut uts: libc::utsname = std::mem::zeroed();
        if libc::uname(&mut uts) != 0 {
            return ("Linux".into(), "unknown".into());
        }
        let get = |arr: &[libc::c_char]| -> String {
            let bytes: Vec<u8> = arr.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
            String::from_utf8_lossy(&bytes).to_string()
        };
        (get(&uts.sysname), get(&uts.release))
    }
}

fn cmd_path(paths: &Paths, name: &str, guest_path: &str, rebuild: bool) -> Result<i32> {
    snapshot::validate_name(name, "distro")?;
    let meta = state::DistroMeta::load(paths, name)?;
    let rootfs_host = paths.rootfs_dir(&meta.name);
    let idx = pathindex::PathIndex::load_or_build(&rootfs_host, rebuild)?;
    match idx.resolve(guest_path) {
        Some((entry, host)) => {
            println!("{}", host.display());
            eprintln!(
                "info: guest {} size={} dir={} executable={}",
                entry.guest_path,
                distro::human_bytes(entry.size),
                entry.is_dir,
                entry.executable
            );
            Ok(0)
        }
        None => {
            anyhow::bail!(
                "guest path '{guest_path}' not found in distro '{name}' index ({} entries; try --rebuild if the rootfs changed)",
                idx.len()
            );
        }
    }
}

// ---------------------------------------------------------------------------
// snapshot / doctor / config
// ---------------------------------------------------------------------------

async fn cmd_snapshot(paths: &Paths, action: SnapshotAction) -> Result<i32> {
    match action {
        SnapshotAction::Create { distro, name } => {
            let meta = snapshot::create(paths, &distro, &name)?;
            println!(
                "Snapshot '{}/{}' created ({} bytes, {} entries, tree {})",
                meta.distro,
                meta.name,
                distro::human_bytes(meta.size_bytes),
                meta.file_count,
                &meta.tree_sha256[..12]
            );
            Ok(0)
        }
        SnapshotAction::List { distro } => {
            // Distro must exist (metadata), snapshots may be empty.
            let _ = state::DistroMeta::load(paths, &distro)?;
            let snaps = snapshot::list(paths, &distro)?;
            if snaps.is_empty() {
                println!("No snapshots for '{distro}'. Create one with: rustoot snapshot create {distro} <name>");
            } else {
                println!("{:<24} {:<22} {:<10} {}", "NAME", "CREATED (UTC)", "SIZE", "TREE SHA256");
                for s in &snaps {
                    println!(
                        "{:<24} {:<22} {:<10} {}",
                        s.name,
                        state::format_unix(s.created_at_unix),
                        distro::human_bytes(s.size_bytes),
                        &s.tree_sha256[..16]
                    );
                }
            }
            Ok(0)
        }
        SnapshotAction::Restore { distro, name, yes } => {
            if !confirm(&format!("Restore snapshot '{name}' over distro '{distro}'? Current writable-layer changes will be LOST."), yes)? {
                println!("Aborted.");
                return Ok(0);
            }
            let meta = snapshot::restore(paths, &distro, &name)?;
            println!("Restored '{distro}' from snapshot '{}'.", meta.name);
            Ok(0)
        }
        SnapshotAction::Delete { distro, name, yes } => {
            if !confirm(&format!("Delete snapshot '{name}' of distro '{distro}'?"), yes)? {
                println!("Aborted.");
                return Ok(0);
            }
            snapshot::delete(paths, &distro, &name)?;
            println!("Deleted snapshot '{distro}/{name}'.");
            Ok(0)
        }
        SnapshotAction::Verify { distro, name, parallel } => {
            let ok = if parallel {
                let data = snapshot::snapshot_dir(paths, &distro, &name).join("data");
                let meta = snapshot::load_one(paths, &distro, &name)?;
                let actual = snapshot::hash_tree_async(data).await?;
                actual == meta.tree_sha256
            } else {
                snapshot::verify(paths, &distro, &name)?
            };
            if ok {
                println!("Snapshot '{distro}/{name}' integrity OK.");
                Ok(0)
            } else {
                eprintln!("Snapshot '{distro}/{name}' integrity FAILED: contents differ from stored tree hash.");
                Ok(1)
            }
        }
    }
}

fn cmd_doctor(paths: &Paths, json: bool) -> Result<i32> {
    let report = doctor::run(paths)?;
    if json {
        let arr: Vec<serde_json::Value> = report
            .checks
            .iter()
            .map(|c| {
                serde_json::json!({
                    "name": c.name,
                    "status": match c.status {
                        doctor::Status::Pass => "pass",
                        doctor::Status::Warn => "warn",
                        doctor::Status::Fail => "fail",
                    },
                    "detail": c.detail,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&arr)?);
    } else {
        print!("{}", report.render());
    }
    Ok(if report.has_failures() { 1 } else { 0 })
}

fn cmd_config(paths: &Paths, cfg: &Config, action: cli::ConfigAction) -> Result<i32> {
    match action {
        cli::ConfigAction::Show => {
            println!("# {}", paths.config_file.display());
            print!("{}", toml::to_string_pretty(cfg)?);
            Ok(0)
        }
        cli::ConfigAction::Set { key, value } => {
            let mut cfg = cfg.clone();
            match key.as_str() {
                "seccomp_profile" => cfg.seccomp_profile = SeccompProfileName::parse(&value)?,
                "keep_cache" => cfg.keep_cache = parse_bool(&value, &key)?,
                "force_loader" | "force_proot" => cfg.force_loader = parse_bool(&value, &key)?,
                "force_namespace" => cfg.force_namespace = parse_bool(&value, &key)?,
                "default_binds" => {
                    cfg.default_binds = if value.is_empty() {
                        Vec::new()
                    } else {
                        value.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
                    };
                }
                other => anyhow::bail!(
                    "unknown config key '{other}' (expected: seccomp_profile, keep_cache, force_loader, force_namespace, default_binds)"
                ),
            }
            paths.save_config(&cfg)?;
            println!("Set {key} = {value} in {}", paths.config_file.display());
            Ok(0)
        }
    }
}

fn parse_bool(v: &str, _key: &str) -> Result<bool> {
    match v.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        other => anyhow::bail!("invalid boolean value '{other}' (expected true/false)"),
    }
}

fn confirm(prompt: &str, yes: bool) -> Result<bool> {
    if yes {
        return Ok(true);
    }
    if !std::io::stdin().is_terminal() {
        anyhow::bail!("confirmation required: re-run with --yes (stdin is not a terminal)");
    }
    eprint!("{prompt} [y/N] ");
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    let a = line.trim().to_ascii_lowercase();
    Ok(a == "y" || a == "yes")
}
