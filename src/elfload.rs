//! Userspace ELF loader planning (goblin analysis + library resolution).
//!
//! rustoot acts as the loader *front-end*: it parses the guest ELF with
//! goblin, finds PT_INTERP and DT_NEEDED, resolves every needed library
//! inside the rootfs ahead of time (hard error listing anything missing),
//! then execs the guest's own interpreter with host paths and a prepared
//! LD_LIBRARY_PATH. The interpreter (guest ld.so, mapped by the kernel
//! from inside the rootfs) performs segment mapping and relocation —
//! reimplementing ld.so's TLS/IRELATIVE handling in rustoot would be a
//! fragile duplicate; resolution-ahead-of-exec gives the same panics-
//! free failure surface with clear errors before spawn.
//!
//! Scripts are handled by parsing the shebang (including /usr/bin/env
//! forms) and planning the interpreter binary the same way.

use crate::elfcheck;
use anyhow::{Context, Result};
use memmap2::Mmap;
use std::fs::File;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanKind {
    /// Dynamic ELF: run via guest interpreter.
    Dynamic {
        interp_guest: String,
        interp_host: PathBuf,
        resolved_libs: Vec<PathBuf>,
    },
    /// Static ELF: exec host path directly (no shim possible).
    Static,
    /// Script via interpreter binary plan (interp may itself be dynamic).
    Script {
        interp_guest: String,
        interp_host: PathBuf,
        script_arg: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub struct ExecPlan {
    pub kind: PlanKind,
    /// Host path of the program to execve.
    pub host_program: PathBuf,
    /// argv for execve. Dynamic: [guest_prog, host_prog, args...]
    /// (ld.so convention: argv[1] is the file to run).
    pub argv: Vec<String>,
    /// Guest-absolute program path (for argv0 / errors).
    pub guest_program: String,
    /// Host library directories to export as LD_LIBRARY_PATH.
    pub lib_dirs_host: Vec<PathBuf>,
}

const GUEST_PATH_DEFAULT: &str =
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Standard guest library search directories (host-mapped at resolve time).
pub fn guest_lib_dirs() -> Vec<&'static str> {
    match std::env::consts::ARCH {
        "aarch64" => vec![
            "/lib/aarch64-linux-gnu",
            "/usr/lib/aarch64-linux-gnu",
            "/lib/aarch64-linux-musl",
            "/usr/lib/aarch64-linux-musl",
            "/lib",
            "/usr/lib",
            "/usr/local/lib",
        ],
        "x86_64" => vec![
            "/lib/x86_64-linux-gnu",
            "/usr/lib/x86_64-linux-gnu",
            "/lib/x86_64-linux-musl",
            "/usr/lib/x86_64-linux-musl",
            "/lib64",
            "/lib",
            "/usr/lib",
            "/usr/local/lib",
        ],
        _ => vec!["/lib", "/usr/lib", "/usr/local/lib"],
    }
}

fn host_join(rootfs: &Path, guest_abs: &str) -> PathBuf {
    rootfs.join(guest_abs.trim_start_matches('/'))
}

/// Resolve a guest program name/path to a guest-absolute path.
/// Names without '/' are searched in the guest PATH env (or default).
pub fn resolve_guest_program(
    rootfs: &Path,
    prog: &str,
    guest_cwd: &str,
    guest_path_env: Option<&str>,
) -> Result<String> {
    if prog.contains('/') {
        let g = if prog.starts_with('/') {
            normalize(prog)
        } else {
            let joined = format!("{}/{prog}", guest_cwd.trim_end_matches('/'));
            normalize(&joined)
        };
        return Ok(g);
    }
    let path_env = guest_path_env.unwrap_or(GUEST_PATH_DEFAULT);
    for dir in path_env.split(':').filter(|d| !d.is_empty()) {
        let cand = format!("{}/{prog}", dir.trim_end_matches('/'));
        let host = resolve_in_rootfs(rootfs, &cand);
        if is_executable(&host) {
            return Ok(normalize(&cand));
        }
    }
    anyhow::bail!(
        "loader: program '{prog}' not found in guest PATH ({path_env}) under {}",
        rootfs.display()
    )
}

/// Follow a symlink chain *inside* the rootfs: a guest symlink with an
/// absolute target (/bin/echo -> /bin/busybox) must resolve to
/// <rootfs>/bin/busybox on the host, never to the host's /bin/busybox.
/// Returns the final host path (which may not exist if the chain dangles).
pub fn resolve_in_rootfs(rootfs: &Path, guest_abs: &str) -> PathBuf {
    let mut cur_guest = normalize(guest_abs);
    for _ in 0..40 {
        let host = host_join(rootfs, &cur_guest);
        let md = match std::fs::symlink_metadata(&host) {
            Ok(m) => m,
            Err(_) => return host,
        };
        if !md.file_type().is_symlink() {
            return host;
        }
        let target = match std::fs::read_link(&host) {
            Ok(t) => t,
            Err(_) => return host,
        };
        let ts = target.to_string_lossy().to_string();
        let next = if ts.starts_with('/') {
            normalize(&ts)
        } else {
            let parent = cur_guest.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
            normalize(&format!("{parent}/{ts}"))
        };
        if next == cur_guest {
            return host;
        }
        cur_guest = next;
    }
    host_join(rootfs, &cur_guest)
}

fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(p) {
        Ok(m) => m.is_file() && m.permissions().mode() & 0o111 != 0,
        Err(_) => false,
    }
}

fn normalize(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

/// Follow symlink chains in a host path, re-anchoring absolute targets
/// that point inside the guest into the rootfs on the host.
pub fn resolve_host_chain(rootfs: &Path, host: &Path) -> PathBuf {
    let root_s = rootfs.display().to_string();
    let mut cur = host.to_path_buf();
    for _ in 0..40 {
        let md = match std::fs::symlink_metadata(&cur) {
            Ok(m) => m,
            Err(_) => return cur,
        };
        if !md.file_type().is_symlink() {
            return cur;
        }
        let target = match std::fs::read_link(&cur) {
            Ok(t) => t,
            Err(_) => return cur,
        };
        let ts = target.to_string_lossy().to_string();
        let next = if ts.starts_with('/') {
            if ts == root_s || ts.starts_with(&format!("{root_s}/")) {
                PathBuf::from(ts)
            } else {
                rootfs.join(ts.trim_start_matches('/'))
            }
        } else {
            let parent = cur.parent().map(|p| p.to_path_buf()).unwrap_or_default();
            parent.join(&target)
        };
        // Lexically collapse .. and . in the joined path.
        let next = normalize_host(&next);
        if next == cur {
            return cur;
        }
        cur = next;
    }
    cur
}

fn normalize_host(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            std::path::Component::RootDir => out.push("/"),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::Normal(s) => out.push(s),
            std::path::Component::Prefix(pr) => out.push(pr.as_os_str()),
        }
    }
    out
}

/// Build the exec plan for `argv` (argv[0] is the program) in `rootfs`.
pub fn plan(rootfs: &Path, argv: &[String], guest_cwd: &str) -> Result<ExecPlan> {
    if argv.is_empty() {
        anyhow::bail!("loader: empty argv");
    }
    let guest_prog = resolve_guest_program(rootfs, &argv[0], guest_cwd, None)?;
    plan_guest(rootfs, &guest_prog, argv)
}

fn plan_guest(rootfs: &Path, guest_prog: &str, argv: &[String]) -> Result<ExecPlan> {
    let host_prog = resolve_in_rootfs(rootfs, guest_prog);
    if !host_prog.is_file() && !host_prog.exists() {
        anyhow::bail!(
            "loader: guest program {guest_prog} not found under {}",
            rootfs.display()
        );
    }
    // goblin needs the dynamic string table, which can sit well past
    // the first 64 KiB (busybox does). Map the file instead of copying it.
    let md = std::fs::metadata(&host_prog)
        .with_context(|| format!("loader: stat {}", host_prog.display()))?;
    if md.len() > 64 * 1024 * 1024 {
        anyhow::bail!("loader: {} is implausibly large ({} bytes)", host_prog.display(), md.len());
    }
    let file = File::open(&host_prog)
        .with_context(|| format!("loader: opening {}", host_prog.display()))?;
    let mmap = unsafe { Mmap::map(&file) }
        .with_context(|| format!("loader: mapping {}", host_prog.display()))?;
    let bytes: &[u8] = &mmap;

    // Script?
    if bytes.starts_with(b"#!") {
        return plan_script(rootfs, guest_prog, &host_prog, &bytes, argv);
    }

    // ELF?
    let obj = goblin::Object::parse(&bytes)
        .with_context(|| format!("loader: {} is not an ELF binary or script", host_prog.display()))?;
    let goblin::Object::Elf(elf) = obj else {
        anyhow::bail!("loader: {} is not an ELF binary", host_prog.display());
    };

    // Architecture gate (clear error instead of Exec format error).
    let info = elfcheck::ElfInfo {
        machine: machine_name(elf.header.e_machine),
        bits: if elf.is_64 { 64 } else { 32 },
        interpreter: elf.interpreter.map(|s| s.to_string()),
        is_dynamic: elf.interpreter.is_some(),
        is_script: false,
    };
    if let Some(why) = elfcheck::incompatibility(&info) {
        anyhow::bail!("loader: cannot run {guest_prog}: {why}");
    }

    match elf.interpreter {
        None => {
            // Static: kernel execs the host path directly.
            Ok(ExecPlan {
                kind: PlanKind::Static,
                host_program: host_prog.clone(),
                argv: argv.to_vec(),
                guest_program: guest_prog.to_string(),
                lib_dirs_host: Vec::new(),
            })
        }
        Some(interp_guest) => {
            let interp_guest = interp_guest.to_string();
            let interp_host = resolve_in_rootfs(rootfs, &interp_guest);
            if !interp_host.exists() {
                anyhow::bail!(
                    "loader: interpreter {interp_guest} not found in rootfs \
                     (expected {}); the distro image is incomplete",
                    interp_host.display()
                );
            }
            // Resolve DT_NEEDED ahead of exec.
            let (resolved, missing, dirs_host) =
                resolve_libraries(rootfs, &elf.libraries, &elf.runpaths_or_rpaths());
            if !missing.is_empty() {
                anyhow::bail!(
                    "loader: guest binary {guest_prog} needs libraries missing from the rootfs: {}. \
                     Searched guest dirs: {}",
                    missing.join(", "),
                    guest_lib_dirs().join(", ")
                );
            }
            // ld.so sets the program's argv0 from the FILE argument we
            // pass it, ignoring execve's argv0. Multi-call binaries
            // (busybox) dispatch on argv0's basename, so pass a
            // per-distro symlink whose basename is the guest program
            // name: .argv0/<basename> -> resolved binary. The kernel
            // follows it host-side to the real file; ld.so opens it
            // the same way and the guest sees the right argv0.
            let file_arg = argv0_symlink(rootfs, guest_prog, &host_prog);
            let mut new_argv: Vec<String> = vec![guest_prog.to_string()];
            if interp_guest.contains("ld-linux") || interp_guest.contains("ld64") {
                new_argv.push("--argv0".into());
                new_argv.push(guest_prog.to_string());
            }
            new_argv.push(file_arg.display().to_string());
            new_argv.extend(argv.iter().skip(1).cloned());
            Ok(ExecPlan {
                kind: PlanKind::Dynamic {
                    interp_guest,
                    interp_host: interp_host.clone(),
                    resolved_libs: resolved,
                },
                host_program: interp_host,
                argv: new_argv,
                guest_program: guest_prog.to_string(),
                lib_dirs_host: dirs_host,
            })
        }
    }
}


/// Per-distro argv0 symlink (see plan_guest). Falls back to the real
/// host path when the symlink cannot be created.
fn argv0_symlink(rootfs: &Path, guest_prog: &str, host_prog: &Path) -> PathBuf {
    let base = guest_prog.rsplit('/').next().unwrap_or("prog");
    let Some(dist) = rootfs.parent() else {
        return host_prog.to_path_buf();
    };
    let dir = dist.join(".argv0").join(std::process::id().to_string());
    if std::fs::create_dir_all(&dir).is_err() {
        return host_prog.to_path_buf();
    }
    let link = dir.join(base);
    let current = std::fs::read_link(&link).ok();
    if current.as_deref() == Some(host_prog) {
        return link;
    }
    let _ = std::fs::remove_file(&link);
    match std::os::unix::fs::symlink(host_prog, &link) {
        Ok(()) => link,
        Err(_) => host_prog.to_path_buf(),
    }
}

fn machine_name(m: u16) -> String {
    // Mirrors elfcheck naming for incompatibility() comparisons.
    match m {
        goblin::elf::header::EM_AARCH64 => "AArch64".to_string(),
        goblin::elf::header::EM_X86_64 => "x86-64".to_string(),
        goblin::elf::header::EM_ARM => "ARM".to_string(),
        goblin::elf::header::EM_386 => "i386".to_string(),
        other => format!("machine-{other}"),
    }
}

trait RunpathsOrRpaths {
    fn runpaths_or_rpaths(&self) -> Vec<String>;
}

impl RunpathsOrRpaths for goblin::elf::Elf<'_> {
    fn runpaths_or_rpaths(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for v in [&self.rpaths, &self.runpaths] {
            for s in v.iter() {
                for part in s.split(':') {
                    if !part.is_empty() {
                        out.push(part.to_string());
                    }
                }
            }
        }
        out
    }
}

fn resolve_libraries(
    rootfs: &Path,
    needed: &[&str],
    runpaths: &[String],
) -> (Vec<PathBuf>, Vec<String>, Vec<PathBuf>) {
    let mut resolved: Vec<PathBuf> = Vec::new();
    let mut missing: Vec<String> = Vec::new();
    let mut dirs_host: Vec<PathBuf> = Vec::new();
    let mut push_dir = |guest_dir: &str| {
        let h = host_join(rootfs, guest_dir);
        if !dirs_host.contains(&h) {
            dirs_host.push(h);
        }
    };
    // RUNPATH/RPATH directories first (guest-absolute), then defaults.
    for rp in runpaths {
        if rp.starts_with('/') {
            push_dir(rp);
        }
    }
    for d in guest_lib_dirs() {
        push_dir(d);
    }

    for lib in needed {
        if lib.contains('/') {
            let h = resolve_in_rootfs(rootfs, lib);
            if h.exists() {
                resolved.push(h);
            } else {
                missing.push(lib.to_string());
            }
            continue;
        }
        let mut found: Option<PathBuf> = None;
        for d in &dirs_host {
            let cand = d.join(lib);
            // Resolve within-rootfs symlink chains (absolute targets
            // must stay inside the rootfs on the host).
            let guest_cand = format!("/{lib}");
            let _ = guest_cand;
            let resolved_cand = resolve_host_chain(rootfs, &cand);
            if resolved_cand.exists() {
                found = Some(cand);
                break;
            }
        }
        match found {
            Some(p) => resolved.push(p),
            None => missing.push(lib.to_string()),
        }
    }
    (resolved, missing, dirs_host)
}

fn plan_script(
    rootfs: &Path,
    guest_prog: &str,
    host_prog: &Path,
    head: &[u8],
    argv: &[String],
) -> Result<ExecPlan> {
    let text = String::from_utf8_lossy(head);
    let first_line = text.lines().next().unwrap_or("");
    let rest = first_line.strip_prefix("#!").unwrap_or("").trim();
    let mut tokens = rest.split_whitespace();
    let interp_tok = tokens.next().unwrap_or("").to_string();
    let opt_arg = tokens.next().map(|s| s.to_string());
    if interp_tok.is_empty() {
        anyhow::bail!("loader: script {guest_prog} has an empty shebang");
    }
    // #!/usr/bin/env PROG form.
    let (interp_guest_raw, script_opt): (String, Option<String>) =
        if interp_tok == "/usr/bin/env" || interp_tok.ends_with("/env") {
            let prog_name = opt_arg.clone().unwrap_or_default();
            if prog_name.is_empty() {
                anyhow::bail!("loader: script {guest_prog}: /usr/bin/env without a program");
            }
            let resolved = resolve_guest_program(rootfs, &prog_name, "/", None)?;
            (resolved, None)
        } else {
            (interp_tok.clone(), opt_arg.clone())
        };
    let interp_guest = normalize(&interp_guest_raw);
    let interp_host = resolve_in_rootfs(rootfs, &interp_guest);
    if !interp_host.exists() {
        anyhow::bail!(
            "loader: script {guest_prog} interpreter {interp_guest} not found under {} (not an ELF interpreter: {})",
            rootfs.display(),
            interp_host.display()
        );
    }
    // Plan the interpreter binary itself (dynamic/static), then splice:
    // exec(interp_host) [interp_guest, (opt), host_script, rest...]
    // For dynamic interpreters the ld.so convention applies: we must
    // go through plan_guest on the interpreter with a synthetic argv
    // whose "program" is the interpreter and whose first arg slot is
    // the script host path, then fix argv[0] back to the script guest
    // path semantics the script author expects ($0 == script path is
    // set by the interpreter from its own argv; keep it simple and
    // correct for /bin/sh-style interpreters).
    let mut interp_argv: Vec<String> = vec![interp_guest.clone()];
    if let Some(opt) = &script_opt {
        interp_argv.push(opt.clone());
    }
    interp_argv.push(host_prog.display().to_string());
    interp_argv.extend(argv.iter().skip(1).cloned());

    // If the interpreter is itself a script, recurse (bounded).
    let interp_head = read_head(&interp_host, 1024).unwrap_or_default();
    if interp_head.starts_with(b"#!") {
        anyhow::bail!(
            "loader: script {guest_prog} interpreter {interp_guest} is itself a script (nested shebangs unsupported)"
        );
    }
    let inner = plan_guest(rootfs, &interp_guest, &interp_argv)?;
    // inner.argv for dynamic interp is [interp_guest, interp_host, script_host, ...]
    // which is exactly the ld.so convention we need. For static interp
    // it is [interp_guest, (opt), script_host, ...] - also correct.
    Ok(ExecPlan {
        kind: PlanKind::Script {
            interp_guest: interp_guest.clone(),
            interp_host,
            script_arg: script_opt,
        },
        host_program: inner.host_program,
        argv: inner.argv,
        guest_program: guest_prog.to_string(),
        lib_dirs_host: inner.lib_dirs_host,
    })
}

fn read_head(path: &Path, n: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut buf = vec![0u8; n];
    let read = f.read(&mut buf)?;
    buf.truncate(read);
    Ok(buf)
}

/// Locate librustoot_shim.so. Search order: $RUSTOOT_SHIM,
/// <exe dir>/librustoot_shim.so, $PREFIX/lib/rustoot/librustoot_shim.so,
/// /data/data/com.termux/files/usr/lib/rustoot/librustoot_shim.so.
pub fn find_shim() -> Option<PathBuf> {
    if let Ok(v) = std::env::var("RUSTOOT_SHIM") {
        let p = PathBuf::from(v);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in ["librustoot_shim.so", "rustoot_shim-aarch64.so"] {
                let cand = dir.join(name);
                if cand.is_file() {
                    return Some(cand);
                }
            }
            let installed = dir.join("../lib/rustoot/librustoot_shim.so");
            if installed.is_file() {
                return Some(installed);
            }
        }
    }
    if let Ok(prefix) = std::env::var("PREFIX") {
        let cand = Path::new(&prefix).join("lib/rustoot/librustoot_shim.so");
        if cand.is_file() {
            return Some(cand);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let cand = Path::new(&home).join(".local/lib/rustoot/librustoot_shim.so");
        if cand.is_file() {
            return Some(cand);
        }
    }
    let system = Path::new("/usr/local/lib/rustoot/librustoot_shim.so");
    if system.is_file() {
        return Some(system.to_path_buf());
    }
    let termux = Path::new("/data/data/com.termux/files/usr/lib/rustoot/librustoot_shim.so");
    if termux.is_file() {
        return Some(termux.to_path_buf());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_elf(interp: Option<&str>, needed: &[&str]) -> Vec<u8> {
        // Minimal ELF64 ET_DYN with PT_INTERP + PT_DYNAMIC (DT_NEEDED).
        // Layout: ehdr(64) phdrs(2*56) interp str, dynstr, dynamic entries.
        let mut dynstr = vec![0u8];
        let mut needed_offsets: Vec<u64> = Vec::new();
        for n in needed {
            needed_offsets.push(dynstr.len() as u64);
            dynstr.extend_from_slice(n.as_bytes());
            dynstr.push(0);
        }
        let interp_bytes: Vec<u8> = interp
            .map(|s| {
                let mut v = s.as_bytes().to_vec();
                v.push(0);
                v
            })
            .unwrap_or_default();
        let ehsize = 64usize;
        let phnum = 2usize;
        let phoff = ehsize;
        let interp_off = phoff + phnum * 56;
        let interp_filesz = interp_bytes.len() as u64;
        let dynstr_off = interp_off + interp_bytes.len();
        let dyn_off = dynstr_off + dynstr.len();
        let total = dyn_off + 16 * 4;
        let mut b = vec![0u8; total];
        b[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        b[4] = 2; // 64-bit
        b[5] = 1; // LE
        b[6] = 1;
        let put16 = |b: &mut [u8], off: usize, v: u16| b[off..off + 2].copy_from_slice(&v.to_le_bytes());
        let put32 = |b: &mut [u8], off: usize, v: u32| b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        let put64 = |b: &mut [u8], off: usize, v: u64| b[off..off + 8].copy_from_slice(&v.to_le_bytes());
        put16(&mut b, 16, 3); // ET_DYN
        #[cfg(target_arch = "aarch64")]
        put16(&mut b, 18, 183);
        #[cfg(target_arch = "x86_64")]
        put16(&mut b, 18, 62);
        put32(&mut b, 20, 1);
        put64(&mut b, 32, phoff as u64);
        put16(&mut b, 52, ehsize as u16);
        put16(&mut b, 54, 56);
        put16(&mut b, 56, phnum as u16);
        // PH1 PT_INTERP
        let p1 = phoff;
        put32(&mut b, p1, 3);
        put32(&mut b, p1 + 4, 4);
        put64(&mut b, p1 + 8, interp_off as u64);
        put64(&mut b, p1 + 16, interp_off as u64);
        put64(&mut b, p1 + 32, interp_filesz);
        put64(&mut b, p1 + 40, interp_filesz);
        // PH2 PT_DYNAMIC
        let p2 = phoff + 56;
        put32(&mut b, p2, 2);
        put32(&mut b, p2 + 4, 4);
        put64(&mut b, p2 + 8, dyn_off as u64);
        put64(&mut b, p2 + 16, dyn_off as u64);
        put64(&mut b, p2 + 32, (16 * 4) as u64);
        put64(&mut b, p2 + 40, (16 * 4) as u64);
        b[interp_off..interp_off + interp_bytes.len()].copy_from_slice(&interp_bytes);
        b[dynstr_off..dynstr_off + dynstr.len()].copy_from_slice(&dynstr);
        let mut di = dyn_off;
        for off in &needed_offsets {
            put64(&mut b, di, 1); // DT_NEEDED
            put64(&mut b, di + 8, *off);
            di += 16;
        }
        put64(&mut b, di, 5); // DT_STRTAB -> dynstr vaddr (off == vaddr layout)
        put64(&mut b, di + 8, dynstr_off as u64);
        di += 16;
        put64(&mut b, di, 10); // DT_STRSZ
        put64(&mut b, di + 8, dynstr.len() as u64);
        di += 16;
        put64(&mut b, di, 0);
        b
    }

    #[test]
    fn resolve_libraries_finds_and_reports_missing() {
        let base = std::env::temp_dir().join(format!("rustoot-elfload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let libdir = if cfg!(target_arch = "aarch64") {
            base.join("lib/aarch64-linux-musl")
        } else {
            base.join("lib/x86_64-linux-musl")
        };
        std::fs::create_dir_all(&libdir).unwrap();
        std::fs::write(libdir.join("libc.musl-aarch64.so.1"), b"fake").unwrap();
        let (resolved, missing, _dirs) =
            resolve_libraries(&base, &["libc.musl-aarch64.so.1", "libnope.so"], &[]);
        assert_eq!(resolved.len(), 1);
        assert_eq!(missing, vec!["libnope.so".to_string()]);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn synthetic_dynamic_plan() {
        let base = std::env::temp_dir().join(format!("rustoot-elfload2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let rootfs = base.join("rootfs");
        std::fs::create_dir_all(rootfs.join("bin")).unwrap();
        std::fs::create_dir_all(rootfs.join("lib")).unwrap();
        let interp = if cfg!(target_arch = "aarch64") {
            "/lib/ld-musl-aarch64.so.1"
        } else {
            "/lib64/ld-linux-x86-64.so.2"
        };
        let elf = synthetic_elf(Some(interp), &[]);
        std::fs::write(rootfs.join("bin/prog"), &elf).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                rootfs.join("bin/prog"),
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        }
        let interp_host = rootfs.join(interp.trim_start_matches('/'));
        std::fs::create_dir_all(interp_host.parent().unwrap()).unwrap();
        std::fs::write(&interp_host, &elf).unwrap();
        let plan = plan(&rootfs, &["prog".to_string(), "arg1".to_string()], "/").unwrap();
        assert!(matches!(plan.kind, PlanKind::Dynamic { .. }));
        assert_eq!(plan.argv[0], "/bin/prog");
        let file_idx = plan
            .argv
            .iter()
            .position(|a| a.contains(".argv0") && a.ends_with("/prog"))
            .expect("argv0 symlink path");
        if interp.contains("ld-linux") {
            assert!(plan.argv.contains(&"--argv0".to_string()));
        }
        let link_target = std::fs::read_link(&plan.argv[file_idx]).unwrap();
        assert!(link_target.to_string_lossy().ends_with("bin/prog"));
        assert_eq!(plan.argv[file_idx + 1], "arg1");
        let _ = std::fs::remove_dir_all(&base);
    }
}
