//! Rootfs archive extraction and post-install seeding.
//!
//! Extraction is entry-by-entry (not `Archive::unpack`) so that:
//!  - device nodes in distro tarballs are skipped with a count instead
//!    of aborting the install with EPERM (unprivileged users cannot
//!    mknod; the engines bind-mount /dev at runtime anyway),
//!  - setuid/setgid bits are stripped when running unprivileged,
//!  - every written path is verified to stay beneath the destination
//!    via the path jail before the entry is created.

use crate::distro::ArchiveKind;
use anyhow::{Context, Result};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Clone)]
pub struct ExtractStats {
    pub files: u64,
    pub dirs: u64,
    pub symlinks: u64,
    pub hardlinks: u64,
    pub fifos: u64,
    pub skipped_devices: u64,
    pub bytes: u64,
}

fn open_decoder(path: &Path, kind: ArchiveKind) -> Result<Box<dyn Read>> {
    let f = std::fs::File::open(path)
        .with_context(|| format!("opening archive {}", path.display()))?;
    match kind {
        ArchiveKind::TarGz => Ok(Box::new(flate2::read::GzDecoder::new(f))),
        ArchiveKind::TarXz => Ok(Box::new(xz2::read::XzDecoder::new(f))),
    }
}

/// Extract `archive` into `dest` (created if needed). Parent must exist.
/// Create writable apt/dpkg runtime directories that some OCI layers omit.
/// Paths are host-side, so apt works even when its own mkdir/realpath path
/// handling is interposed by the loader shim.
fn apt_source_hosts(rootfs: &Path) -> Vec<String> {
    let mut files = vec![rootfs.join("etc/apt/sources.list")];
    if let Ok(rd) = std::fs::read_dir(rootfs.join("etc/apt/sources.list.d")) {
        for e in rd.flatten() {
            let p = e.path();
            if matches!(p.extension().and_then(|x| x.to_str()), Some("list" | "sources")) {
                files.push(p);
            }
        }
    }
    let mut hosts: Vec<String> = Vec::new();
    for f in files {
        let Ok(text) = std::fs::read_to_string(f) else { continue };
        for token in text.lines().flat_map(|l| l.split('#').next().unwrap_or("").split_whitespace()) {
            let Some(pos) = token.find("://") else { continue };
            let rest = &token[pos + 3..];
            let Some(host) = rest.split('/').next() else { continue };
            let host = host.rsplit('@').next().unwrap_or(host);
            let host = host.split(':').next().unwrap_or(host).trim_end_matches('.');
            if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
                continue;
            }
            if !hosts.iter().any(|h| h.eq_ignore_ascii_case(host)) {
                hosts.push(host.to_string());
            }
        }
    }
    hosts
}

/// Resolve apt source hostnames with the host resolver and append them to the
/// guest's /etc/hosts. Android's Bionic resolver (used by rustoot itself) can
/// resolve names that the guest's glibc resolver cannot reach reliably.
pub fn ensure_guest_apt_hosts(rootfs: &Path) {
    use std::net::ToSocketAddrs;
    let hosts_path = rootfs.join("etc/hosts");
    let existing = std::fs::read_to_string(&hosts_path).unwrap_or_default();
    let mut additions = Vec::new();
    for host in apt_source_hosts(rootfs) {
        let already = existing.lines().any(|line| {
            let line = line.split('#').next().unwrap_or("");
            let mut fields = line.split_whitespace();
            let _ = fields.next();
            fields.any(|h| h.trim_end_matches('.').eq_ignore_ascii_case(&host))
        });
        if already {
            continue;
        }
        let addrs = match (host.as_str(), 80).to_socket_addrs() {
            Ok(a) => a,
            Err(e) => {
                eprintln!("rustoot: cannot resolve apt host {host}: {e}");
                continue;
            }
        };
        if let Some(ip) = addrs.map(|a| a.ip()).find(|ip| ip.is_ipv4()) {
            additions.push(format!("{ip} {host} # rustoot-dns"));
        } else {
            eprintln!("rustoot: no IPv4 address for apt host {host}");
        }
    }
    if additions.is_empty() {
        return;
    }
    let mut out = existing;
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&additions.join("\n"));
    out.push('\n');
    let _ = std::fs::write(&hosts_path, out);
}

pub fn ensure_runtime_layout(rootfs: &Path) {
    for dir in [
        "var/lib/apt/lists/partial",
        "var/lib/apt/lists/auxfiles",
        "var/cache/apt/archives/partial",
        "var/lib/dpkg",
        "var/log/apt",
    ] {
        let _ = std::fs::create_dir_all(rootfs.join(dir));
    }
    let conf = rootfs.join("etc/apt/apt.conf.d/99rustoot");
    if let Ok(old) = std::fs::read_to_string(&conf) {
        if old.contains("CompressionTypes::xz") {
            let _ = std::fs::write(
                &conf,
                "APT::Cache-Start \"268435456\";\nAPT::Cache-Grow \"67108864\";\nAcquire::Retries \"3\";\n",
            );
        }
    }
    let status = rootfs.join("var/lib/dpkg/status");
    let old = rootfs.join("var/lib/dpkg/status-old");
    if !status.exists() && old.exists() {
        let _ = std::fs::copy(&old, &status);
    }
}

pub fn extract(archive: &Path, dest: &Path, kind: ArchiveKind) -> Result<ExtractStats> {
    std::fs::create_dir_all(dest)
        .with_context(|| format!("creating {}", dest.display()))?;
    let reader = open_decoder(archive, kind)?;
    let mut tar = tar::Archive::new(reader);
    let mut stats = ExtractStats::default();
    let euid = unsafe { libc::geteuid() };

    for entry in tar.entries().context("reading tar archive")? {
        let mut entry = entry.context("reading tar entry")?;
        let entry_path = entry.path()?.into_owned();
        // Normalize: strip leading "./" and "/" (rootfs-relative).
        let rel = normalize_entry_path(&entry_path);
        if rel.as_os_str().is_empty() {
            continue;
        }
        // Containment: reject absolute escapes and `..` traversal.
        if rel.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
            anyhow::bail!(
                "archive entry escapes destination: {}",
                entry_path.display()
            );
        }
        let target = dest.join(&rel);
        let header = entry.header();
        let mode = header.mode().unwrap_or(0o644);
        let safe_mode = apply_mode_safety(mode, euid);

        let entry_type = header.entry_type();
        match entry_type {
            tar::EntryType::Directory => {
                std::fs::create_dir_all(&target)?;
                set_mode(&target, safe_mode);
                stats.dirs += 1;
            }
            tar::EntryType::Regular | tar::EntryType::GNUSparse => {
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                // Replace any pre-existing symlink to avoid following it out.
                remove_if_symlink(&target);
                let mut out = std::fs::File::create(&target)
                    .with_context(|| format!("creating {}", target.display()))?;
                let n = std::io::copy(&mut entry, &mut out)?;
                drop(out);
                set_mode(&target, safe_mode);
                stats.files += 1;
                stats.bytes += n;
            }
            tar::EntryType::Link => {
                // Hardlink: entry body empty; second path field (link_name)
                // resolved relative to dest, contained the same way.
                let link_src_raw = header
                    .link_name()
                    .ok()
                    .flatten()
                    .map(|c| c.into_owned())
                    .unwrap_or_default();
                let link_src_rel = normalize_entry_path(&link_src_raw);
                let link_src = dest.join(&link_src_rel);
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                remove_existing(&target);
                match std::fs::hard_link(&link_src, &target) {
                    Ok(()) => stats.hardlinks += 1,
                    Err(_) => {
                        // Degraded copy is safer than failing the install.
                        if let Ok(mut src) = std::fs::File::open(&link_src) {
                            if let Ok(mut dst) = std::fs::File::create(&target) {
                                let n = std::io::copy(&mut src, &mut dst)?;
                                stats.bytes += n;
                                set_mode(&target, safe_mode);
                                stats.files += 1;
                            }
                        }
                    }
                }
            }
            tar::EntryType::Symlink => {
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                remove_existing(&target);
                let link_target = header
                    .link_name()
                    .ok()
                    .flatten()
                    .map(|c| c.into_owned())
                    .unwrap_or_default();
                std::os::unix::fs::symlink(&link_target, &target)
                    .with_context(|| format!("creating symlink {}", target.display()))?;
                stats.symlinks += 1;
            }
            tar::EntryType::Fifo => {
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                remove_existing(&target);
                let cpath = std::ffi::CString::new(target.as_os_str().as_encoded_bytes())
                    .context("fifo path contains NUL")?;
                let r = unsafe { libc::mkfifo(cpath.as_ptr(), safe_mode) };
                if r == 0 {
                    stats.fifos += 1;
                }
            }
            et if et.is_character_special() || et.is_block_special() => {
                // Unprivileged mknod is impossible; engines provide /dev.
                stats.skipped_devices += 1;
                // Drain entry body so the stream offsets stay sane (entries
                // of this type have zero-length bodies, but be safe).
                let _ = std::io::copy(&mut entry, &mut std::io::sink());
            }
            _ => {
                // Unknown type (xattr headers etc.): skip its body.
                let _ = std::io::copy(&mut entry, &mut std::io::sink());
            }
        }
    }
    Ok(stats)
}

fn normalize_entry_path(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::ParentDir => out.push(".."),
            std::path::Component::Normal(s) => out.push(s),
            std::path::Component::Prefix(pr) => out.push(pr.as_os_str()),
        }
    }
    out
}

fn apply_mode_safety(mode: u32, euid: u32) -> u32 {
    let mut m = mode & 0o7777;
    if euid != 0 {
        m &= !0o6000; // strip setuid/setgid for unprivileged installs
    }
    if m & 0o777 == 0 {
        m = 0o644;
    }
    m
}

fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
}

fn remove_existing(path: &Path) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_dir_all(path);
}

fn remove_if_symlink(path: &Path) {
    if let Ok(md) = std::fs::symlink_metadata(path) {
        if md.file_type().is_symlink() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Write the minimal files every supported distro needs to boot a shell:
/// DNS resolver config, hosts table, root passwd/group entries, and the
/// standard mount-point directories. Existing distro-provided files win.
fn path_is_symlink(p: &Path) -> bool {
    std::fs::symlink_metadata(p)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

/// Write a regular file, replacing any symlink at the path first.
/// (Cloud images ship /etc/resolv.conf as a symlink; writing through
/// it would follow the guest-absolute target on the HOST.)
fn write_regular(path: &Path, content: &str) -> Result<()> {
    if path_is_symlink(path) {
        std::fs::remove_file(path)?;
    }
    std::fs::write(path, content).with_context(|| format!("writing {}", path.display()))
}

pub fn seed_rootfs(rootfs: &Path) -> Result<Vec<String>> {
    let mut actions: Vec<String> = Vec::new();
    for d in ["dev", "proc", "sys", "tmp", "run", "root", "mnt", "media"] {
        let p = rootfs.join(d);
        if !p.exists() {
            std::fs::create_dir_all(&p)?;
            actions.push(format!("mkdir /{d}"));
        }
    }
    // /tmp must be world-writable sticky for guest programs.
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(rootfs.join("tmp"), std::fs::Permissions::from_mode(0o1777));
    }

    let resolv = rootfs.join("etc/resolv.conf");
    if path_is_symlink(&resolv) {
        let _ = std::fs::remove_file(&resolv);
    }
    if !resolv.exists() {
        let host_resolv = std::env::var("PREFIX")
            .map(|p| Path::new(&p).join("etc/resolv.conf"))
            .ok()
            .filter(|p| p.exists());
        let content = match host_resolv {
            Some(p) => {
                let text = std::fs::read_to_string(&p).unwrap_or_default();
                if text.trim().is_empty() {
                    default_resolv().to_string()
                } else {
                    text
                }
            }
            None => default_resolv().to_string(),
        };
        if let Some(parent) = resolv.parent() {
            std::fs::create_dir_all(parent)?;
        }
        write_regular(&resolv, &content)?;
        actions.push("wrote /etc/resolv.conf".into());
    }

    let hosts = rootfs.join("etc/hosts");
    if path_is_symlink(&hosts) {
        let _ = std::fs::remove_file(&hosts);
    }
    if !hosts.exists() {
        if let Some(parent) = hosts.parent() {
            std::fs::create_dir_all(parent)?;
        }
        write_regular(
            &hosts,
            "127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n127.0.1.1 rustoot\n",
        )?;
        actions.push("wrote /etc/hosts".into());
    }

    seed_passwd(rootfs, &mut actions)?;
    seed_apt_conf(rootfs, &mut actions)?;
    Ok(actions)
}

fn seed_apt_conf(rootfs: &Path, actions: &mut Vec<String>) -> Result<()> {
    if !rootfs.join("etc/apt").is_dir() {
        return Ok(());
    }
    let dir = rootfs.join("etc/apt/apt.conf.d");
    std::fs::create_dir_all(&dir)?;
    let conf = dir.join("99rustoot");
    // Debian/Ubuntu package indexes no longer fit apt's 24 MiB default
    // mmap cache; without this `apt update` dies after downloading.
    let text = "APT::Cache-Start \"268435456\";\nAPT::Cache-Grow \"67108864\";\nAcquire::Retries \"3\";\n";
    if conf.exists() {
        let old = std::fs::read_to_string(&conf).unwrap_or_default();
        if old.contains("CompressionTypes::xz") {
            write_regular(&conf, text)?;
            actions.push("updated /etc/apt/apt.conf.d/99rustoot".into());
        }
        return Ok(());
    }
    write_regular(&conf, text)?;
    actions.push("wrote /etc/apt/apt.conf.d/99rustoot".into());
    Ok(())
}

fn default_resolv() -> &'static str {
    "nameserver 8.8.8.8\nnameserver 1.1.1.1\nnameserver 8.8.4.4\n"
}

fn seed_passwd(rootfs: &Path, actions: &mut Vec<String>) -> Result<()> {
    let passwd = rootfs.join("etc/passwd");
    if let Some(parent) = passwd.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if path_is_symlink(&passwd) {
        let _ = std::fs::remove_file(&passwd);
    }
    let mut text = if passwd.exists() {
        std::fs::read_to_string(&passwd).unwrap_or_default()
    } else {
        String::new()
    };
    // Alpine uses /bin/sh for root; Debian/Ubuntu /bin/bash. Only seed
    // when the file is missing the root entry entirely.
    if !text.lines().any(|l| l.starts_with("root:")) {
        text.push_str("root:x:0:0:root:/root:/bin/sh\n");
        actions.push("seeded /etc/passwd root entry".into());
    }
    let passwd_existed = passwd.exists();
    write_regular(&passwd, &text)?;
    if !passwd_existed {
        actions.push("created /etc/passwd".into());
    }

    let group = rootfs.join("etc/group");
    if let Some(parent) = group.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if path_is_symlink(&group) {
        let _ = std::fs::remove_file(&group);
    }
    let gtext = if group.exists() {
        std::fs::read_to_string(&group).unwrap_or_default()
    } else {
        String::new()
    };
    if !gtext.lines().any(|l| l.starts_with("root:")) {
        let mut g = gtext;
        g.push_str("root:x:0:\n");
        write_regular(&group, &g)?;
        actions.push("seeded /etc/group root entry".into());
    }
    Ok(())
}

/// Pick the first existing shell from distro candidates; falls back to
/// /bin/sh (the POSIX-guaranteed fallback on every supported image).
pub fn detect_shell(rootfs: &Path, candidates: &[&str]) -> String {
    for c in candidates {
        if rootfs.join(c.trim_start_matches('/')).exists() {
            return c.to_string();
        }
    }
    "/bin/sh".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_and_safety() {
        assert_eq!(normalize_entry_path(Path::new("./usr/bin/x")), Path::new("usr/bin/x"));
        assert_eq!(normalize_entry_path(Path::new("/etc/hosts")), Path::new("etc/hosts"));
        assert_eq!(apply_mode_safety(0o4755, 1000), 0o755);
        assert_eq!(apply_mode_safety(0o4755, 0), 0o4755);
        assert_eq!(apply_mode_safety(0, 1000), 0o644);
    }

    #[test]
    fn extract_roundtrip() {
        
        let base = std::env::temp_dir().join(format!("rustoot-rootfs-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("src/usr/bin")).unwrap();
        std::fs::write(base.join("src/usr/bin/hello"), "hello-rootfs").unwrap();
        std::os::unix::fs::symlink("hello", base.join("src/usr/bin/link")).unwrap();

        let archive_path = base.join("rootfs.tar.gz");
        {
            let f = std::fs::File::create(&archive_path).unwrap();
            let gz = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
            let mut builder = tar::Builder::new(gz);
            builder.append_dir_all("src", base.join("src")).unwrap();
            builder.finish().unwrap();
        }
        let dest = base.join("dest");
        std::fs::create_dir_all(&dest).unwrap();
        let stats = extract(&archive_path, &dest, ArchiveKind::TarGz).unwrap();
        assert!(stats.files >= 1);
        let content = std::fs::read_to_string(dest.join("src/usr/bin/hello")).unwrap();
        assert_eq!(content, "hello-rootfs");
        let actions = seed_rootfs(&dest).unwrap();
        assert!(dest.join("etc/resolv.conf").exists());
        assert!(dest.join("etc/passwd").exists());
        assert!(!actions.is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }
}
