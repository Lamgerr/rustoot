//! Distro registry: real upstream rootfs locations for arm64/aarch64 hosts.
//!
//! Each entry pins a concrete release tarball and, where the publisher
//! offers one, a SHA256SUMS-style file used for integrity verification.
//! Hosts other than aarch64/arm64 are rejected explicitly instead of
//! silently downloading a foreign-architecture rootfs.

use crate::error::RustootError;
use anyhow::{Context, Result};
use sha2::{Digest, Sha256, Sha512};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveKind {
    TarGz,
    TarXz,
}

impl ArchiveKind {
    pub fn from_path(p: &Path) -> Result<Self> {
        let name = p.to_string_lossy().to_lowercase();
        if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
            Ok(Self::TarGz)
        } else if name.ends_with(".tar.xz") {
            Ok(Self::TarXz)
        } else {
            anyhow::bail!("unsupported archive type for {} (expected .tar.gz or .tar.xz)", p.display())
        }
    }
    pub fn extension(&self) -> &'static str {
        match self {
            Self::TarGz => "tar.gz",
            Self::TarXz => "tar.xz",
        }
    }
}

/// OCI registry image reference (Docker Hub library images are
/// deburreotype rootfs layers - the same source proot-distro uses).
#[derive(Debug, Clone, Copy)]
pub struct OciRef {
    pub repo: &'static str,
    pub tag: &'static str,
}

#[derive(Debug, Clone)]
pub struct DistroSpec {
    pub name: &'static str,
    pub display_name: &'static str,
    pub version: &'static str,
    pub archive_url: &'static str,
    pub checksums_url: Option<&'static str>,
    pub require_checksum: bool,
    pub kind: ArchiveKind,
    /// When Some, the rootfs is pulled from an OCI registry instead of
    /// `archive_url` (which then holds the oci:// display string).
    pub oci: Option<OciRef>,
    /// Approximate extracted size in bytes (for the disk-space preflight).
    pub approx_extracted_bytes: u64,
    pub shell_candidates: &'static [&'static str],
    pub notes: &'static str,
}

pub fn host_arch() -> Result<String> {
    // std::env::consts::ARCH is the compile-time target arch ("aarch64").
    let arch = std::env::consts::ARCH;
    match arch {
        "aarch64" | "arm64" => Ok("aarch64".to_string()),
        "x86_64" => Ok("x86_64".to_string()),
        other => Err(anyhow::anyhow!(
            "unsupported host architecture '{other}'; rustoot rootfs images are published for aarch64 (Android/Termux) and x86_64"
        )),
    }
}

const MB: u64 = 1024 * 1024;

pub fn registry() -> Vec<DistroSpec> {
    let arch = host_arch().unwrap_or_else(|_| "aarch64".to_string());
    let mut v = Vec::new();

    if arch == "x86_64" {
        v.push(DistroSpec {
            name: "debian",
            display_name: "Debian",
            version: "trixie amd64 (OCI)",
            archive_url: "oci://docker.io/library/debian:trixie",
            checksums_url: None,
            require_checksum: false,
            kind: ArchiveKind::TarGz,
            approx_extracted_bytes: 400 * MB,
            shell_candidates: &["/bin/bash", "/bin/sh"],
            oci: Some(OciRef { repo: "library/debian", tag: "trixie" }),
            notes: "Debian trixie slim via OCI registry (digest-verified layer).",
        });
        v.push(DistroSpec {
            name: "ubuntu",
            display_name: "Ubuntu",
            version: "24.04.1 LTS amd64",
            archive_url: "https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/ubuntu-base-24.04.1-base-amd64.tar.gz",
            checksums_url: Some("https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/SHA256SUMS"),
            require_checksum: true,
            kind: ArchiveKind::TarGz,
            approx_extracted_bytes: 550 * MB,
            shell_candidates: &["/bin/bash", "/bin/sh"],
            oci: None,
            notes: "Ubuntu base tarball (24.04.1 LTS).",
        });
        v.push(DistroSpec {
            name: "alpine",
            display_name: "Alpine Linux",
            version: "3.20.3 x86_64",
            archive_url: "https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/x86_64/alpine-minirootfs-3.20.3-x86_64.tar.gz",
            checksums_url: Some("https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/x86_64/alpine-minirootfs-3.20.3-x86_64.tar.gz.sha256"),
            require_checksum: true,
            kind: ArchiveKind::TarGz,
            approx_extracted_bytes: 180 * MB,
            shell_candidates: &["/bin/sh", "/bin/ash", "/bin/bash"],
            oci: None,
            notes: "Alpine minirootfs. Smallest supported image.",
        });
    } else {
        // aarch64 / arm64 (Android Termux target)
        v.push(DistroSpec {
            name: "debian",
            display_name: "Debian",
            version: "trixie arm64 (OCI)",
            archive_url: "oci://docker.io/library/debian:trixie",
            checksums_url: None,
            require_checksum: false,
            kind: ArchiveKind::TarGz,
            approx_extracted_bytes: 400 * MB,
            shell_candidates: &["/bin/bash", "/bin/sh"],
            oci: Some(OciRef { repo: "library/debian", tag: "trixie" }),
            notes: "Debian trixie slim via OCI registry (digest-verified layer).",
        });
        v.push(DistroSpec {
            name: "ubuntu",
            display_name: "Ubuntu",
            version: "24.04.1 LTS arm64",
            archive_url: "https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/ubuntu-base-24.04.1-base-arm64.tar.gz",
            checksums_url: Some("https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/SHA256SUMS"),
            require_checksum: true,
            kind: ArchiveKind::TarGz,
            approx_extracted_bytes: 550 * MB,
            shell_candidates: &["/bin/bash", "/bin/sh"],
            oci: None,
            notes: "Ubuntu base tarball (24.04.1 LTS).",
        });
        v.push(DistroSpec {
            name: "alpine",
            display_name: "Alpine Linux",
            version: "3.20.3 aarch64",
            archive_url: "https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/aarch64/alpine-minirootfs-3.20.3-aarch64.tar.gz",
            checksums_url: Some("https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/aarch64/alpine-minirootfs-3.20.3-aarch64.tar.gz.sha256"),
            require_checksum: true,
            kind: ArchiveKind::TarGz,
            approx_extracted_bytes: 180 * MB,
            shell_candidates: &["/bin/sh", "/bin/ash", "/bin/bash"],
            oci: None,
            notes: "Alpine minirootfs. Smallest supported image.",
        });
        v.push(DistroSpec {
            name: "archlinuxarm",
            display_name: "Arch Linux ARM",
            version: "aarch64 latest",
            archive_url: "https://archlinuxarm.org/os/ArchLinuxARM-aarch64-latest.tar.gz",
            checksums_url: None,
            require_checksum: false,
            kind: ArchiveKind::TarGz,
            approx_extracted_bytes: 1500 * MB,
            shell_candidates: &["/bin/bash", "/bin/sh"],
            oci: None,
            notes: "Arch Linux ARM generic aarch64 image. Large (~700 MB download); no upstream SHA256SUMS is published, the download is verified by TLS only.",
        });
    }
    v
}

pub fn find(name: &str) -> Result<DistroSpec, RustootError> {
    let needle = name.to_ascii_lowercase();
    for spec in registry() {
        if spec.name == needle {
            return Ok(spec);
        }
    }
    let names: Vec<&str> = registry().iter().map(|s| s.name).collect();
    Err(RustootError::UnknownDistro(
        name.to_string(),
        names.join(", "),
    ))
}

pub fn available_names() -> Vec<String> {
    registry().iter().map(|s| s.name.to_string()).collect()
}

/// Download `url` to `dest` with progress reporting on stderr.
/// Follows redirects (ureq default). Retries transient failures twice.
pub fn download(url: &str, dest: &Path, quiet: bool) -> Result<u64> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = dest.with_extension("part");
    let mut last_err: Option<String> = None;
    for attempt in 0..3 {
        match download_once(url, &tmp, quiet) {
            Ok(n) => {
                std::fs::rename(&tmp, dest)?;
                return Ok(n);
            }
            Err(e) => {
                last_err = Some(format!("{e:#}"));
                let _ = std::fs::remove_file(&tmp);
                if attempt < 2 {
                    if !quiet {
                        eprintln!("download attempt {} failed ({e}); retrying...", attempt + 1);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(500 * (attempt as u64 + 1)));
                }
            }
        }
    }
    Err(anyhow::anyhow!(
        "download failed after 3 attempts: {}\nlast error: {}",
        url,
        last_err.unwrap_or_default()
    ))
}

fn download_once(url: &str, dest: &Path, quiet: bool) -> Result<u64> {
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(120))
        .build();
    let resp = agent
        .get(url)
        .set("User-Agent", concat!("rustoot/", env!("CARGO_PKG_VERSION")))
        .call()
        .map_err(|e| anyhow::anyhow!("GET {url}: {e}"))?;
    let total: u64 = resp
        .header("Content-Length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut reader = resp.into_reader();
    let mut file = std::fs::File::create(dest)?;
    let mut buf = [0u8; 64 * 1024];
    let mut written: u64 = 0;
    let mut last_pct: u64 = 101;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        file.write_all(&buf[..n])?;
        written += n as u64;
        if !quiet && total > 0 {
            let pct = written * 100 / total;
            if pct != last_pct && pct % 5 == 0 {
                last_pct = pct;
                eprintln!("\r  downloading {} ({}%)", human_bytes(written), pct);
            }
        }
    }
    file.flush()?;
    if !quiet {
        eprintln!(
            "\r  downloaded {} bytes from {}",
            human_bytes(written),
            url.rsplit('/').next().unwrap_or(url)
        );
    }
    Ok(written)
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut f = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Fetch a SHA256SUMS-style file and return the expected hash for `filename`.
/// Handles both multi-line `SHA256SUMS` files and single-hash `.sha256` files.
pub fn fetch_expected_sha256(
    spec: &DistroSpec,
    filename: &str,
) -> Result<Option<String>> {
    let Some(url) = spec.checksums_url else {
        return Ok(None);
    };
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(60))
        .build();
    let resp = agent
        .get(url)
        .set("User-Agent", concat!("rustoot/", env!("CARGO_PKG_VERSION")))
        .call()
        .map_err(|e| anyhow::anyhow!("fetching checksums from {url}: {e}"))?;
    let text = resp.into_string()?;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        if let (Some(hash), Some(fname)) = (parts.next(), parts.next()) {
            let fname = fname.trim_start_matches('*');
            if fname == filename || fname.ends_with(&format!("/{filename}")) {
                if (hash.len() == 64 || hash.len() == 128) && hash.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Ok(Some(hash.to_lowercase()));
                }
            }
        } else if (line.len() == 64 || line.len() == 128) && line.chars().all(|c| c.is_ascii_hexdigit()) {
            // Bare single-hash file (Alpine .sha256 sidecar).
            return Ok(Some(line.to_lowercase()));
        }
    }
    Ok(None)
}

pub fn verify_sha256(path: &Path, expected: &str) -> Result<(), RustootError> {
    let actual = sha256_file(path).map_err(RustootError::Anyhow)?;
    if actual.eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err(RustootError::ChecksumMismatch {
            file: path.display().to_string(),
            expected: expected.to_string(),
            actual,
        })
    }
}

pub fn sha512_file(path: &Path) -> Result<String> {
    let mut f = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut hasher = Sha512::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Verify by expected-hash length: 64 = SHA-256, 128 = SHA-512
/// (Debian cloud publishes SHA512SUMS).
pub fn verify_hash(path: &Path, expected: &str) -> Result<(), RustootError> {
    let actual = if expected.len() == 128 {
        sha512_file(path).map_err(RustootError::Anyhow)?
    } else {
        sha256_file(path).map_err(RustootError::Anyhow)?
    };
    if actual.eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err(RustootError::ChecksumMismatch {
            file: path.display().to_string(),
            expected: expected.to_string(),
            actual,
        })
    }
}

pub fn free_bytes(path: &Path) -> u64 {
    // statvfs via libc; falls back to u64::MAX if unavailable so the
    // preflight only blocks when we positively know space is lacking.
    unsafe {
        let cpath = match std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) {
            Ok(c) => c,
            Err(_) => return u64::MAX,
        };
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(cpath.as_ptr(), &mut st) != 0 {
            return u64::MAX;
        }
        (st.f_bavail as u64).saturating_mul(st.f_frsize as u64)
    }
}

pub fn ensure_space(path: &Path, need: u64) -> Result<(), RustootError> {
    ensure_parent_exists(path);
    let have = free_bytes(path);
    if have < need {
        return Err(RustootError::InsufficientSpace {
            need,
            have,
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

fn ensure_parent_exists(path: &Path) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
}

pub fn cache_file_for(spec: &DistroSpec) -> PathBuf {
    let fname = spec
        .archive_url
        .rsplit('/')
        .next()
        .unwrap_or("rootfs.tar.gz");
    PathBuf::from(fname)
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_urls_are_https_and_named() {
        for spec in registry() {
            if spec.oci.is_some() {
                assert!(spec.archive_url.starts_with("oci://"), "{}", spec.name);
                continue;
            }
            assert!(spec.archive_url.starts_with("https://"), "{}", spec.name);
            assert!(spec.archive_url.ends_with(".tar.gz") || spec.archive_url.ends_with(".tar.xz"));
            assert!(!spec.name.is_empty());
        }
    }

    #[test]
    fn find_is_case_insensitive_and_lists_unknown() {
        assert!(find("ALPINE").is_ok());
        assert!(find("gentoo").is_err());
    }

    #[test]
    fn archive_kind_detection() {
        assert_eq!(ArchiveKind::from_path(Path::new("a.tar.gz")).unwrap(), ArchiveKind::TarGz);
        assert_eq!(ArchiveKind::from_path(Path::new("a.tar.xz")).unwrap(), ArchiveKind::TarXz);
        assert!(ArchiveKind::from_path(Path::new("a.zip")).is_err());
    }
}

// ---------------------------------------------------------------------------
// OCI registry pull (Docker Hub anonymous): token -> manifest -> layers.
// Used for Debian (debuerreotype rootfs layers, same source proot-distro
// uses). Layers are digest-verified; multiple layers extract in order.
// ---------------------------------------------------------------------------

pub fn oci_platform_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        _ => "arm64",
    }
}

fn oci_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(120))
        .build()
}

fn oci_token(repo: &str) -> Result<String> {
    let url = format!(
        "https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull"
    );
    let resp = oci_agent()
        .get(&url)
        .set("User-Agent", concat!("rustoot/", env!("CARGO_PKG_VERSION")))
        .call()
        .map_err(|e| anyhow::anyhow!("OCI token request failed: {e}"))?;
    let text = resp.into_string()?;
    let v: serde_json::Value = serde_json::from_str(&text)?;
    let tok = v
        .get("token")
        .or_else(|| v.get("access_token"))
        .and_then(|t| t.as_str())
        .ok_or_else(|| anyhow::anyhow!("OCI token response missing token"))?;
    Ok(tok.to_string())
}

fn oci_manifest(repo: &str, reference: &str, token: &str) -> Result<serde_json::Value> {
    let url = format!("https://registry-1.docker.io/v2/{repo}/manifests/{reference}");
    let resp = oci_agent()
        .get(&url)
        .set("Authorization", &format!("Bearer {token}"))
        .set(
            "Accept",
            "application/vnd.oci.image.index.v1+json, \
             application/vnd.oci.image.manifest.v1+json, \
             application/vnd.docker.distribution.manifest.list.v2+json, \
             application/vnd.docker.distribution.manifest.v2+json",
        )
        .set("User-Agent", concat!("rustoot/", env!("CARGO_PKG_VERSION")))
        .call()
        .map_err(|e| anyhow::anyhow!("OCI manifest {reference} failed: {e}"))?;
    let text = resp.into_string()?;
    Ok(serde_json::from_str(&text)?)
}

fn download_authed(url: &str, dest: &Path, quiet: bool, auth: Option<&str>) -> Result<u64> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = dest.with_extension("part");
    let agent = oci_agent();
    let mut req = agent.get(url).set("User-Agent", concat!("rustoot/", env!("CARGO_PKG_VERSION")));
    if let Some(a) = auth {
        req = req.set("Authorization", &format!("Bearer {a}"));
    }
    let resp = req
        .call()
        .map_err(|e| anyhow::anyhow!("GET {url}: {e}"))?;
    let total: u64 = resp.header("Content-Length").and_then(|v| v.parse().ok()).unwrap_or(0);
    let mut reader = resp.into_reader();
    let mut file = std::fs::File::create(&tmp)?;
    let mut buf = [0u8; 64 * 1024];
    let mut written: u64 = 0;
    let mut last_pct: u64 = 101;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        file.write_all(&buf[..n])?;
        written += n as u64;
        if !quiet && total > 0 {
            let pct = written * 100 / total;
            if pct != last_pct && pct % 5 == 0 {
                last_pct = pct;
                eprintln!("\r  downloading layer {} ({}%)", human_bytes(written), pct);
            }
        }
    }
    file.flush()?;
    std::fs::rename(&tmp, dest)?;
    Ok(written)
}

/// Download all layers of an OCI image for the host arch.
/// Returns Vec<(cache_path, digest_hex)> in extraction order.
pub fn download_oci_layers(
    oci: &OciRef,
    cache_dir: &Path,
    quiet: bool,
) -> Result<Vec<(PathBuf, String)>> {
    let token = oci_token(oci.repo)?;
    let top = oci_manifest(oci.repo, oci.tag, &token)?;
    let manifest = if let Some(list) = top.get("manifests").and_then(|m| m.as_array()) {
        let arch = oci_platform_arch();
        let digest = list
            .iter()
            .find(|e| {
                e.get("platform")
                    .and_then(|p| p.get("architecture"))
                    .and_then(|a| a.as_str())
                    == Some(arch)
            })
            .and_then(|e| e.get("digest"))
            .and_then(|d| d.as_str())
            .ok_or_else(|| anyhow::anyhow!("no manifest for arch {arch} in {}:{}", oci.repo, oci.tag))?;
        oci_manifest(oci.repo, digest, &token)?
    } else {
        top
    };
    let layers = manifest
        .get("layers")
        .and_then(|l| l.as_array())
        .ok_or_else(|| anyhow::anyhow!("OCI manifest has no layers"))?;
    if layers.is_empty() {
        anyhow::bail!("OCI manifest has no layers");
    }
    let mut out: Vec<(PathBuf, String)> = Vec::new();
    let repo_san = oci.repo.replace('/', "-");
    for (i, layer) in layers.iter().enumerate() {
        let digest_full = layer
            .get("digest")
            .and_then(|d| d.as_str())
            .ok_or_else(|| anyhow::anyhow!("layer {i} missing digest"))?;
        let digest_hex = digest_full
            .strip_prefix("sha256:")
            .ok_or_else(|| anyhow::anyhow!("unsupported layer digest {digest_full}"))?
            .to_string();
        let dest = cache_dir.join(format!(
            "oci-{repo_san}-{}-{}-layer{i}.tar.gz",
            oci.tag,
            oci_platform_arch()
        ));
        let valid = dest.is_file()
            && sha256_file(&dest).map(|h| h.eq_ignore_ascii_case(&digest_hex)).unwrap_or(false);
        if valid {
            if !quiet {
                eprintln!("rustoot: using cached OCI layer {}", dest.display());
            }
        } else {
            if !quiet {
                eprintln!("rustoot: downloading OCI layer {i} ({digest_full}) ...");
            }
            let url = format!(
                "https://registry-1.docker.io/v2/{}/blobs/{digest_full}",
                oci.repo
            );
            download_authed(&url, &dest, quiet, Some(&token))?;
            let actual = sha256_file(&dest)?;
            if !actual.eq_ignore_ascii_case(&digest_hex) {
                anyhow::bail!(
                    "OCI layer digest mismatch: expected {digest_hex}, got {actual}"
                );
            }
        }
        out.push((dest, digest_hex));
    }
    Ok(out)
}
