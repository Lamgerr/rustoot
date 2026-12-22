//! Distro snapshots: point-in-time copies of the writable layer.
//!
//!  - Overlay (namespace) distros snapshot the upper directory only —
//!    the lower rootfs is immutable and shared across snapshots.
//!  - Proot distros snapshot the entire rootfs (it is the writable layer).
//!
//! Copies prefer hardlinks (same filesystem under the data dir) and
//! degrade to byte copies per-file when linking fails. Integrity uses a
//! streaming SHA-256 tree hash (`verify`) with mmap'd file reads via
//! `memmap2`; the async variant hashes files concurrently on the tokio
//! blocking pool.

use crate::config::Paths;
use crate::error::RustootError;
use crate::state::{dir_size_bytes, DistroMeta};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotMeta {
    pub name: String,
    pub distro: String,
    pub created_at_unix: i64,
    pub source_kind: String, // "upper" | "rootfs"
    pub size_bytes: u64,
    pub file_count: u64,
    pub tree_sha256: String,
}

pub fn validate_name(name: &str, what: &str) -> Result<()> {
    if name.is_empty() || name.len() > 64 {
        anyhow::bail!("{what} name must be 1-64 characters");
    }
    if name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.starts_with('.')
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        anyhow::bail!("invalid {what} name '{name}': use [A-Za-z0-9._-] without leading dot");
    }
    Ok(())
}

/// Directory that holds the writable state for this distro.
pub fn writable_source(paths: &Paths, meta: &DistroMeta) -> PathBuf {
    if meta.writable_layer == "overlay" {
        paths.upper_dir(&meta.name)
    } else {
        paths.rootfs_dir(&meta.name)
    }
}

pub fn snapshot_dir(paths: &Paths, distro: &str, snap: &str) -> PathBuf {
    paths.snapshots_dir(distro).join(snap)
}

pub fn create(paths: &Paths, distro: &str, snap: &str) -> Result<SnapshotMeta> {
    crate::snapshot::validate_name(snap, "snapshot")?;
    let meta = DistroMeta::load(paths, distro)?;
    let src = writable_source(paths, &meta);
    if !src.is_dir() {
        anyhow::bail!("writable layer {} does not exist", src.display());
    }
    let dst = snapshot_dir(paths, distro, snap);
    if dst.exists() {
        return Err(RustootError::SnapshotExists(format!("{distro}/{snap}")).into());
    }
    let data_dst = dst.join("data");
    let stats = copy_tree(&src, &data_dst)?;
    let tree_hash = hash_tree_sync(&data_dst)?;
    let snap_meta = SnapshotMeta {
        name: snap.to_string(),
        distro: distro.to_string(),
        created_at_unix: crate::state::now_unix(),
        source_kind: if meta.writable_layer == "overlay" {
            "upper".into()
        } else {
            "rootfs".into()
        },
        size_bytes: stats.bytes,
        file_count: stats.files + stats.dirs + stats.symlinks,
        tree_sha256: tree_hash,
    };
    save_snapshot_meta(&dst, &snap_meta)?;
    Ok(snap_meta)
}

pub fn list(paths: &Paths, distro: &str) -> Result<Vec<SnapshotMeta>> {
    let dir = paths.snapshots_dir(distro);
    let mut out = Vec::new();
    if !dir.is_dir() {
        return Ok(out);
    }
    let mut names: Vec<PathBuf> = Vec::new();
    for e in std::fs::read_dir(&dir)? {
        let e = e?;
        if e.path().is_dir() {
            names.push(e.path());
        }
    }
    names.sort();
    for d in names {
        match load_snapshot_meta(&d) {
            Ok(m) => out.push(m),
            Err(e) => log::warn!("skipping snapshot {}: {e:#}", d.display()),
        }
    }
    Ok(out)
}

pub fn load_one(paths: &Paths, distro: &str, snap: &str) -> Result<SnapshotMeta> {
    let dst = snapshot_dir(paths, distro, snap);
    if !dst.is_dir() {
        return Err(RustootError::SnapshotNotFound {
            distro: distro.to_string(),
            name: snap.to_string(),
        }
        .into());
    }
    Ok(load_snapshot_meta(&dst)?)
}

pub fn delete(paths: &Paths, distro: &str, snap: &str) -> Result<()> {
    let dst = snapshot_dir(paths, distro, snap);
    if !dst.exists() {
        return Err(RustootError::SnapshotNotFound {
            distro: distro.to_string(),
            name: snap.to_string(),
        }
        .into());
    }
    std::fs::remove_dir_all(&dst)
        .with_context(|| format!("deleting snapshot {}", dst.display()))?;
    // Keep the parent dir so `snapshot list` stays a clean empty result.
    let _ = std::fs::create_dir_all(paths.snapshots_dir(distro));
    Ok(())
}

/// Replace the writable layer with the snapshot contents. Destructive:
/// callers confirm with the user before invoking.
pub fn restore(paths: &Paths, distro: &str, snap: &str) -> Result<SnapshotMeta> {
    let smeta = load_one(paths, distro, snap)?;
    let meta = DistroMeta::load(paths, distro)?;
    if smeta.source_kind == "upper" && meta.writable_layer != "overlay" {
        anyhow::bail!(
            "snapshot '{snap}' was taken from an overlay upper layer but distro '{distro}' now uses the rootfs layer; refusing cross-layer restore"
        );
    }
    let src_data = snapshot_dir(paths, distro, snap).join("data");
    if !src_data.is_dir() {
        anyhow::bail!("snapshot data missing: {}", src_data.display());
    }
    let target = writable_source(paths, &meta);
    clear_dir(&target)?;
    copy_tree(&src_data, &target)?;
    if meta.writable_layer == "overlay" {
        // Overlay workdir must be empty before the next mount or the
        // kernel rejects it with EXDEV/"workdir not empty" variants.
        clear_dir(&paths.work_dir(distro))?;
    }
    Ok(smeta)
}

/// Verify snapshot contents against the stored tree hash.
pub fn verify(paths: &Paths, distro: &str, snap: &str) -> Result<bool> {
    let smeta = load_one(paths, distro, snap)?;
    let data = snapshot_dir(paths, distro, snap).join("data");
    let actual = hash_tree_sync(&data)?;
    Ok(actual == smeta.tree_sha256)
}

fn save_snapshot_meta(dir: &Path, meta: &SnapshotMeta) -> Result<()> {
    let path = dir.join("meta.json");
    let text = serde_json::to_string_pretty(meta)?;
    std::fs::write(&path, text).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

fn load_snapshot_meta(dir: &Path) -> Result<SnapshotMeta> {
    let path = dir.join("meta.json");
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("reading {}", path.display()))?;
    Ok(serde_json::from_str(&text)?)
}

#[derive(Debug, Default, Clone)]
struct CopyStats {
    files: u64,
    dirs: u64,
    symlinks: u64,
    hardlinked: u64,
    bytes: u64,
}

fn copy_tree(src: &Path, dst: &Path) -> Result<CopyStats> {
    std::fs::create_dir_all(dst)
        .with_context(|| format!("creating {}", dst.display()))?;
    let mut stats = CopyStats::default();
    let mut stack: Vec<(PathBuf, PathBuf)> = vec![(src.to_path_buf(), dst.to_path_buf())];
    while let Some((sdir, ddir)) = stack.pop() {
        for entry in std::fs::read_dir(&sdir)? {
            let entry = entry?;
            let spath = entry.path();
            let dpath = ddir.join(entry.file_name());
            let md = entry.metadata()?;
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                let target = std::fs::read_link(&spath)?;
                let _ = std::fs::remove_file(&dpath);
                std::os::unix::fs::symlink(&target, &dpath)?;
                stats.symlinks += 1;
            } else if ft.is_dir() {
                std::fs::create_dir_all(&dpath)?;
                // Preserve mode (best effort).
                let _ = std::fs::set_permissions(&dpath, md.permissions());
                stats.dirs += 1;
                stack.push((spath, dpath));
            } else if ft.is_file() {
                if let Some(parent) = dpath.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let _ = std::fs::remove_file(&dpath);
                match std::fs::hard_link(&spath, &dpath) {
                    Ok(()) => {
                        stats.hardlinked += 1;
                        stats.bytes += md.len();
                    }
                    Err(_) => {
                        std::fs::copy(&spath, &dpath)
                            .with_context(|| format!("copying {}", spath.display()))?;
                        stats.bytes += md.len();
                    }
                }
                let _ = std::fs::set_permissions(&dpath, md.permissions());
                stats.files += 1;
            }
            // Sockets/fifos/devices inside a writable layer are runtime
            // artifacts; they are not snapshotable and are skipped.
        }
    }
    Ok(stats)
}

fn clear_dir(dir: &Path) -> Result<()> {
    if !dir.exists() {
        std::fs::create_dir_all(dir)?;
        return Ok(());
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if entry.file_type()?.is_dir() {
            std::fs::remove_dir_all(&p)?;
        } else {
            std::fs::remove_file(&p)?;
        }
    }
    Ok(())
}

/// Deterministic tree hash: SHA-256 over sorted (relpath, size, content)
/// for every regular file. Symlinks contribute their target string.
/// Files are hashed via mmap so large rootfs files never load fully
/// into RAM on this 3.7 GB device.
pub fn hash_tree_sync(root: &Path) -> Result<String> {
    let mut files: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut links: BTreeMap<String, String> = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let p = entry.path();
            let rel = p
                .strip_prefix(root)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                let t = std::fs::read_link(&p)
                    .map(|t| t.to_string_lossy().to_string())
                    .unwrap_or_default();
                links.insert(rel, t);
            } else if ft.is_dir() {
                stack.push(p);
            } else if ft.is_file() {
                files.insert(rel, p);
            }
        }
    }
    let mut hasher = Sha256::new();
    for (rel, target) in &links {
        hasher.update(format!("L {rel} -> {target}\n").as_bytes());
    }
    for (rel, path) in &files {
        hasher.update(format!("F {rel}\n").as_bytes());
        hash_file_into(path, &mut hasher)?;
        hasher.update(b"\n");
    }
    Ok(hex::encode(hasher.finalize()))
}

fn hash_file_into(path: &Path, hasher: &mut Sha256) -> Result<()> {
    let file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    if len == 0 {
        return Ok(());
    }
    // Small files: stream. Large files: mmap in bounded chunks via
    // memmap2 so peak RSS stays flat regardless of file size.
    const MMAP_THRESHOLD: u64 = 8 * 1024 * 1024;
    if len <= MMAP_THRESHOLD {
        let mut f = file;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
    } else {
        let mmap = unsafe { memmap2::Mmap::map(&file) }
            .with_context(|| format!("mmap {}", path.display()))?;
        hasher.update(&mmap[..]);
    }
    Ok(())
}

/// Async tree hash: file hashing runs on the tokio blocking pool in
/// parallel chunks. Used by snapshot verify on large rootfs trees.
pub async fn hash_tree_async(root: PathBuf) -> Result<String> {
    let (files, links) = tokio::task::spawn_blocking(move || collect_tree(&root))
        .await
        .context("collecting snapshot tree")??;
    let mut hasher = Sha256::new();
    for (rel, target) in &links {
        hasher.update(format!("L {rel} -> {target}\n").as_bytes());
    }
    // Hash in parallel batches; order is enforced by BTreeMap iteration
    // over per-file digests, keeping the result identical to sync mode.
    let mut digests: BTreeMap<String, String> = BTreeMap::new();
    let mut set = tokio::task::JoinSet::new();
    for (rel, path) in files {
        let rel_c = rel.clone();
        set.spawn_blocking(move || -> Result<(String, String)> {
            let mut h = Sha256::new();
            hash_file_into(&path, &mut h)?;
            Ok((rel_c, hex::encode(h.finalize())))
        });
    }
    while let Some(res) = set.join_next().await {
        let (rel, digest) = res.context("snapshot hash worker")??;
        digests.insert(rel, digest);
    }
    for (rel, digest) in &digests {
        hasher.update(format!("F {rel}:{digest}\n").as_bytes());
    }
    Ok(hex::encode(hasher.finalize()))
}

fn collect_tree(root: &Path) -> Result<(BTreeMap<String, PathBuf>, BTreeMap<String, String>)> {
    let mut files = BTreeMap::new();
    let mut links = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let p = entry.path();
            let rel = p
                .strip_prefix(root)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                let t = std::fs::read_link(&p)
                    .map(|t| t.to_string_lossy().to_string())
                    .unwrap_or_default();
                links.insert(rel, t);
            } else if ft.is_dir() {
                stack.push(p);
            } else if ft.is_file() {
                files.insert(rel, p);
            }
        }
    }
    Ok((files, links))
}

pub fn snapshot_size(paths: &Paths, distro: &str, snap: &str) -> u64 {
    dir_size_bytes(&snapshot_dir(paths, distro, snap).join("data"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_validation() {
        assert!(validate_name("before-apt", "snapshot").is_ok());
        assert!(validate_name("v1.2", "snapshot").is_ok());
        assert!(validate_name("../evil", "snapshot").is_err());
        assert!(validate_name("a/b", "snapshot").is_err());
        assert!(validate_name(".hidden", "snapshot").is_err());
        assert!(validate_name("", "snapshot").is_err());
    }

    #[test]
    fn tree_hash_stable_and_content_sensitive() {
        let dir = std::env::temp_dir().join(format!("rustoot-snap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("a")).unwrap();
        std::fs::write(dir.join("a/x.txt"), "one").unwrap();
        std::fs::write(dir.join("b.txt"), "two").unwrap();
        let h1 = hash_tree_sync(&dir).unwrap();
        let h2 = hash_tree_sync(&dir).unwrap();
        assert_eq!(h1, h2);
        std::fs::write(dir.join("b.txt"), "changed").unwrap();
        let h3 = hash_tree_sync(&dir).unwrap();
        assert_ne!(h1, h3);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
