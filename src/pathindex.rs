//! O(1) guest-path index over a rootfs.
//!
//! Concept: pre-index the distro rootfs in a HashMap so guest absolute
//! paths resolve without repeated disk walks. The index is persisted
//! next to the distro (`index.json`) with acheap fingerprint (entry
//! count + newest mtime); `get` rebuilds when the fingerprint drifts.
//!
//! Honesty note: the index accelerates *rustoot's own* resolution
//! (command lookup, `rustoot path`, preflight stat checks). It cannot
//! accelerate syscalls issued by the guest itself — the kernel's dentry
//! cache already serves those, in both engines.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IndexFile {
    fingerprint_count: u64,
    fingerprint_newest_mtime_unix: i64,
    built_at_unix: i64,
    entries: HashMap<String, IndexEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexEntry {
    pub guest_path: String,
    pub is_dir: bool,
    pub executable: bool,
    pub size: u64,
}

#[derive(Debug)]
pub struct PathIndex {
    root: PathBuf,
    entries: HashMap<String, IndexEntry>,
    fingerprint_count: u64,
    fingerprint_newest_mtime_unix: i64,
}

impl PathIndex {
    pub fn index_file(root: &Path) -> PathBuf {
        // Stored beside the distro dir, not inside the rootfs (which is
        // the guest's filesystem and must stay pristine).
        root.parent()
            .map(|p| p.join("index.json"))
            .unwrap_or_else(|| PathBuf::from("index.json"))
    }

    /// Load the persisted index if its fingerprint still matches the
    /// live tree; otherwise rebuild and persist. `force` always rebuilds.
    pub fn load_or_build(root: &Path, force: bool) -> Result<Self> {
        if !force {
            if let Some(idx) = Self::try_load(root) {
                let (count, newest) = fingerprint(root);
                if count == idx.fingerprint_count
                    && newest == idx.fingerprint_newest_mtime_unix
                {
                    return Ok(idx);
                }
            }
        }
        let idx = Self::build(root)?;
        idx.persist()?;
        Ok(idx)
    }

    fn try_load(root: &Path) -> Option<Self> {
        let text = std::fs::read_to_string(Self::index_file(root)).ok()?;
        let f: IndexFile = serde_json::from_str(&text).ok()?;
        Some(Self {
            root: root.to_path_buf(),
            entries: f.entries,
            fingerprint_count: f.fingerprint_count,
            fingerprint_newest_mtime_unix: f.fingerprint_newest_mtime_unix,
        })
    }

    pub fn build(root: &Path) -> Result<Self> {
        let mut entries: HashMap<String, IndexEntry> = HashMap::new();
        // Seed common directories even if the walk misses them.
        for d in ["/", "/bin", "/usr/bin", "/lib", "/etc", "/root", "/tmp"] {
            entries.insert(
                d.to_string(),
                IndexEntry {
                    guest_path: d.to_string(),
                    is_dir: true,
                    executable: false,
                    size: 0,
                },
            );
        }
        let mut newest: i64 = 0;
        let mut count: u64 = 0;
        let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let rd = match std::fs::read_dir(&dir) {
                Ok(r) => r,
                Err(_) => continue,
            };
            for entry in rd.flatten() {
                let path = entry.path();
                let md = match entry.metadata() {
                    Ok(m) => m,
                    Err(_) => continue,
                };
                count += 1;
                let mtime = md
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                if mtime > newest {
                    newest = mtime;
                }
                let rel = match path.strip_prefix(root) {
                    Ok(r) => r,
                    Err(_) => continue,
                };
                let guest = format!(
                    "/{}",
                    rel.to_string_lossy().replace('\\', "/").trim_start_matches('/')
                );
                use std::os::unix::fs::PermissionsExt;
                let executable = !md.is_dir() && md.permissions().mode() & 0o111 != 0;
                let is_symlink = entry.file_type().map(|t| t.is_symlink()).unwrap_or(false);
                entries.insert(
                    guest.clone(),
                    IndexEntry {
                        guest_path: guest,
                        is_dir: md.is_dir() && !is_symlink,
                        executable,
                        size: md.len(),
                    },
                );
                if md.is_dir() && !is_symlink {
                    stack.push(path);
                }
            }
        }
        Ok(Self {
            root: root.to_path_buf(),
            entries,
            fingerprint_count: count,
            fingerprint_newest_mtime_unix: newest,
        })
    }

    pub fn persist(&self) -> Result<()> {
        let f = IndexFile {
            fingerprint_count: self.fingerprint_count,
            fingerprint_newest_mtime_unix: self.fingerprint_newest_mtime_unix,
            built_at_unix: crate::state::now_unix(),
            entries: self.entries.clone(),
        };
        let path = Self::index_file(&self.root);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let text = serde_json::to_string(&f)?;
        // Write-then-rename so a crash mid-write cannot corrupt the index.
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, text)
            .with_context(|| format!("writing {}", tmp.display()))?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// O(1) HashMap lookup of a guest absolute path. Returns the entry
    /// plus the verified host path beneath the rootfs.
    pub fn resolve(&self, guest_abs: &str) -> Option<(IndexEntry, PathBuf)> {
        // Escape attempts (`..` above the guest root) resolve to None:
        // the index never reports a host path outside the rootfs, and
        // callers distinguish "traversal" from "inside the jail".
        let norm = normalize_guest(guest_abs)?;
        let e = self.entries.get(&norm)?;
        let host = crate::pathjail::lexical_join(&self.root, &norm).ok()?;
        Some((e.clone(), host))
    }

    pub fn contains(&self, guest_abs: &str) -> bool {
        match normalize_guest(guest_abs) {
            Some(norm) => self.entries.contains_key(&norm),
            None => false,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn normalize_guest(p: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                // `..` at the guest root would escape the jail: reject
                // rather than clamp, matching pathjail::guest_relative.
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        Some("/".to_string())
    } else {
        Some(format!("/{}", parts.join("/")))
    }
}

fn fingerprint(root: &Path) -> (u64, i64) {
    let mut count: u64 = 0;
    let mut newest: i64 = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = match std::fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for entry in rd.flatten() {
            let md = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            count += 1;
            let mtime = md
                .modified()
                .ok()
                .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            if mtime > newest {
                newest = mtime;
            }
            if md.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    (count, newest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_and_resolve() {
        let dir = std::env::temp_dir().join(format!("rustoot-idx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("usr/bin")).unwrap();
        std::fs::create_dir_all(dir.join("etc")).unwrap();
        std::fs::write(dir.join("usr/bin/hello"), "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                dir.join("usr/bin/hello"),
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        }
        std::fs::write(dir.join("etc/hosts"), "127.0.0.1 localhost\n").unwrap();

        let idx = PathIndex::build(&dir).unwrap();
        assert!(idx.contains("/usr/bin/hello"));
        assert!(idx.contains("/etc/hosts"));
        assert!(!idx.contains("/bin/nope"));
        let (entry, host) = idx.resolve("/usr/bin/hello").unwrap();
        assert!(entry.executable);
        assert_eq!(host, dir.join("usr/bin/hello"));
        // Internal `..` that stays inside resolves; escaping `..` does not.
        assert!(idx.resolve("/etc/../etc/hosts").is_some());
        assert!(idx.resolve("/../etc/hosts").is_none());
        assert!(!idx.contains("/../../etc/passwd"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalize_cases() {
        assert_eq!(normalize_guest("/usr//bin/").unwrap(), "/usr/bin");
        assert_eq!(normalize_guest("/").unwrap(), "/");
        assert_eq!(normalize_guest("/a/b/../c").unwrap(), "/a/c");
        assert_eq!(normalize_guest("/../etc/passwd"), None);
        assert_eq!(normalize_guest("/a/../../etc/passwd"), None);
    }
}
