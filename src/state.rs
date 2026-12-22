//! Installed-distro metadata persisted as meta.json next to each rootfs.

use crate::config::Paths;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistroMeta {
    pub name: String,
    pub display_name: String,
    pub version: String,
    pub arch: String,
    pub installed_at_unix: i64,
    pub archive_url: String,
    pub archive_sha256: Option<String>,
    pub size_bytes: u64,
    /// Default guest shell (absolute path inside the rootfs).
    pub shell: String,
    /// How the writable layer is provided:
    /// "overlay" (namespace mode) or "rootfs" (proot fallback mode).
    pub writable_layer: String,
    pub snapshot_count: usize,
}

impl DistroMeta {
    pub fn save(&self, paths: &Paths) -> Result<()> {
        let file = paths.meta_file(&self.name);
        if let Some(parent) = file.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let text = serde_json::to_string_pretty(self)?;
        std::fs::write(&file, text)
            .with_context(|| format!("writing {}", file.display()))?;
        Ok(())
    }

    pub fn load(paths: &Paths, name: &str) -> Result<Self> {
        let file = paths.meta_file(name);
        let text = std::fs::read_to_string(&file)
            .with_context(|| format!("reading metadata {}", file.display()))?;
        let meta: DistroMeta = serde_json::from_str(&text)?;
        Ok(meta)
    }

    pub fn exists(paths: &Paths, name: &str) -> bool {
        paths.meta_file(name).exists()
    }

    pub fn list_installed(paths: &Paths) -> Result<Vec<DistroMeta>> {
        let mut out = Vec::new();
        if !paths.distros_dir.is_dir() {
            return Ok(out);
        }
        let mut names: Vec<PathBuf> = Vec::new();
        for entry in std::fs::read_dir(&paths.distros_dir)? {
            let entry = entry?;
            let p = entry.path();
            if p.is_dir() {
                names.push(p);
            }
        }
        names.sort();
        for dir in names {
            let name = dir
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            match Self::load(paths, &name) {
                Ok(m) => out.push(m),
                Err(e) => {
                    log::warn!("skipping distro dir {}: {e:#}", dir.display());
                }
            }
        }
        Ok(out)
    }
}

pub fn dir_size_bytes(path: &std::path::Path) -> u64 {
    let mut total: u64 = 0;
    let mut stack = vec![path.to_path_buf()];
    while let Some(p) = stack.pop() {
        let md = match std::fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if md.file_type().is_dir() {
            if let Ok(rd) = std::fs::read_dir(&p) {
                for e in rd.flatten() {
                    stack.push(e.path());
                }
            }
        } else {
            total = total.saturating_add(md.len());
        }
    }
    total
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Minimal RFC3339-ish UTC timestamp for display (no chrono dependency).
pub fn format_unix(ts: i64) -> String {
    if ts <= 0 {
        return "unknown".to_string();
    }
    let secs = ts.rem_euclid(60);
    let mins = (ts / 60).rem_euclid(60);
    let hours = (ts / 3600).rem_euclid(24);
    let days = ts / 86400;
    // civil-from-days algorithm (Howard Hinnant)
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02} {hours:02}:{mins:02}:{secs:02} UTC")
}
