//! Configuration and Termux-aware path resolution.
//!
//! Layout (Termux default):
//!   $PREFIX/var/lib/rustoot/
//!     config.toml
//!     distros/<name>/meta.json
//!     distros/<name>/rootfs/      (lower, read-only layer)
//!     distros/<name>/upper/       (writable overlay upper layer)
//!     distros/<name>/work/        (overlay workdir)
//!     distros/<name>/merged/      (overlay mountpoint, namespace mode)
//!     distros/<name>/snapshots/<snap>/...
//!     cache/<archive>
//!
//! Overrides via environment:
//!   RUSTOOT_HOME     - force data directory
//!   RUSTOOT_CONFIG   - force config file path
//!   RUSTOOT_CACHE    - force download cache directory

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SeccompProfileName {
    Strict,
    Default,
    Permissive,
    Off,
}

impl SeccompProfileName {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "strict" => Ok(Self::Strict),
            "default" | "normal" => Ok(Self::Default),
            "permissive" => Ok(Self::Permissive),
            "off" | "none" => Ok(Self::Off),
            other => anyhow::bail!(
                "unknown seccomp profile '{other}' (expected strict|default|permissive|off)"
            ),
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Default => "default",
            Self::Permissive => "permissive",
            Self::Off => "off",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Default seccomp profile for `run` when none is passed on the CLI.
    pub seccomp_profile: SeccompProfileName,
    /// Bind host directories into the guest by default (in addition to /sdcard).
    pub default_binds: Vec<String>,
    /// Keep downloaded tarballs in the cache after install.
    pub keep_cache: bool,
    /// Force the userspace loader engine even where namespaces are available.
    #[serde(default, alias = "force_proot")]
    pub force_loader: bool,
    /// Fail hard instead of falling back when namespaces are unavailable.
    pub force_namespace: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            seccomp_profile: SeccompProfileName::Default,
            default_binds: Vec::new(),
            keep_cache: true,
            force_loader: false,
            force_namespace: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Paths {
    pub data_dir: PathBuf,
    pub config_file: PathBuf,
    pub distros_dir: PathBuf,
    pub cache_dir: PathBuf,
}

impl Paths {
    pub fn detect() -> Self {
        let data_dir = resolve_data_dir();
        let config_file = std::env::var_os("RUSTOOT_CONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|| data_dir.join("config.toml"));
        let distros_dir = data_dir.join("distros");
        let cache_dir = std::env::var_os("RUSTOOT_CACHE")
            .map(PathBuf::from)
            .unwrap_or_else(|| data_dir.join("cache"));
        Self {
            data_dir,
            config_file,
            distros_dir,
            cache_dir,
        }
    }

    pub fn distro_dir(&self, name: &str) -> PathBuf {
        self.distros_dir.join(name)
    }
    pub fn rootfs_dir(&self, name: &str) -> PathBuf {
        self.distro_dir(name).join("rootfs")
    }
    pub fn upper_dir(&self, name: &str) -> PathBuf {
        self.distro_dir(name).join("upper")
    }
    pub fn work_dir(&self, name: &str) -> PathBuf {
        self.distro_dir(name).join("work")
    }
    pub fn merged_dir(&self, name: &str) -> PathBuf {
        self.distro_dir(name).join("merged")
    }
    pub fn meta_file(&self, name: &str) -> PathBuf {
        self.distro_dir(name).join("meta.json")
    }
    pub fn snapshots_dir(&self, name: &str) -> PathBuf {
        self.distro_dir(name).join("snapshots")
    }

    pub fn ensure_layout(&self) -> Result<()> {
        for d in [
            &self.data_dir,
            &self.distros_dir,
            &self.cache_dir,
        ] {
            std::fs::create_dir_all(d)
                .with_context(|| format!("creating {}", d.display()))?;
        }
        Ok(())
    }

    pub fn load_config(&self) -> Result<Config> {
        if !self.config_file.exists() {
            let cfg = Config::default();
            self.save_config(&cfg)?;
            return Ok(cfg);
        }
        let text = std::fs::read_to_string(&self.config_file)
            .with_context(|| format!("reading {}", self.config_file.display()))?;
        let cfg: Config = toml::from_str(&text)
            .with_context(|| format!("parsing {}", self.config_file.display()))?;
        Ok(cfg)
    }

    pub fn save_config(&self, cfg: &Config) -> Result<()> {
        self.ensure_layout()?;
        let text = toml::to_string_pretty(cfg)?;
        std::fs::write(&self.config_file, text)
            .with_context(|| format!("writing {}", self.config_file.display()))?;
        Ok(())
    }
}

fn resolve_data_dir() -> PathBuf {
    if let Some(v) = std::env::var_os("RUSTOOT_HOME") {
        if !v.is_empty() {
            return PathBuf::from(v);
        }
    }
    // Termux sets PREFIX=/data/data/com.termux/files/usr
    if let Ok(prefix) = std::env::var("PREFIX") {
        let p = Path::new(&prefix);
        if p.is_absolute() {
            return p.join("var/lib/rustoot");
        }
    }
    // Termux fallback when PREFIX is unset (e.g. some shells).
    let termux_prefix = Path::new("/data/data/com.termux/files/usr");
    if termux_prefix.is_dir() {
        return termux_prefix.join("var/lib/rustoot");
    }
    // Generic Linux fallback following XDG_DATA_HOME / ~/.local/share.
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return Path::new(&xdg).join("rustoot");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return Path::new(&home).join(".local/share/rustoot");
    }
    PathBuf::from(".rustoot")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seccomp_profile_parse() {
        assert_eq!(SeccompProfileName::parse("strict").unwrap(), SeccompProfileName::Strict);
        assert_eq!(SeccompProfileName::parse("DEFAULT").unwrap(), SeccompProfileName::Default);
        assert_eq!(SeccompProfileName::parse("off").unwrap(), SeccompProfileName::Off);
        assert!(SeccompProfileName::parse("nope").is_err());
    }

    #[test]
    fn config_roundtrip() {
        let cfg = Config {
            seccomp_profile: SeccompProfileName::Strict,
            default_binds: vec!["/sdcard:/sdcard".into()],
            keep_cache: false,
            force_loader: true,
            force_namespace: false,
        };
        let text = toml::to_string_pretty(&cfg).unwrap();
        let back: Config = toml::from_str(&text).unwrap();
        assert_eq!(back.scope_profile_str(), "strict");
        assert!(back.force_loader);
        assert!(!back.keep_cache);
    }
}

impl Config {
    fn scope_profile_str(&self) -> String {
        self.seccomp_profile.as_str().to_string()
    }
}
