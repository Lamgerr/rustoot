//! Typed errors for rustoot subsystems.
use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RustootError {
    #[error("distro '{0}' is not installed (looked in {1})")]
    DistroNotFound(String, PathBuf),

    #[error("distro '{0}' is already installed (use --force to reinstall)")]
    DistroExists(String),

    #[error("unknown distro '{0}'; available: {1}")]
    UnknownDistro(String, String),

    #[error("unsupported host architecture '{0}'")]
    UnsupportedArch(String),

    #[error("download failed for {url}: {reason}")]
    Download { url: String, reason: String },

    #[error("checksum mismatch for {file}: expected {expected}, got {actual}")]
    ChecksumMismatch {
        file: String,
        expected: String,
        actual: String,
    },

    #[error("rootfs archive error: {0}")]
    Archive(String),

    #[error("namespace engine unavailable: {0}")]
    NamespaceUnavailable(String),

    #[error("mount operation failed: {0}")]
    Mount(String),

    #[error("seccomp filter failed: {0}")]
    Seccomp(String),

    #[error("snapshot '{name}' not found for distro '{distro}'")]
    SnapshotNotFound { distro: String, name: String },

    #[error("snapshot '{0}' already exists for distro (delete it first or choose another name)")]
    SnapshotExists(String),

    #[error("insufficient disk space: need {need} bytes, have {have} bytes free at {path}")]
    InsufficientSpace {
        need: u64,
        have: u64,
        path: PathBuf,
    },

    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Anyhow(#[from] anyhow::Error),
}

pub type Result<T> = std::result::Result<T, RustootError>;

impl From<serde_json::Error> for RustootError {
    fn from(e: serde_json::Error) -> Self {
        RustootError::Anyhow(anyhow::Error::new(e))
    }
}

impl From<toml::de::Error> for RustootError {
    fn from(e: toml::de::Error) -> Self {
        RustootError::Anyhow(anyhow::Error::new(e))
    }
}

impl From<toml::ser::Error> for RustootError {
    fn from(e: toml::ser::Error) -> Self {
        RustootError::Anyhow(anyhow::Error::new(e))
    }
}
