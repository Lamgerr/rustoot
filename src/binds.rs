//! Host->guest bind specifications shared by all engines.

use anyhow::Result;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bind {
    pub src: PathBuf,
    pub dst: String, // guest absolute path
    pub readonly: bool,
}

/// Parse `src[:dst[:ro|rw]]`. dst defaults to src when src is absolute.
pub fn parse_bind(s: &str) -> Result<Bind> {
    let parts: Vec<&str> = s.split(':').collect();
    let (src_s, dst_s, readonly) = match parts.as_slice() {
        [src] => (*src, *src, false),
        [src, dst] => (*src, *dst, false),
        [src, dst, mode] => {
            let ro = match *mode {
                "ro" | "readonly" => true,
                "rw" | "readwrite" => false,
                other => anyhow::bail!("invalid bind mode '{other}' in '{s}' (expected ro|rw)"),
            };
            (*src, *dst, ro)
        }
        _ => anyhow::bail!("invalid bind '{s}' (expected src[:dst[:ro|rw]])"),
    };
    if src_s.is_empty() {
        anyhow::bail!("empty bind source in '{s}'");
    }
    let src = PathBuf::from(expand_home(src_s));
    let dst = if dst_s.starts_with('/') {
        dst_s.to_string()
    } else {
        format!("/{dst_s}")
    };
    Ok(Bind { src, dst, readonly })
}

fn expand_home(s: &str) -> String {
    if let Some(rest) = s.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return format!("{home}/{rest}");
        }
    }
    if s == "~" {
        if let Ok(home) = std::env::var("HOME") {
            return home;
        }
    }
    s.to_string()
}

/// Default host bindings that make a guest usable on Android:
/// devices, proc, sysfs, shared storage, and the Termux home under
/// /root/host-home. Missing sources are skipped, never fatal.
pub fn default_binds() -> Vec<Bind> {
    let mut v: Vec<Bind> = Vec::new();
    for p in ["/dev", "/proc", "/sys"] {
        if Path::new(p).exists() {
            v.push(Bind {
                src: PathBuf::from(p),
                dst: p.to_string(),
                readonly: p == "/sys",
            });
        }
    }
    for p in ["/sdcard", "/storage/emulated/0"] {
        if Path::new(p).is_dir() {
            v.push(Bind {
                src: PathBuf::from(p),
                dst: p.to_string(),
                readonly: false,
            });
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let home_path = PathBuf::from(&home);
        if home_path.is_dir() {
            v.push(Bind {
                src: home_path,
                dst: "/root/host-home".to_string(),
                readonly: false,
            });
        }
    }
    if let Ok(prefix) = std::env::var("PREFIX") {
        let resolv = Path::new(&prefix).join("etc/resolv.conf");
        if resolv.is_file() {
            v.push(Bind {
                src: resolv,
                dst: "/etc/resolv.conf".to_string(),
                readonly: true,
            });
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bind_forms() {
        let b = parse_bind("/sdcard").unwrap();
        assert_eq!(b.src, PathBuf::from("/sdcard"));
        assert_eq!(b.dst, "/sdcard");
        assert!(!b.readonly);
        let b = parse_bind("/data/music:/music:ro").unwrap();
        assert_eq!(b.dst, "/music");
        assert!(b.readonly);
        let b = parse_bind("rel/path:guest").unwrap();
        assert_eq!(b.dst, "/guest");
        assert!(parse_bind("/a:/b:xx").is_err());
        assert!(parse_bind(":").is_err());
    }
}
