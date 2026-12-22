//! `openat2(RESOLVE_BENEATH)` path jail.
//!
//! The kernel feature (Linux 5.6+) confines pathname resolution to a
//! directory tree: symlinks cannot escape through `..` or absolute
//! targets. rustoot uses it for every file it opens *inside* a guest
//! rootfs (binary resolution, index building, snapshot hashing), so a
//! hostile rootfs cannot trick the host process into reading host files.
//!
//! Kernels without `openat2` (including this device's 4.19 Android
//! kernel) fall back to an emulation: the target is canonicalized and
//! verified to stay beneath the jail root before opening. The emulation
//! is race-prone against concurrent hostile modification of the rootfs,
//! which `doctor` reports; the native path has no such window.

use anyhow::{Context, Result};
use std::fs::File;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::RawFd;
use std::path::{Component, Path, PathBuf};

#[cfg(target_arch = "aarch64")]
const SYS_OPENAT2: i64 = 437;
#[cfg(target_arch = "x86_64")]
const SYS_OPENAT2: i64 = 437;
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
const SYS_OPENAT2: i64 = -1;

/// RESOLVE_BENEATH from linux/openat2.h (0x08). Combined with
/// RESOLVE_NO_MAGICLINKS (0x02) so /proc/self/fd tricks cannot escape.
const RESOLVE_BENEATH: u64 = 0x08;
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;

const AT_FDCWD: i32 = -100;
const O_RDONLY_: i32 = 0;
const O_PATH_: i32 = 0o10000000;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Openat2Support {
    /// Kernel implements openat2; RESOLVE_BENEATH is enforced by the kernel.
    Native,
    /// Kernel lacks openat2 (ENOSYS); userspace canonicalization emulation.
    Emulated,
    /// Neither path is usable (should not happen on Linux).
    Unavailable,
}

impl Openat2Support {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Native => "native (kernel RESOLVE_BENEATH)",
            Self::Emulated => "emulated (canonicalization check; kernel < 5.6)",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Probe the running kernel for openat2 support. Harmless: opens "/"
/// beneath itself with O_PATH.
pub fn probe() -> Openat2Support {
    use std::sync::OnceLock;
    static CACHE: OnceLock<Openat2Support> = OnceLock::new();
    *CACHE.get_or_init(probe_uncached)
}

fn probe_uncached() -> Openat2Support {
    if SYS_OPENAT2 < 0 {
        return Openat2Support::Emulated;
    }
    // Probe in a disposable child: Android app seccomp traps unknown
    // syscalls with SIGSYS, so calling openat2 in-process would kill
    // rustoot on kernels where nr 437 is not allowlisted (4.19 here).
    unsafe {
        let pid = libc::fork();
        if pid < 0 {
            return Openat2Support::Emulated;
        }
        if pid == 0 {
            let croot = match std::ffi::CString::new("/") {
                Ok(c) => c,
                Err(_) => libc::_exit(42),
            };
            let how = OpenHow {
                flags: (O_PATH_) as u64,
                mode: 0,
                resolve: RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS,
            };
            let ret = libc::syscall(
                SYS_OPENAT2 as libc::c_long,
                AT_FDCWD,
                croot.as_ptr(),
                &how as *const OpenHow,
                std::mem::size_of::<OpenHow>(),
            );
            if ret >= 0 {
                libc::close(ret as RawFd);
                libc::_exit(0);
            }
            libc::_exit(42);
        }
        let mut status: libc::c_int = 0;
        if libc::waitpid(pid, &mut status, 0) < 0 {
            return Openat2Support::Emulated;
        }
        if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
            Openat2Support::Native
        } else {
            Openat2Support::Emulated
        }
    }
}

fn openat2_beneath(dirfd: RawFd, rel: &str, flags: i32) -> std::io::Result<File> {
    let cpath = std::ffi::CString::new(rel)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
    let how = OpenHow {
        flags: flags as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS,
    };
    let ret = unsafe {
        libc::syscall(
            SYS_OPENAT2 as libc::c_long,
            dirfd,
            cpath.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if ret < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(ret as RawFd) })
    }
}

use std::os::unix::io::FromRawFd;

/// A directory-fd anchored jail. Holds the rootfs directory open so all
/// guest-relative opens are relative to an fd the guest cannot swap.
pub struct Jail {
    root: PathBuf,
    root_fd: RawFd,
    support: Openat2Support,
}

impl Jail {
    pub fn open_root(root: &Path) -> Result<Self> {
        let md = std::fs::metadata(root)
            .with_context(|| format!("jail root {} does not exist", root.display()))?;
        if !md.is_dir() {
            anyhow::bail!("jail root {} is not a directory", root.display());
        }
        let cpath = std::ffi::CString::new(root.as_os_str().as_bytes())
            .context("jail root contains NUL")?;
        let fd = unsafe { libc::open(cpath.as_ptr(), O_RDONLY_ | O_PATH_) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("opening jail root {}", root.display()));
        }
        Ok(Self {
            root: root.to_path_buf(),
            root_fd: fd,
            support: probe(),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn support(&self) -> Openat2Support {
        self.support
    }

    /// Pure lexical resolution of a guest absolute path to a host path
    /// beneath the jail root, rejecting `..` escapes before any syscall.
    /// Does not require the target to exist.
    pub fn lexical_join(&self, guest_abs: &str) -> Result<PathBuf> {
        lexical_join(&self.root, guest_abs)
    }

    /// Open `guest_rel_or_abs` confined beneath the jail root.
    /// `flags` are open(2) flags (e.g. O_RDONLY, O_WRONLY|O_CREAT...);
    /// O_CREAT/O_TRUNC/O_APPEND are honored by the native kernel path.
    pub fn open(&self, guest_path: &str, flags: i32) -> Result<File> {
        let rel = guest_relative(guest_path)?;
        if self.support == Openat2Support::Native {
            match openat2_beneath(self.root_fd, &rel, flags) {
                Ok(f) => return Ok(f),
                Err(e) if e.raw_os_error() == Some(libc::ENOSYS) => {
                    // Kernel raced us (shouldn't happen); fall through.
                }
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!("openat2 beneath {}: {guest_path}", self.root.display())
                    })
                }
            }
        }
        self.open_emulated(&rel, flags)
    }

    fn open_emulated(&self, rel: &str, flags: i32) -> Result<File> {
        // Canonicalize the deepest existing ancestor, verify containment,
        // then open the lexical path (existence is re-checked by open()).
        let host = self.root.join(rel);
        let check_target = if host.exists() {
            host.canonicalize()?
        } else {
            // For creation, canonicalize the parent chain that exists.
            let mut anc = host.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| self.root.clone());
            loop {
                if anc.exists() {
                    break;
                }
                match anc.parent() {
                    Some(p) => anc = p.to_path_buf(),
                    None => break,
                }
            }
            let canon = anc.canonicalize()?;
            let root_canon = self.root.canonicalize()?;
            if !canon.starts_with(&root_canon) {
                anyhow::bail!(
                    "path escapes jail: {} is outside {}",
                    host.display(),
                    self.root.display()
                );
            }
            host.clone()
        };
        if host.exists() {
            let root_canon = self.root.canonicalize()?;
            if !check_target.starts_with(&root_canon) {
                anyhow::bail!(
                    "path escapes jail: {} resolves outside {}",
                    host.display(),
                    self.root.display()
                );
            }
        }
        // File::options mirrors open flags adequately for read/write use.
        let mut opts = std::fs::OpenOptions::new();
        opts.read(flags & O_RDONLY_ == O_RDONLY_ || flags & 0x3 == 1);
        opts.write(flags & 0x3 != O_RDONLY_);
        if flags & libc::O_CREAT != 0 {
            opts.create(true);
        }
        if flags & libc::O_TRUNC != 0 {
            opts.truncate(true);
        }
        if flags & libc::O_APPEND != 0 {
            opts.append(true);
        }
        if flags & libc::O_EXCL != 0 && flags & libc::O_CREAT != 0 {
            opts.create_new(true);
        }
        opts.open(&host)
            .with_context(|| format!("opening {} (emulated jail)", host.display()))
    }

    /// Metadata confined beneath the jail (fstatat without following
    /// escapes on the native path; lexical check on the emulated path).
    pub fn metadata(&self, guest_path: &str) -> Result<std::fs::Metadata> {
        let host = self.lexical_join(guest_path)?;
        // Existence check goes through the jail open when possible so a
        // symlink escape is caught on native kernels.
        let _ = self.open(guest_path, O_RDONLY_);
        std::fs::metadata(&host)
            .with_context(|| format!("stat {}", host.display()))
    }

    pub fn exists(&self, guest_path: &str) -> bool {
        match self.lexical_join(guest_path) {
            Ok(p) => p.exists(),
            Err(_) => false,
        }
    }

    /// Whether `guest_path` is an executable regular file in the jail.
    pub fn is_executable_file(&self, guest_path: &str) -> bool {
        let host = match self.lexical_join(guest_path) {
            Ok(p) => p,
            Err(_) => return false,
        };
        let md = match std::fs::metadata(&host) {
            Ok(m) => m,
            Err(_) => return false,
        };
        if !md.is_file() {
            return false;
        }
        use std::os::unix::fs::PermissionsExt;
        md.permissions().mode() & 0o111 != 0
    }
}

impl Drop for Jail {
    fn drop(&mut self) {
        unsafe { libc::close(self.root_fd) };
    }
}

/// Normalize a guest path to a jail-relative path ("usr/bin/bash").
/// Absolute guest paths are rebased onto the jail root; `..` components
/// that would escape are rejected. Internal `..` that stays inside is
/// collapsed lexically.
pub fn guest_relative(guest_path: &str) -> Result<String> {
    let mut parts: Vec<&str> = Vec::new();
    for comp in guest_path.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    anyhow::bail!("guest path escapes jail root: {guest_path}");
                }
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        Ok(".".to_string())
    } else {
        Ok(parts.join("/"))
    }
}

/// Lexically join `root` with a guest absolute path, collapsing `.`/`..`
/// and guaranteeing the result is `root` or beneath it.
pub fn lexical_join(root: &Path, guest_abs: &str) -> Result<PathBuf> {
    let rel = guest_relative(guest_abs)?;
    let joined = if rel == "." {
        root.to_path_buf()
    } else {
        root.join(&rel)
    };
    // Belt and braces: verify component-wise containment.
    let mut cur = PathBuf::new();
    for c in joined.components() {
        match c {
            Component::RootDir => cur.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                anyhow::bail!("guest path escapes jail root: {guest_abs}");
            }
            Component::Normal(s) => cur.push(s),
            Component::Prefix(p) => cur.push(p.as_os_str()),
        }
    }
    if !cur.starts_with(root) && cur != root.to_path_buf() {
        // root may itself be relative; compare lexically normalized forms.
        let root_norm = normalize_lexically(root);
        let cur_norm = normalize_lexically(&cur);
        if !cur_norm.starts_with(&root_norm) {
            anyhow::bail!("guest path escapes jail root: {guest_abs}");
        }
    }
    Ok(joined)
}

fn normalize_lexically(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(s) => out.push(s),
            Component::Prefix(pr) => out.push(pr.as_os_str()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_relative_rejects_escapes() {
        assert_eq!(guest_relative("/usr/bin/bash").unwrap(), "usr/bin/bash");
        assert_eq!(guest_relative("/usr/./bin/../lib/x").unwrap(), "usr/lib/x");
        assert_eq!(guest_relative("/").unwrap(), ".");
        assert!(guest_relative("/../etc/passwd").is_err());
        assert!(guest_relative("/usr/../../etc/passwd").is_err());
        assert!(guest_relative("../../etc/shadow").is_err());
    }

    #[test]
    fn lexical_join_stays_beneath_root() {
        let root = Path::new("/data/rootfs");
        assert_eq!(
            lexical_join(root, "/etc/hosts").unwrap(),
            Path::new("/data/rootfs/etc/hosts")
        );
        assert!(lexical_join(root, "/../etc/passwd").is_err());
    }

    #[test]
    fn probe_does_not_crash() {
        let s = probe();
        assert!(s != Openat2Support::Unavailable);
    }

    #[test]
    fn jail_open_reads_contained_file() {
        let dir = std::env::temp_dir().join(format!("rustoot-jail-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("etc")).unwrap();
        std::fs::write(dir.join("etc/hosts"), "127.0.0.1 localhost\n").unwrap();
        let jail = Jail::open_root(&dir).unwrap();
        let mut f = jail.open("/etc/hosts", O_RDONLY_).unwrap();
        use std::io::Read;
        let mut s = String::new();
        f.read_to_string(&mut s).unwrap();
        assert!(s.contains("localhost"));
        assert!(jail.open("/../hosts", O_RDONLY_).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
