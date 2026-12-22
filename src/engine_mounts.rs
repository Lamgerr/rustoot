//! libc mount(2) wrappers used inside the guest mount namespace.
//! All operations run in the PID-1 grandchild after unshare, so they
//! only affect the private mount namespace.

use anyhow::{Context, Result};
use std::ffi::CString;
use std::path::Path;

fn cstr(p: &Path) -> Result<CString> {
    CString::new(p.as_os_str().as_encoded_bytes())
        .with_context(|| format!("path contains NUL: {}", p.display()))
}

fn mount_raw(
    source: Option<&Path>,
    target: &Path,
    fstype: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&CString>,
    what: &str,
) -> Result<()> {
    let src_c = match source {
        Some(p) => Some(cstr(p)?),
        None => None,
    };
    let dst_c = cstr(target)?;
    let fstype_c = fstype.map(CString::new).transpose().context("fstype NUL")?;
    let r = unsafe {
        libc::mount(
            src_c.as_ref().map(|c| c.as_ptr()).unwrap_or(std::ptr::null()),
            dst_c.as_ptr(),
            fstype_c.as_ref().map(|c| c.as_ptr()).unwrap_or(std::ptr::null()),
            flags,
            data.map(|c| c.as_ptr() as *const libc::c_void).unwrap_or(std::ptr::null()),
        )
    };
    if r != 0 {
        let e = std::io::Error::last_os_error();
        anyhow::bail!("{what} ({} -> {}): {e}", source.map(|p| p.display().to_string()).unwrap_or_else(|| "none".into()), target.display());
    }
    Ok(())
}

/// mount --make-rprivate / so our mounts never propagate to the host.
pub fn make_private_root() -> Result<()> {
    mount_raw(
        None,
        Path::new("/"),
        None,
        (libc::MS_REC | libc::MS_PRIVATE) as libc::c_ulong,
        None,
        "make / private",
    )
}

pub fn bind_mount(src: &Path, dst: &Path, readonly: bool) -> Result<()> {
    let mut flags = (libc::MS_BIND | libc::MS_REC) as libc::c_ulong;
    mount_raw(Some(src), dst, None, flags, None, "bind mount")?;
    if readonly {
        flags |= libc::MS_REMOUNT as libc::c_ulong;
        mount_raw(Some(src), dst, None, flags, None, "bind remount ro")?;
    }
    Ok(())
}

pub fn mount_proc(dst: &Path) -> Result<()> {
    mount_raw(
        Some(Path::new("proc")),
        dst,
        Some("proc"),
        0,
        None,
        "mount proc",
    )
}

pub fn mount_tmpfs(dst: &Path, size_mb: u64) -> Result<()> {
    let data = CString::new(format!("size={size_mb}m,mode=755")).unwrap();
    mount_raw(None, dst, Some("tmpfs"), 0, Some(&data), "mount tmpfs")
}

pub fn mount_overlay(lower: &Path, upper: &Path, work: &Path, merged: &Path) -> Result<()> {
    let data = CString::new(format!(
        "lowerdir={},upperdir={},workdir={}",
        lower.display(),
        upper.display(),
        work.display()
    ))
    .context("overlay options contain NUL")?;
    mount_raw(None, merged, Some("overlay"), 0, Some(&data), "mount overlayfs")
}

pub fn umount_lazy(target: &Path) -> Result<()> {
    let c = cstr(target)?;
    let r = unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH) };
    if r != 0 {
        anyhow::bail!("umount {}: {}", target.display(), std::io::Error::last_os_error());
    }
    Ok(())
}

/// pivot_root(new_root) with old-root detach. `new_root` must be a
/// mountpoint (the overlay merged dir is). Falls back are caller's job.
pub fn pivot_into(new_root: &Path) -> Result<()> {
    let oldroot = new_root.join(".rustoot-oldroot");
    std::fs::create_dir_all(&oldroot)
        .with_context(|| format!("creating pivot oldroot {}", oldroot.display()))?;
    let new_c = cstr(new_root)?;
    let old_c = cstr(&oldroot)?;
    let r = unsafe { libc::syscall(libc::SYS_pivot_root, new_c.as_ptr(), old_c.as_ptr()) };
    if r != 0 {
        anyhow::bail!("pivot_root {}: {}", new_root.display(), std::io::Error::last_os_error());
    }
    // We are now in new_root. Detach the old root and chdir to "/".
    let _ = umount_lazy(Path::new(".rustoot-oldroot"));
    let _ = std::fs::remove_dir(Path::new(".rustoot-oldroot"));
    let root = CString::new("/").unwrap();
    let r = unsafe { libc::chdir(root.as_ptr()) };
    if r != 0 {
        anyhow::bail!("chdir / after pivot_root: {}", std::io::Error::last_os_error());
    }
    Ok(())
}

pub fn is_mountpoint(path: &Path) -> bool {
    let md = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(_) => return false,
    };
    let parent = path.parent().unwrap_or(Path::new("/"));
    let pmd = match std::fs::metadata(parent) {
        Ok(m) => m,
        Err(_) => return false,
    };
    use std::os::unix::fs::MetadataExt;
    md.dev() != pmd.dev() || md.ino() == pmd.ino()
}
