//! Binary-level smoke test: install a synthetic rootfs from a local
//! archive and exercise list/info/path/snapshot/remove through the real
//! CLI. Guest *execution* is intentionally not tested here (it needs
//! proot/namespaces, which CI runners may not permit); unit tests cover
//! the engine argument builders.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn rustoot() -> Command {
    Command::new(env!("CARGO_BIN_EXE_rustoot"))
}

fn run(cmd: &mut Command) -> Output {
    cmd.output().expect("spawning rustoot")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn make_rootfs_archive(base: &Path) -> PathBuf {
    let src = base.join("src");
    std::fs::create_dir_all(src.join("bin")).unwrap();
    std::fs::create_dir_all(src.join("etc")).unwrap();
    std::fs::write(src.join("bin/hello"), "#!/bin/sh\necho hello\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(src.join("bin/hello"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
    }
    std::fs::write(src.join("etc/motd"), "smoke rootfs\n").unwrap();
    // Relative target: an absolute guest symlink would dangle on the
    // host and make tar's append_dir_all fail with NotFound.
    std::os::unix::fs::symlink("hello", src.join("bin/link")).ok();

    let archive = base.join("rootfs.tar.gz");
    let f = std::fs::File::create(&archive).unwrap();
    let gz = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
    let mut builder = tar::Builder::new(gz);
    builder.append_dir_all(".", &src).unwrap();
    builder.finish().unwrap();
    archive
}

#[test]
fn install_list_path_snapshot_remove_lifecycle() {
    let base = std::env::temp_dir().join(format!("rustoot-smoke-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let data_dir = base.join("data");
    let archive = make_rootfs_archive(&base);

    let dd = format!("--data-dir={}", data_dir.display());
    let archive_s = archive.display().to_string();

    // install from local file
    let out = run(rustoot().arg(&dd).args(["install", "smokebox", "--from-file", &archive_s]));
    assert!(out.status.success(), "install failed: {}", String::from_utf8_lossy(&out.stderr));
    assert!(stdout(&out).contains("smokebox"));

    // list shows it
    let out = run(rustoot().arg(&dd).arg("list"));
    assert!(out.status.success());
    assert!(stdout(&out).contains("smokebox"));

    // info resolves
    let out = run(rustoot().arg(&dd).args(["info", "smokebox"]));
    assert!(out.status.success());
    assert!(stdout(&out).contains("writable layer"));

    // O(1) path index resolves guest paths beneath the rootfs
    let out = run(rustoot().arg(&dd).args(["path", "smokebox", "/bin/hello"]));
    assert!(out.status.success(), "path failed: {}", String::from_utf8_lossy(&out.stderr));
    let resolved = stdout(&out);
    assert!(resolved.contains("smokebox"), "resolved path: {resolved}");
    assert!(Path::new(resolved.trim()).exists());

    // traversal is refused / not found outside the jail
    let out = run(rustoot().arg(&dd).args(["path", "smokebox", "/../../etc/passwd"]));
    assert!(!out.status.success());

    // snapshot create + verify + restore + delete
    let out = run(rustoot().arg(&dd).args(["snapshot", "create", "smokebox", "base"]));
    assert!(out.status.success(), "snapshot create: {}", String::from_utf8_lossy(&out.stderr));

    let out = run(rustoot().arg(&dd).args(["snapshot", "list", "smokebox"]));
    assert!(stdout(&out).contains("base"));

    let out = run(rustoot().arg(&dd).args(["snapshot", "verify", "smokebox", "base"]));
    assert!(out.status.success(), "verify: {}", String::from_utf8_lossy(&out.stderr));

    let out = run(
        rustoot()
            .arg(&dd)
            .args(["snapshot", "restore", "smokebox", "base", "--yes"]),
    );
    assert!(out.status.success(), "restore: {}", String::from_utf8_lossy(&out.stderr));

    let out = run(
        rustoot()
            .arg(&dd)
            .args(["snapshot", "delete", "smokebox", "base", "--yes"]),
    );
    assert!(out.status.success());

    // Loader path: the synthetic /bin/hello is a script whose
    // interpreter does not exist as an ELF in the fixture rootfs, so
    // execution must fail cleanly in the loader (or namespace engine)
    // — and must never involve proot.
    let out = run(rustoot().arg(&dd).args(["run", "smokebox", "--", "/bin/hello"]));
    assert!(!out.status.success(), "synthetic script must not execute");
    let err_text = format!("{}{}", stdout(&out), String::from_utf8_lossy(&out.stderr)).to_lowercase();
    assert!(!err_text.contains("proot"), "rustoot must not use proot: {err_text}");

    // doctor always runs and prints a report (exit code is host-dependent)
    let out = run(rustoot().arg(&dd).arg("doctor"));
    let text = format!("{}{}", stdout(&out), String::from_utf8_lossy(&out.stderr));
    assert!(text.contains("capability probe"), "doctor output: {text}");
    assert!(text.contains("LD_PRELOAD shim"), "doctor must report shim: {text}");

    // remove cleans up
    let out = run(rustoot().arg(&dd).args(["remove", "smokebox", "--yes"]));
    assert!(out.status.success(), "remove: {}", String::from_utf8_lossy(&out.stderr));
    assert!(!data_dir.join("distros/smokebox").exists());

    let _ = std::fs::remove_dir_all(&base);
}

fn copy_with_libs(src_root: &Path, host_bin: &Path, guest: &str) {
    let dest = src_root.join(guest.trim_start_matches('/'));
    std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
    std::fs::copy(host_bin, &dest).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let Ok(out) = Command::new("ldd").arg(host_bin).output() else { return };
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let line = line.trim();
        let dep = if let Some((_, rest)) = line.split_once("=>") {
            rest.split_whitespace().next().unwrap_or("")
        } else if line.starts_with('/') {
            line.split_whitespace().next().unwrap_or("")
        } else {
            ""
        };
        if dep.is_empty() || !Path::new(dep).exists() {
            continue;
        }
        let d = src_root.join(dep.trim_start_matches('/'));
        if let Some(parent) = d.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let _ = std::fs::copy(dep, &d);
    }
}

fn make_exec_rootfs_archive(base: &Path) -> PathBuf {
    let src = base.join("exec-src");
    std::fs::create_dir_all(src.join("bin")).unwrap();
    std::fs::create_dir_all(src.join("etc")).unwrap();
    std::fs::create_dir_all(src.join("tmp")).unwrap();
    std::fs::write(src.join("etc/passwd"), "root:x:0:0:root:/root:/bin/sh\n").unwrap();
    std::fs::write(src.join("etc/group"), "root:x:0:\n").unwrap();
    for (host, guest) in [("/bin/true", "/bin/true"), ("/bin/sh", "/bin/sh"), ("/bin/echo", "/bin/echo")] {
        if Path::new(host).exists() {
            copy_with_libs(&src, Path::new(host), guest);
        }
    }
    let archive = base.join("exec-rootfs.tar.gz");
    let f = std::fs::File::create(&archive).unwrap();
    let gz = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
    let mut builder = tar::Builder::new(gz);
    builder.append_dir_all(".", &src).unwrap();
    builder.finish().unwrap();
    archive
}

#[test]
fn guest_sh_via_shim_exits_zero() {
    let base = std::env::temp_dir().join(format!("rustoot-exec-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let data_dir = base.join("data");
    let archive = make_exec_rootfs_archive(&base);
    let dd = format!("--data-dir={}", data_dir.display());
    let archive_s = archive.display().to_string();

    // The debug test binary lives in target/debug; the shim is a
    // cdylib built next to it only in release. Skip when it was not
    // built (CI builds it explicitly before this test).
    let exe = PathBuf::from(env!("CARGO_BIN_EXE_rustoot"));
    let shim = exe
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.join("release/librustoot_shim.so"));
    let Some(shim) = shim.filter(|p| p.exists()) else {
        eprintln!("skipping guest_sh_via_shim_exits_zero: release shim not built");
        return;
    };

    let out = run(rustoot().arg(&dd).args(["install", "execbox", "--from-file", &archive_s]));
    assert!(out.status.success(), "install failed: {}", String::from_utf8_lossy(&out.stderr));

    let out = run(rustoot()
        .arg(&dd)
        .env("RUSTOOT_FORCE_LOADER", "1")
        .env("RUSTOOT_LOADER", "interp")
        .env("RUSTOOT_SHIM", &shim)
        .args(["run", "execbox", "--", "/bin/true"]));
    assert!(out.status.success(), "guest /bin/true via shim failed: {}{}", stdout(&out), String::from_utf8_lossy(&out.stderr));

    let out = run(rustoot()
        .arg(&dd)
        .env("RUSTOOT_FORCE_LOADER", "1")
        .env("RUSTOOT_LOADER", "interp")
        .env("RUSTOOT_SHIM", &shim)
        .args(["run", "execbox", "--", "/bin/sh", "-c", "echo SHIM_OK"]));
    assert!(out.status.success(), "guest /bin/sh via shim failed: {}{}", stdout(&out), String::from_utf8_lossy(&out.stderr));
    assert!(stdout(&out).contains("SHIM_OK"), "stdout: {}", stdout(&out));

    let _ = std::fs::remove_dir_all(&base);
}
