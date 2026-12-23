//! Benchmark harness: measure rustoot modes against an external baseline.
//!
//! The runtime never depends on proot; the optional `--baseline-cmd` is
//! just a command prefix (for example `proot-distro login debian --`)
//! used by this harness for comparison.

use crate::cli::BenchArgs;
use anyhow::{Context, Result};
use serde::Serialize;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Serialize)]
struct Record {
    workload: String,
    mode: String,
    p50_ms: f64,
    p95_ms: f64,
    min_ms: f64,
    peak_rss_kb: u64,
    exit_code: i32,
    stops: Option<u64>,
}

#[derive(Debug, Serialize)]
struct BenchOutput {
    distro: String,
    reps: usize,
    records: Vec<Record>,
    calibration: Calibration,
    notes: Vec<String>,
}

#[derive(Debug, Serialize)]
struct Calibration {
    ptrace_us_per_stop: Option<f64>,
    proot_acceleration: String,
}

struct Workload {
    name: &'static str,
    argv: &'static [&'static str],
}

const WORKLOADS: &[Workload] = &[
    Workload { name: "true", argv: &["/bin/true"] },
    Workload { name: "sh_true", argv: &["/bin/sh", "-c", "true"] },
    Workload { name: "find", argv: &["/usr/bin/find", "/usr", "-type", "f"] },
    Workload { name: "grep", argv: &["/usr/bin/grep", "-R", "-l", "libc", "/usr/lib"] },
    Workload { name: "tar", argv: &["/usr/bin/tar", "tf", "/tmp/sample.tar"] },
];

pub fn run(args: &BenchArgs) -> Result<i32> {
    let rootfs = rootfs_path(&args.distro)?;
    setup_sample_tar(&rootfs)?;

    let modes = parse_modes(&args.modes)?;
    let mut records = Vec::new();
    let mut notes = Vec::new();

    for mode in &modes {
        for w in WORKLOADS {
            let mut samples = Vec::with_capacity(args.reps);
            let mut peak = 0u64;
            let mut exit_code = -1;
            for _ in 0..args.reps {
                let (code, elapsed, rss) = run_once(mode, &args.distro, w.argv, args.baseline_cmd.as_deref())?;
                samples.push(elapsed);
                peak = peak.max(rss);
                exit_code = code;
            }
            samples.sort_unstable();
            let p50 = percentile(&samples, 50.0);
            let p95 = percentile(&samples, 95.0);
            let min = samples.first().copied().unwrap_or_default();
            let stops = if w.name == "true" && mode != "proot" {
                measure_stops(mode, &args.distro).ok()
            } else {
                None
            };
            records.push(Record {
                workload: w.name.into(),
                mode: mode.clone(),
                p50_ms: ms(p50),
                p95_ms: ms(p95),
                min_ms: ms(min),
                peak_rss_kb: peak,
                exit_code,
                stops,
            });
        }
    }

    if args.baseline_cmd.is_some() {
        notes.push("proot baseline was supplied by --baseline-cmd; timing includes its own startup".into());
    } else {
        notes.push("no --baseline-cmd supplied; no PRoot comparison was measured".into());
    }
    notes.push("RSS is ru_maxrss from wait4 and includes shell/manager overhead".into());
    notes.push("this is a benchmark harness, not a security boundary".into());

    let out = BenchOutput {
        distro: args.distro.clone(),
        reps: args.reps,
        records,
        calibration: Calibration {
            ptrace_us_per_stop: measure_ptrace_stop().ok(),
            proot_acceleration: "not measured automatically; inspect the installed proot build".into(),
        },
        notes,
    };
    let json = serde_json::to_string_pretty(&out)?;
    if let Some(path) = &args.json {
        std::fs::write(path, &json).with_context(|| format!("writing {path}"))?;
        eprintln!("bench: wrote {path}");
    }
    println!("{json}");
    Ok(0)
}

fn parse_modes(s: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for m in s.split(',').map(str::trim).filter(|m| !m.is_empty()) {
        match m {
            "interp" | "native" | "trace" | "proot" => out.push(m.to_string()),
            other => anyhow::bail!("unknown bench mode '{other}' (want interp,native,trace,proot)"),
        }
    }
    if out.is_empty() {
        anyhow::bail!("no bench modes selected");
    }
    Ok(out)
}

fn rootfs_path(distro: &str) -> Result<PathBuf> {
    let paths = crate::config::Paths::detect();
    let rootfs = paths.rootfs_dir(distro);
    if !rootfs.is_dir() {
        anyhow::bail!("distro '{distro}' is not installed under {}", rootfs.display());
    }
    Ok(rootfs)
}

fn setup_sample_tar(rootfs: &Path) -> Result<()> {
    let tmp = rootfs.join("tmp");
    std::fs::create_dir_all(&tmp)?;
    std::fs::create_dir_all(tmp.join("bench-extract"))?;
    let path = tmp.join("sample.tar");
    let file = File::create(&path)?;
    let mut builder = tar::Builder::new(file);
    for (name, body) in [
        ("sample.txt", b"rustoot benchmark\n".as_slice()),
        ("dir/nested.txt", b"nested\n".as_slice()),
    ] {
        let mut h = tar::Header::new_gnu();
        h.set_path(name)?;
        h.set_size(body.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        builder.append(&h, body)?;
    }
    builder.finish()?;
    Ok(())
}

fn command_for(mode: &str, distro: &str, argv: &[&str], baseline: Option<&str>) -> Command {
    if mode == "proot" {
        let base = baseline.unwrap_or("proot-distro login debian --");
        let mut joined = String::new();
        joined.push_str(base);
        for a in argv {
            joined.push(' ');
            joined.push_str(&shell_quote(a));
        }
        let mut c = Command::new("sh");
        c.arg("-c").arg(joined);
        c
    } else {
        let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("rustoot"));
        let mut c = Command::new(exe);
        c.arg("run").arg(distro).arg("--");
        for a in argv {
            c.arg(a);
        }
        c.env("RUSTOOT_LOADER", mode);
        if mode == "trace" {
            c.env("RUSTOOT_TRACE_DYNAMIC", "1");
        }
        c
    }
}

fn shell_quote(s: &str) -> String {
    let mut out = String::from("'");
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn run_once(mode: &str, distro: &str, argv: &[&str], baseline: Option<&str>) -> Result<(i32, Duration, u64)> {
    let mut c = command_for(mode, distro, argv, baseline);
    c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    let start = Instant::now();
    let child = c.spawn().with_context(|| format!("spawn benchmark {mode}"))?;
    let pid = child.id() as libc::pid_t;
    let mut status: libc::c_int = 0;
    let mut ru: libc::rusage = unsafe { core::mem::zeroed() };
    let r = unsafe { libc::wait4(pid, &mut status, 0, &mut ru) };
    let elapsed = start.elapsed();
    // wait4 already reaped the child; keep std::process::Child from waiting again.
    std::mem::forget(child);
    if r < 0 {
        anyhow::bail!("wait4 failed for {mode}: {}", std::io::Error::last_os_error());
    }
    let code = if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        -1
    };
    Ok((code, elapsed, ru.ru_maxrss as u64))
}

fn measure_stops(mode: &str, distro: &str) -> Result<u64> {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("rustoot"));
    let out = Command::new(exe)
        .arg("run").arg(distro).arg("--").arg("/bin/sh").arg("-c").arg("true")
        .env("RUSTOOT_LOADER", mode)
        .env("RUSTOOT_TRACE_DEBUG", "1")
        .stdin(Stdio::null())
        .output()
        .context("measuring stops")?;
    let text = String::from_utf8_lossy(&out.stderr);
    let n = text
        .lines()
        .filter_map(|l| l.strip_prefix("[trace] total_stops="))
        .filter_map(|s| s.trim().parse::<u64>().ok())
        .last()
        .unwrap_or(0);
    Ok(n)
}

fn measure_ptrace_stop() -> Result<f64> {
    // Child does 100_000 getpid calls under PTRACE_SYSCALL; the parent
    // counts stops. This is deliberately small and self-contained.
    let n: usize = 100_000;
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        anyhow::bail!("fork failed");
    }
    if pid == 0 {
        unsafe {
            libc::ptrace(libc::PTRACE_TRACEME, 0, core::ptr::null_mut::<libc::c_void>(), core::ptr::null_mut::<libc::c_void>());
            libc::raise(libc::SIGSTOP);
            for _ in 0..n {
                libc::syscall(libc::SYS_getpid as libc::c_long);
            }
            libc::_exit(0);
        }
    }
    let mut status: libc::c_int = 0;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    let start = Instant::now();
    let mut stops = 0u64;
    loop {
        if unsafe {
            libc::ptrace(
                libc::PTRACE_SYSCALL,
                pid,
                core::ptr::null_mut::<libc::c_void>(),
                core::ptr::null_mut::<libc::c_void>(),
            )
        } < 0
        {
            break;
        }
        if unsafe { libc::waitpid(pid, &mut status, 0) } < 0 {
            break;
        }
        stops += 1;
        if unsafe { libc::WIFEXITED(status) } {
            break;
        }
    }
    let elapsed = start.elapsed();
    if stops == 0 {
        anyhow::bail!("ptrace calibration produced no stops");
    }
    Ok(elapsed.as_secs_f64() * 1_000_000.0 / stops as f64)
}

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let idx = ((p / 100.0) * (sorted.len() - 1) as f64).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}
