//! Selective seccomp-TRACE engine (prototype).
//!
//! The filter returns SECCOMP_RET_TRACE only for path/exec syscalls and
//! SECCOMP_RET_ALLOW for everything else. The supervisor stays in
//! PTRACE_CONT otherwise, so syscall-heavy work does not pay PRoot's
//! two-stops-per-syscall tax.
//!
//! This is an independent implementation of the mechanism. It does not
//! contain or link PRoot code.

use std::os::raw::c_void;
use std::path::{Path, PathBuf};

pub const SECCOMP_RET_TRACE: u32 = 0x7ff0_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

#[cfg(target_arch = "aarch64")]
const TRACE_SYSCALLS: &[u32] = &[
    56,  // openat
    79,  // newfstatat
    78,  // readlinkat
    49,  // chdir
    17,  // getcwd
    48,  // faccessat
    35,  // unlinkat
    276, // renameat2
    34,  // mkdirat
    221, // execve
    281, // execveat
    37,  // linkat
    36,  // symlinkat
    291, // statx
    437, // openat2
];
#[cfg(target_arch = "x86_64")]
const TRACE_SYSCALLS: &[u32] = &[
    257, // openat
    262, // newfstatat
    267, // readlinkat
    80,  // chdir
    79,  // getcwd
    269, // faccessat
    263, // unlinkat
    316, // renameat2
    258, // mkdirat
    59,  // execve
    322, // execveat
    265, // linkat
    266, // symlinkat
    332, // statx
    437, // openat2
    2,   // open
    4,   // stat
    6,   // lstat
    21,  // access
];
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
const TRACE_SYSCALLS: &[u32] = &[];

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

/// Install the TRACE filter in the child. Must run after TRACEME and
/// before execve. Allocation-free: the child is a forked child of a
/// multithreaded process.
fn errno() -> i32 {
    #[cfg(target_os = "android")]
    unsafe { *libc::__errno() }
    #[cfg(not(target_os = "android"))]
    unsafe { *libc::__errno_location() }
}

pub fn install_filter() -> Result<(), i32> {
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(errno());
    }
    const N: usize = TRACE_SYSCALLS.len();
    let mut prog = [SockFilter { code: 0, jt: 0, jf: 0, k: 0 }; 2 * N + 2];
    let mut i = 0usize;
    // BPF_LD|BPF_W|BPF_ABS, offsetof(struct seccomp_data, nr)
    prog[i] = SockFilter { code: 0x20, jt: 0, jf: 0, k: 0 };
    i += 1;
    for nr in TRACE_SYSCALLS {
        prog[i] = SockFilter { code: 0x15, jt: 0, jf: 1, k: *nr };
        prog[i + 1] = SockFilter { code: 0x06, jt: 0, jf: 0, k: SECCOMP_RET_TRACE };
        i += 2;
    }
    prog[i] = SockFilter { code: 0x06, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW };
    let fp = SockFprog { len: (i + 1) as u16, filter: prog.as_ptr() };
    let r = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            2, // SECCOMP_MODE_FILTER
            &fp as *const SockFprog as *mut c_void,
            0,
            0,
        )
    };
    if r != 0 {
        return Err(errno());
    }
    Ok(())
}

#[derive(Clone)]
pub struct TraceConfig {
    pub rootfs: PathBuf,
    pub guest_cwd: String,
}

pub struct TraceCtx {
    rootfs: PathBuf,
    guest_cwd: String,
    scratch: Option<usize>,
    options_done: bool,
}

impl TraceCtx {
    pub fn new(cfg: TraceConfig) -> Self {
        Self {
            rootfs: cfg.rootfs,
            guest_cwd: cfg.guest_cwd,
            scratch: None,
            options_done: false,
        }
    }

    pub fn ensure_options(&mut self, pid: i32) {
        if self.options_done {
            return;
        }
        self.options_done = true;
        let opts = (libc::PTRACE_O_TRACESECCOMP
            | libc::PTRACE_O_TRACECLONE
            | libc::PTRACE_O_TRACEFORK
            | libc::PTRACE_O_TRACEVFORK
            | libc::PTRACE_O_TRACEEXEC) as usize;
        let rc = unsafe {
            libc::ptrace(
                libc::PTRACE_SETOPTIONS,
                pid,
                core::ptr::null_mut::<c_void>(),
                opts as *mut c_void,
            )
        };
        if std::env::var_os("RUSTOOT_TRACE_DEBUG").is_some() {
            eprintln!("[trace] setoptions rc={rc} opts={opts:#x}");
        }
    }

    pub fn ensure_scratch(&mut self, pid: i32) {
        if self.scratch.is_some() {
            return;
        }
        // The injected-mmap path is kept as an experiment; the stable
        // prototype scratch is a page below the tracee stack (outside
        // the x86_64 red zone and the aarch64 SP).
        self.scratch = fallback_stack_scratch(pid);
        if std::env::var_os("RUSTOOT_TRACE_DEBUG").is_some() {
            eprintln!("[trace] scratch={:#x}", self.scratch.unwrap_or(0));
        }
    }

    pub fn on_exec(&mut self, pid: i32) {
        self.scratch = None;
        self.ensure_scratch(pid);
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Regs {
    v: [u64; 34],
}

fn getregs(pid: i32) -> Option<Regs> {
    let mut r = Regs { v: [0; 34] };
    let mut iov = libc::iovec {
        iov_base: &mut r as *mut Regs as *mut c_void,
        iov_len: core::mem::size_of::<Regs>(),
    };
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGSET,
            pid,
            1usize as *mut c_void,
            &mut iov as *mut libc::iovec as *mut c_void,
        )
    };
    (rc == 0).then_some(r)
}

fn setregs(pid: i32, r: &mut Regs) -> bool {
    let mut iov = libc::iovec {
        iov_base: r as *mut Regs as *mut c_void,
        iov_len: core::mem::size_of::<Regs>(),
    };
    unsafe {
        libc::ptrace(
            libc::PTRACE_SETREGSET,
            pid,
            1usize as *mut c_void,
            &mut iov as *mut libc::iovec as *mut c_void,
        ) == 0
    }
}

#[cfg(target_arch = "aarch64")]
fn nr(r: &Regs) -> u64 { r.v[8] }
#[cfg(target_arch = "x86_64")]
fn nr(r: &Regs) -> u64 { r.v[15] } // orig_rax at a seccomp/ptrace syscall stop
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
fn nr(r: &Regs) -> u64 { 0 }

#[cfg(target_arch = "aarch64")]
fn arg(r: &Regs, n: usize) -> u64 { r.v.get(n).copied().unwrap_or(0) }
#[cfg(target_arch = "x86_64")]
fn arg(r: &Regs, n: usize) -> u64 {
    match n {
        0 => r.v[14], // rdi
        1 => r.v[13], // rsi
        2 => r.v[12], // rdx
        3 => r.v[7],  // r10
        4 => r.v[9],  // r8
        5 => r.v[8],  // r9
        _ => 0,
    }
}
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
fn arg(_r: &Regs, _n: usize) -> u64 { 0 }

#[cfg(target_arch = "aarch64")]
fn set_arg(r: &mut Regs, n: usize, v: u64) {
    if n < 8 { r.v[n] = v; }
}
#[cfg(target_arch = "x86_64")]
fn set_arg(r: &mut Regs, n: usize, v: u64) {
    match n {
        0 => r.v[14] = v,
        1 => r.v[13] = v,
        2 => r.v[12] = v,
        3 => r.v[7] = v,
        4 => r.v[9] = v,
        5 => r.v[8] = v,
        _ => {}
    }
}
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
fn set_arg(_r: &mut Regs, _n: usize, _v: u64) {}

fn read_mem_partial(pid: i32, addr: u64, buf: &mut [u8]) -> usize {
    let local = libc::iovec { iov_base: buf.as_mut_ptr() as *mut c_void, iov_len: buf.len() };
    let remote = libc::iovec { iov_base: addr as *mut c_void, iov_len: buf.len() };
    let n = unsafe {
        libc::syscall(
            libc::SYS_process_vm_readv,
            pid,
            &local as *const libc::iovec,
            1usize,
            &remote as *const libc::iovec,
            1usize,
            0usize,
        )
    };
    if n < 0 { 0 } else { n as usize }
}

fn read_mem(pid: i32, addr: u64, buf: &mut [u8]) -> bool {
    read_mem_partial(pid, addr, buf) == buf.len()
}

fn write_mem(pid: i32, addr: u64, buf: &[u8]) -> bool {
    let local = libc::iovec { iov_base: buf.as_ptr() as *mut c_void, iov_len: buf.len() };
    let remote = libc::iovec { iov_base: addr as *mut c_void, iov_len: buf.len() };
    let n = unsafe {
        libc::syscall(
            libc::SYS_process_vm_writev,
            pid,
            &local as *const libc::iovec,
            1usize,
            &remote as *const libc::iovec,
            1usize,
            0usize,
        )
    };
    n == buf.len() as libc::c_long
}

fn read_cstr(pid: i32, addr: u64) -> Option<String> {
    if addr == 0 {
        return None;
    }
    let mut buf = [0u8; 4096];
    let mut got = 0usize;
    while got < buf.len() {
        let chunk = (buf.len() - got).min(256);
        let n = read_mem_partial(pid, addr + got as u64, &mut buf[got..got + chunk]);
        if n == 0 {
            break;
        }
        if let Some(pos) = buf[got..got + n].iter().position(|b| *b == 0) {
            let end = got + pos;
            return Some(String::from_utf8_lossy(&buf[..end]).into_owned());
        }
        got += n;
        if n < chunk {
            break;
        }
    }
    if got == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&buf[..got]).into_owned())
}

fn write_cstr(pid: i32, addr: u64, s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() + 1 > 2048 {
        return false;
    }
    let mut buf = Vec::with_capacity(bytes.len() + 1);
    buf.extend_from_slice(bytes);
    buf.push(0);
    write_mem(pid, addr, &buf)
}

fn read_link(path: &Path) -> Option<PathBuf> {
    std::fs::read_link(path).ok()
}

fn host_to_guest(rootfs: &Path, host: &Path) -> Option<String> {
    let root = rootfs.to_string_lossy();
    let h = host.to_string_lossy();
    if h == root {
        return Some("/".into());
    }
    h.strip_prefix(&format!("{root}/")).map(|r| format!("/{r}"))
}

fn passthrough(p: &str) -> bool {
    p == "/proc"
        || p.starts_with("/proc/")
        || p == "/dev"
        || p.starts_with("/dev/")
        || p == "/sys"
        || p.starts_with("/sys/")
        || p == "/sdcard"
        || p.starts_with("/sdcard/")
        || p.starts_with("/storage/")
}

fn normalize_guest(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => { parts.pop(); }
            other => parts.push(other),
        }
    }
    if parts.is_empty() { "/".into() } else { format!("/{}", parts.join("/")) }
}

impl TraceCtx {
    fn cwd_for(&self, pid: i32) -> String {
        if let Some(h) = read_link(&PathBuf::from(format!("/proc/{pid}/cwd"))) {
            if let Some(g) = host_to_guest(&self.rootfs, &h) {
                return normalize_guest(&g);
            }
        }
        normalize_guest(&self.guest_cwd)
    }

    fn translate(&self, pid: i32, path: &str, dirfd: i32) -> Option<String> {
        if path.is_empty() {
            return None;
        }
        if path.starts_with('/') {
            let root_s = self.rootfs.to_string_lossy();
            if path == root_s || path.starts_with(&format!("{root_s}/")) || passthrough(path) {
                return Some(path.to_string());
            }
            // Loader-managed host paths (the per-distro .argv0 symlinks,
            // writable layer) live next to the rootfs, not inside it.
            if let Some(parent) = self.rootfs.parent() {
                let p = parent.to_string_lossy();
                if path == p || path.starts_with(&format!("{p}/")) {
                    return Some(path.to_string());
                }
            }
            return Some(crate::elfload::resolve_in_rootfs(&self.rootfs, path).to_string_lossy().into_owned());
        }
        let base = if dirfd == libc::AT_FDCWD {
            self.cwd_for(pid)
        } else if let Some(h) = read_link(&PathBuf::from(format!("/proc/{pid}/fd/{dirfd}"))) {
            if let Some(g) = host_to_guest(&self.rootfs, &h) {
                g
            } else {
                // A kernel/shared-storage fd: resolve relative to it on
                // the host rather than pretending it is in the rootfs.
                let joined = h.join(path);
                return Some(joined.to_string_lossy().into_owned());
            }
        } else {
            self.cwd_for(pid)
        };
        let joined = if base.ends_with('/') { format!("{base}{path}") } else { format!("{base}/{path}") };
        Some(crate::elfload::resolve_in_rootfs(&self.rootfs, &normalize_guest(&joined)).to_string_lossy().into_owned())
    }
}

/// Handle one PTRACE_EVENT_SECCOMP stop. Returns true when the stop was
/// handled (the caller resumes with PTRACE_CONT).
pub fn handle_seccomp(pid: i32, ctx: &TraceCtx) -> bool {
    if std::env::var_os("RUSTOOT_TRACE_DEBUG").is_some() {
        eprintln!("[trace] seccomp event");
    }
    let Some(mut r) = getregs(pid) else { return false };
    let sys = nr(&r) as i64;
    if std::env::var_os("RUSTOOT_TRACE_DEBUG").is_some() {
        eprintln!("[trace] sys={sys} args={:#x},{:#x},{:#x}", arg(&r,0), arg(&r,1), arg(&r,2));
    }
    let scratch = match ctx.scratch {
        Some(s) => s,
        None => return false,
    };
    let mut changed = false;

    let mut translate_one = |regs: &mut Regs, argno: usize, dirfd: i32, slot: u64| -> bool {
        let ptr = arg(regs, argno);
        let Some(g) = read_cstr(pid, ptr) else { return false };
        let Some(h) = ctx.translate(pid, &g, dirfd) else { return false };
        if h == g {
            return false;
        }
        if !write_cstr(pid, scratch as u64 + slot, &h) {
            if std::env::var_os("RUSTOOT_TRACE_DEBUG").is_some() {
                eprintln!("[trace] scratch write failed for {g} -> {h}");
            }
            return false;
        }
        if std::env::var_os("RUSTOOT_TRACE_DEBUG").is_some() {
            eprintln!("[trace] translate {g} -> {h}");
        }
        set_arg(regs, argno, scratch as u64 + slot);
        true
    };

    #[cfg(target_arch = "aarch64")]
    let (openat, openat2, newfstatat, readlinkat, chdir, faccessat, unlinkat, renameat2, mkdirat, execve, execveat, linkat, symlinkat, statx) =
        (56i64, 437, 79, 78, 49, 48, 35, 276, 34, 221, 281, 37, 36, 291);
    #[cfg(target_arch = "x86_64")]
    let (openat, openat2, newfstatat, readlinkat, chdir, faccessat, unlinkat, renameat2, mkdirat, execve, execveat, linkat, symlinkat, statx) =
        (257i64, 437, 262, 267, 80, 269, 263, 316, 258, 59, 322, 265, 266, 332);
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    let (openat, openat2, newfstatat, readlinkat, chdir, faccessat, unlinkat, renameat2, mkdirat, execve, execveat, linkat, symlinkat, statx) =
        (0i64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    #[cfg(target_arch = "x86_64")]
    let (open_sys, stat_sys, lstat_sys, access_sys) = (2i64, 4, 6, 21);
    #[cfg(not(target_arch = "x86_64"))]
    let (open_sys, stat_sys, lstat_sys, access_sys) = (0i64, 0, 0, 0);

    let dir0 = arg(&r, 0) as i32;
    let dir1 = arg(&r, 1) as i32;
    let dir2 = arg(&r, 2) as i32;
    if sys == openat || sys == openat2 {
        changed |= translate_one(&mut r, 1, dir0, 0);
    } else if sys == open_sys || sys == stat_sys || sys == lstat_sys || sys == access_sys {
        changed |= translate_one(&mut r, 0, libc::AT_FDCWD, 0);
    } else if sys == newfstatat || sys == readlinkat || sys == faccessat || sys == unlinkat || sys == mkdirat || sys == statx {
        changed |= translate_one(&mut r, 1, dir0, 0);
    } else if sys == chdir {
        changed |= translate_one(&mut r, 0, libc::AT_FDCWD, 0);
    } else if sys == execve {
        changed |= translate_one(&mut r, 0, libc::AT_FDCWD, 0);
    } else if sys == execveat {
        changed |= translate_one(&mut r, 1, dir0, 0);
    } else if sys == renameat2 || sys == linkat {
        changed |= translate_one(&mut r, 1, dir0, 0);
        changed |= translate_one(&mut r, 3, dir2, 2048);
    } else if sys == symlinkat {
        // Translate the link location, not the target string: a guest
        // symlink must keep a guest-visible target.
        changed |= translate_one(&mut r, 2, dir1, 0);
    }

    if changed {
        if !setregs(pid, &mut r) {
            return false;
        }
    }
    true
}

fn ptrace_cont(pid: i32) {
    unsafe {
        libc::ptrace(
            libc::PTRACE_CONT,
            pid,
            core::ptr::null_mut::<c_void>(),
            core::ptr::null_mut::<c_void>(),
        );
    }
}

fn find_syscall_gadget(pid: i32) -> Option<u64> {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
    for line in maps.lines() {
        if line.contains("[vsyscall]") {
            continue;
        }
        let mut it = line.split_whitespace();
        let range = it.next()?;
        let perms = it.next()?;
        if !perms.contains('x') {
            continue;
        }
        let (lo, hi) = range.split_once('-')?;
        let lo = u64::from_str_radix(lo, 16).ok()?;
        let hi = u64::from_str_radix(hi, 16).ok()?;
        let mut addr = lo;
        while addr < hi {
            let mut buf = [0u8; 4096];
            if read_mem(pid, addr, &mut buf) {
                #[cfg(target_arch = "aarch64")]
                let pat: &[u8] = &[0x01, 0x00, 0x00, 0xd4];
                #[cfg(target_arch = "x86_64")]
                let pat: &[u8] = &[0x0f, 0x05];
                #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
                let pat: &[u8] = &[];
                if !pat.is_empty() {
                    if let Some(i) = buf.windows(pat.len()).position(|w| w == pat) {
                        return Some(addr + i as u64);
                    }
                }
            }
            addr += 4096;
        }
    }
    None
}

fn wait_stop(pid: i32) -> bool {
    let mut st: libc::c_int = 0;
    let w = unsafe { libc::waitpid(pid, &mut st, 0) };
    w == pid && unsafe { libc::WIFSTOPPED(st) }
}

#[allow(dead_code)]
fn inject_mmap(pid: i32) -> Option<usize> {
    let mut saved = getregs(pid)?;
    let gadget = find_syscall_gadget(pid)?;
    let mut r = saved;
    #[cfg(target_arch = "aarch64")]
    {
        r.v[0] = 0;
        r.v[1] = 4096;
        r.v[2] = 3; // PROT_READ|PROT_WRITE
        r.v[3] = 0x22; // MAP_PRIVATE|MAP_ANONYMOUS
        r.v[4] = u64::MAX;
        r.v[5] = 0;
        r.v[8] = 222; // mmap
        r.v[32] = gadget;
    }
    #[cfg(target_arch = "x86_64")]
    {
        r.v[14] = 0; // rdi
        r.v[13] = 4096; // rsi
        r.v[12] = 3; // rdx
        r.v[7] = 0x22; // r10
        r.v[9] = u64::MAX; // r8
        r.v[8] = 0; // r9
        r.v[10] = 9; // rax
        r.v[15] = 9; // orig_rax
        r.v[16] = gadget; // rip
    }
    if !setregs(pid, &mut r) {
        return None;
    }
    #[repr(C)]
    struct SyscallInfo {
        op: u8,
        pad: [u8; 3],
        arch: u32,
        ip: u64,
        sp: u64,
        data: [u64; 8],
    }
    const PTRACE_GET_SYSCALL_INFO: u32 = 0x420e;
    let mut addr: u64 = 0;
    let mut saw_exit = false;
    for _ in 0..4 {
        unsafe {
            libc::ptrace(libc::PTRACE_SYSCALL, pid, core::ptr::null_mut::<c_void>(), core::ptr::null_mut::<c_void>());
        }
        if !wait_stop(pid) {
            break;
        }
        let mut info = SyscallInfo { op: 0xff, pad: [0; 3], arch: 0, ip: 0, sp: 0, data: [0; 8] };
        let rc = unsafe {
            libc::ptrace(
                PTRACE_GET_SYSCALL_INFO as _,
                pid,
                core::mem::size_of::<SyscallInfo>() as *mut c_void,
                &mut info as *mut SyscallInfo as *mut c_void,
            )
        };
        if rc > 0 && info.op == 1 {
            // exit stop: data[0] is the signed return value.
            addr = info.data[0];
            saw_exit = true;
            break;
        }
    }
    if !saw_exit {
        addr = 0;
    }
    if std::env::var_os("RUSTOOT_TRACE_DEBUG").is_some() {
        eprintln!("[trace] mmap gadget={:#x} result={:#x}", gadget, addr);
    }
    let _ = setregs(pid, &mut saved);
    if addr == 0 || (addr as i64) < 0 {
        return None;
    }
    Some(addr as usize)
}

/// Fallback when mmap injection is unavailable: use a page below the
/// tracee's stack. This is a prototype fallback, not a safety claim.
fn fallback_stack_scratch(pid: i32) -> Option<usize> {
    let r = getregs(pid)?;
    #[cfg(target_arch = "aarch64")]
    let sp = r.v[31];
    #[cfg(target_arch = "x86_64")]
    let sp = r.v[19];
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    let sp = 0;
    if sp < 0x8000 {
        return None;
    }
    Some((sp - 0x8000) as usize)
}
