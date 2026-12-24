//! librustoot_shim.so — LD_PRELOAD path-translation shim for the
//! userspace loader engine.
//!
//! The guest's dynamic loader (invoked explicitly by rustoot) loads
//! the guest libc; every libc call from the guest program then flows
//! through this library first. Shim functions translate guest-absolute
//! paths to host paths under $RUSTOOT_ROOTFS, track a logical guest
//! cwd, fake uid/gid for the requested guest user, and rewrite
//! execve() of guest programs/scripts — without ptrace, without
//! namespaces, on stock Android kernels.
//!
//! Honest coverage limits (documented, not hidden):
//!  - Static binaries and raw-syscall programs bypass libc entirely:
//!    no interposition is possible there (the loader still execs them
//!    from the rootfs; their absolute opens see the host filesystem).
//!  - Variadic `execl*` family is not interposed (stable Rust cannot
//!    define variadic functions); `execve`/`execv`/`execvp` are.
//!  - The guest ld.so's own library loading bypasses preloads (that
//!    is normal): rustoot's ELF loader resolves DT_NEEDED ahead of
//!    time and passes host search dirs via LD_LIBRARY_PATH.
//!  - /proc, /dev, /sys and /sdcard//storage/ pass through to the
//!    host (kernel microscopes + shared storage look identical).

#![no_std]
#![allow(clippy::missing_safety_doc)]

extern crate alloc;

use alloc::ffi::CString;
use alloc::{format, vec};
use core::ffi::{CStr, c_char, c_int, c_ulong, c_void};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};

type ModeT = u32;

// --- no_std runtime glue --------------------------------------------------
// errno location differs per libc: Bionic has __errno (no
// __errno_location), musl/glibc have __errno_location. Resolve at
// runtime via dlsym(RTLD_DEFAULT) so one shim serves every guest libc.
static ERRNO_FN: AtomicUsize = AtomicUsize::new(0);
static mut ERRNO_FALLBACK: c_int = 0;

fn errno_ptr() -> *mut c_int {
    let cached = ERRNO_FN.load(Ordering::Relaxed);
    if cached != 0 {
        let f: unsafe extern "C" fn() -> *mut c_int = unsafe { core::mem::transmute(cached) };
        return unsafe { f() };
    }
    // Prefer the guest libc handle (unambiguous); fall back to
    // RTLD_DEFAULT. Bionic: __errno; musl/glibc: __errno_location.
    let handle = guest_libc_handle();
    let mut candidates: [usize; 2] = [0, 0];
    if handle != 0 {
        for (i, name) in ["__errno_location", "__errno"].iter().enumerate() {
            let cname = CString::new(*name).unwrap();
            candidates[i] = unsafe { libc::dlsym(handle as *mut c_void, cname.as_ptr()) } as usize;
        }
    }
    if candidates == [0, 0] {
        for (i, name) in ["__errno_location", "__errno"].iter().enumerate() {
            let cname = CString::new(*name).unwrap();
            candidates[i] = unsafe { libc::dlsym(core::ptr::null_mut(), cname.as_ptr()) } as usize;
        }
    }
    for p in candidates {
        if p != 0 {
            ERRNO_FN.store(p, Ordering::Relaxed);
            let f: unsafe extern "C" fn() -> *mut c_int = unsafe { core::mem::transmute(p) };
            return unsafe { f() };
        }
    }
    // No portable errno symbol found (should not happen on Linux
    // libcs): fall back to a process-global cell.
    unsafe { &raw mut ERRNO_FALLBACK }
}

// Symbols the prebuilt core/alloc objects reference but musl lacks.
// These are only reachable from shim-internal Rust frames (our code
// is panic=abort); guest C++ uses __gxx_personality_v0, never these.
#[no_mangle]
pub unsafe extern "C" fn __register_atfork(
    _prepare: Option<unsafe extern "C" fn()>,
    _parent: Option<unsafe extern "C" fn()>,
    _child: Option<unsafe extern "C" fn()>,
    _handle: *mut c_void,
) -> c_int {
    0
}

#[no_mangle]
pub unsafe extern "C" fn _Unwind_Resume(_ex: *mut c_void) {
    libc::abort()
}

#[no_mangle]
pub unsafe extern "C" fn rust_eh_personality() -> u32 {
    0
}

#[panic_handler]
fn shim_panic(info: &core::panic::PanicInfo) -> ! {
    // Allocation-free panic reporting (stack buffer + fd write).
    struct StackBuf {
        buf: [u8; 512],
        n: usize,
    }
    impl core::fmt::Write for StackBuf {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            for b in s.bytes() {
                if self.n < self.buf.len() {
                    self.buf[self.n] = b;
                    self.n += 1;
                }
            }
            Ok(())
        }
    }
    let mut sb = StackBuf { buf: [0; 512], n: 0 };
    let _ = core::fmt::Write::write_fmt(
        &mut sb,
        format_args!("rustoot-shim PANIC: {info}\n"),
    );
    unsafe {
        libc::write(2, sb.buf.as_ptr() as *const c_void, sb.n);
        libc::abort();
    }
}

struct LibcAlloc;

unsafe impl core::alloc::GlobalAlloc for LibcAlloc {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        let size = layout.size().max(1);
        if layout.align() <= 16 {
            libc::malloc(size) as *mut u8
        } else {
            let mut ptr: *mut libc::c_void = core::ptr::null_mut();
            if libc::posix_memalign(&mut ptr, layout.align(), size) == 0 {
                ptr as *mut u8
            } else {
                core::ptr::null_mut()
            }
        }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, _layout: core::alloc::Layout) {
        libc::free(ptr as *mut libc::c_void);
    }
    unsafe fn alloc_zeroed(&self, layout: core::alloc::Layout) -> *mut u8 {
        let size = layout.size().max(1);
        if layout.align() <= 16 {
            libc::calloc(1, size) as *mut u8
        } else {
            let ptr = self.alloc(layout);
            if !ptr.is_null() {
                core::ptr::write_bytes(ptr, 0, size);
            }
            ptr
        }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: core::alloc::Layout, new_size: usize) -> *mut u8 {
        let size = layout.size().max(1);
        let wanted = new_size.max(1);
        if layout.align() <= 16 {
            libc::realloc(ptr as *mut libc::c_void, wanted) as *mut u8
        } else {
            let new_ptr = self.alloc(core::alloc::Layout::from_size_align(wanted, layout.align()).unwrap_or(layout));
            if new_ptr.is_null() {
                return core::ptr::null_mut();
            }
            core::ptr::copy_nonoverlapping(ptr, new_ptr, size.min(wanted));
            libc::free(ptr as *mut libc::c_void);
            new_ptr
        }
    }
}

#[global_allocator]
static GLOBAL: LibcAlloc = LibcAlloc;

// ---------------------------------------------------------------------------
// environment accessors (read once)
// ---------------------------------------------------------------------------

/// Read an environment variable without std (libc getenv).
fn env_get(key: &str) -> Option<String> {
    let ck = CString::new(key).ok()?;
    let v = unsafe { libc::getenv(ck.as_ptr()) };
    if v.is_null() {
        return None;
    }
    Some(unsafe { CStr::from_ptr(v) }.to_string_lossy().into_owned())
}

/// Minimal spin-once string cell (core has no OnceLock).
struct OnceString {
    state: AtomicU8, // 0 uninit, 1 initializing, 2 ready
    value: core::cell::UnsafeCell<Option<String>>,
}

impl OnceString {
    const fn new() -> Self {
        Self { state: AtomicU8::new(0), value: core::cell::UnsafeCell::new(None) }
    }
    fn get_or_init(&self, init: impl FnOnce() -> String) -> &str {
        loop {
            match self.state.load(Ordering::Acquire) {
                2 => {
                    return unsafe { (*self.value.get()).as_deref().unwrap_or("") };
                }
                0 => {
                    if self.state.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                        let v = init();
                        unsafe { *self.value.get() = Some(v) };
                        self.state.store(2, Ordering::Release);
                        return unsafe { (*self.value.get()).as_deref().unwrap_or("") };
                    }
                }
                _ => core::hint::spin_loop(),
            }
        }
    }
}

// SAFETY: value is written exactly once before the Release store of
// state=2 and only read afterwards.
unsafe impl Sync for OnceString {}


/// 0 = unknown, 1 = disabled, 2 = enabled.
static SHIM_DEBUG: AtomicU8 = AtomicU8::new(0);

fn shim_debug() -> bool {
    match SHIM_DEBUG.load(Ordering::Relaxed) {
        1 => false,
        2 => true,
        _ => {
            // Allocation-free: a static NUL-terminated name avoids CString
            // (malloc during .init_array or a signal handler can re-enter
            // the guest allocator before it is ready).
            let on = unsafe {
                let v = libc::getenv(b"RUSTOOT_SHIM_DEBUG\0".as_ptr() as *const c_char);
                !v.is_null() && *v == b'1' as c_char && *v.add(1) == 0
            };
            SHIM_DEBUG.store(if on { 2 } else { 1 }, Ordering::Relaxed);
            on
        }
    }
}

struct DbgBuf {
    buf: [u8; 512],
    n: usize,
}

impl core::fmt::Write for DbgBuf {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for b in s.bytes() {
            if self.n < self.buf.len() {
                self.buf[self.n] = b;
                self.n += 1;
            }
        }
        Ok(())
    }
}

fn dbg(args: core::fmt::Arguments<'_>) {
    if !shim_debug() {
        return;
    }
    let mut b = DbgBuf { buf: [0; 512], n: 0 };
    let _ = core::fmt::Write::write_fmt(&mut b, format_args!("[shim] {args}\n"));
    unsafe {
        raw_syscall4(libc::SYS_write as i64, 2, b.buf.as_ptr() as usize, b.n, 0);
    }
}

fn rootfs() -> &'static str {
    static V: OnceString = OnceString::new();
    V.get_or_init(|| env_get("RUSTOOT_ROOTFS").unwrap_or_default())
}

fn root_prefix() -> &'static str {
    static V: OnceString = OnceString::new();
    V.get_or_init(|| {
        let r = rootfs();
        if r.is_empty() { String::new() } else { format!("{r}/") }
    })
}

fn host_home() -> &'static str {
    static V: OnceString = OnceString::new();
    V.get_or_init(|| env_get("RUSTOOT_HOST_HOME").unwrap_or_default())
}

fn guest_uid() -> u32 {
    static V: OnceString = OnceString::new();
    V.get_or_init(|| env_get("RUSTOOT_GUEST_UID").unwrap_or_else(|| "0".to_string()))
        .parse()
        .unwrap_or(0)
}

fn guest_gid() -> u32 {
    static V: OnceString = OnceString::new();
    V.get_or_init(|| env_get("RUSTOOT_GUEST_GID").unwrap_or_else(|| "0".to_string()))
        .parse()
        .unwrap_or(0)
}

fn guest_shell() -> &'static str {
    static V: OnceString = OnceString::new();
    V.get_or_init(|| env_get("RUSTOOT_GUEST_SHELL").unwrap_or_else(|| "/bin/sh".to_string()))
}

/// Normalize a guest path (already absolute) collapsing `.`/`..`,
/// clamping at the guest root — a guest can never name a host path
/// outside the rootfs through this shim.
fn normalize_guest(path: &str, _cwd: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

static CWD_LOCK: AtomicBool = AtomicBool::new(false);
static mut CWD_BUF: [u8; 4096] = [0; 4096];
static CWD_LEN: AtomicUsize = AtomicUsize::new(0);
static CWD_READY: AtomicBool = AtomicBool::new(false);

fn cwd_lock() {
    while CWD_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

fn cwd_unlock() {
    CWD_LOCK.store(false, Ordering::Release);
}

fn cwd_snapshot(out: &mut [u8]) -> usize {
    if !CWD_READY.load(Ordering::Acquire) {
        cwd_lock();
        if !CWD_READY.load(Ordering::Relaxed) {
            let c = env_get("RUSTOOT_GUEST_CWD")
                .filter(|c| !c.is_empty())
                .map(|c| normalize_guest(&c, "/"))
                .unwrap_or_else(|| "/".to_string());
            let b = c.as_bytes();
            let n = b.len().min(unsafe { CWD_BUF.len() });
            unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), CWD_BUF.as_mut_ptr(), n) };
            CWD_LEN.store(n, Ordering::Relaxed);
            CWD_READY.store(true, Ordering::Release);
        }
        cwd_unlock();
    }
    let n = CWD_LEN.load(Ordering::Acquire).min(out.len());
    unsafe { core::ptr::copy_nonoverlapping(CWD_BUF.as_ptr(), out.as_mut_ptr(), n) };
    n
}

fn logical_cwd() -> String {
    // Process-wide cache, not TLS: Linux cwd is per-process and shared
    // by threads. chdir updates this buffer without setenv on every call.
    let mut buf = [0u8; 4096];
    let n = cwd_snapshot(&mut buf);
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

fn set_logical_cwd(g: &str) {
    let g = normalize_guest(g, "/");
    let b = g.as_bytes();
    cwd_lock();
    let n = b.len().min(unsafe { CWD_BUF.len() });
    unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), CWD_BUF.as_mut_ptr(), n) };
    CWD_LEN.store(n, Ordering::Relaxed);
    CWD_READY.store(true, Ordering::Release);
    cwd_unlock();
}

/// Export the cached cwd once before execve so children inherit it.
unsafe fn export_logical_cwd_env() {
    let mut buf = [0u8; 4096];
    let n = cwd_snapshot(&mut buf);
    let Ok(v) = CString::new(&buf[..n]) else { return };
    let k = CString::new("RUSTOOT_GUEST_CWD").unwrap();
    libc::setenv(k.as_ptr(), v.as_ptr(), 1);
}

/// Resolve a possibly-relative guest path to a normalized guest
/// absolute path. Relative to dirfd: the host dir behind dirfd is
/// guestified first, then joined.
fn guest_abs(path: &str, dirfd: i32) -> String {
    if path.starts_with('/') {
        return normalize_guest(path, "/");
    }
    let base: String = if dirfd == libc::AT_FDCWD {
        logical_cwd()
    } else {
        // Resolve the directory fd through /proc/self/fd (real readlinkn
        // via dlsym — never our own interposed readlink).
        let link = format!("/proc/self/fd/{dirfd}");
        match real_readlink_str(&link) {
            Some(host_dir) => guestify(&host_dir),
            None => logical_cwd(),
        }
    };
    let joined = if base.ends_with('/') {
        format!("{base}{path}")
    } else {
        format!("{base}/{path}")
    };
    normalize_guest(&joined, "/")
}

fn is_passthrough(guest: &str) -> bool {
    // Kernel interfaces and shared storage look the same inside/outside.
    guest == "/proc"
        || guest.starts_with("/proc/")
        || guest == "/dev"
        || guest.starts_with("/dev/")
        || guest == "/sys"
        || guest.starts_with("/sys/")
        || guest == "/sdcard"
        || guest.starts_with("/sdcard/")
        || guest.starts_with("/storage/")
}

fn to_host(guest_abs_path: &str) -> String {
    let root = rootfs();
    if root.is_empty() {
        return guest_abs_path.to_string();
    }
    if guest_abs_path == root || guest_abs_path.starts_with(root_prefix()) {
        return guest_abs_path.to_string();
    }
    // /root/host-home is bound to the real $HOME on the host.
    let hh = host_home();
    if !hh.is_empty() {
        if guest_abs_path == "/root/host-home" {
            return hh.to_string();
        }
        if let Some(rest) = guest_abs_path.strip_prefix("/root/host-home/") {
            return format!("{hh}/{rest}");
        }
    }
    if is_passthrough(guest_abs_path) {
        return guest_abs_path.to_string();
    }
    format!("{root}{guest_abs_path}")
}


/// Follow a symlink chain on the host, re-anchoring absolute targets
/// into the rootfs. Guest-absolute symlinks (usrmerge, busybox
/// applets) would otherwise resolve against the HOST filesystem when
/// the kernel follows them. Uses the real readlink (via dlsym) -
/// a non-symlink simply returns None here and ends the loop.
fn resolve_final_host(host: &str) -> String {
    let root = rootfs();
    let mut cur = host.to_string();
    dbg(format_args!("resolve_final start cur={cur}"));
    for _ in 0..40 {
        dbg(format_args!("resolve_final iter cur={cur}"));
        let target = match real_readlink_str(&cur) {
            Some(t) => t,
            None => break,
        };
        let next = if target.starts_with('/') {
            if !root.is_empty() && (target == root || target.starts_with(root_prefix())) {
                target
            } else if root.is_empty() {
                target
            } else {
                format!("{root}{target}")
            }
        } else {
            let parent = cur.rsplit_once('/').map(|(pre, _)| pre).unwrap_or("");
            normalize_host_lexical(&format!("{parent}/{target}"))
        };
        if next == cur {
            break;
        }
        cur = next;
    }
    cur
}

fn normalize_host_lexical(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    format!("/{}", parts.join("/"))
}

fn resolve_cstring(c: &CString) -> CString {
    let s = c.to_string_lossy().into_owned();
    CString::new(resolve_final_host(&s)).unwrap_or_else(|_| c.clone())
}

fn guestify(host_path: &str) -> String {
    let root = rootfs();
    if !root.is_empty() {
        if let Some(rest) = host_path.strip_prefix(root) {
            if rest.is_empty() {
                return "/".to_string();
            }
            if let Some(r) = rest.strip_prefix('/') {
                return format!("/{r}");
            }
        }
    }
    let hh = host_home();
    if !hh.is_empty() {
        if let Some(rest) = host_path.strip_prefix(hh) {
            if rest.is_empty() {
                return "/root/host-home".to_string();
            }
            if let Some(r) = rest.strip_prefix('/') {
                return format!("/root/host-home/{r}");
            }
        }
    }
    host_path.to_string()
}

fn translated(path: &str, dirfd: i32) -> CString {
    let g = guest_abs(path, dirfd);
    let h = to_host(&g);
    CString::new(h).unwrap_or_else(|_| CString::new(path).unwrap())
}

fn cstr(path: *const c_char) -> Option<String> {
    if path.is_null() {
        return None;
    }
    Some(unsafe { CStr::from_ptr(path) }.to_string_lossy().into_owned())
}

// ---------------------------------------------------------------------------
// real-symbol resolution (RTLD_NEXT)
// ---------------------------------------------------------------------------

static SYM_LOCK: AtomicBool = AtomicBool::new(false);
static mut SYM_SLOTS: [(u64, usize); 64] = [(0, 0); 64];

fn sym_hash(name: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in name.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    if h == 0 { 1 } else { h }
}

fn spin_lock() {
    while SYM_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

fn spin_unlock() {
    SYM_LOCK.store(false, Ordering::Release);
}

// ---------------------------------------------------------------------------
// SIGSYS trap emulation
//
// Android's app seccomp policy TRAPS (SIGSYS) syscalls glibc uses at
// startup but Bionic does not: set_robust_list (glibc __libc_early_init),
// rseq (glibc ld.so registration), clone3 (pthread_create probe),
// openat2 (glibc 2.41 dlopen). TRAP outranks any filter we could stack,
// so we emulate at the signal layer: the handler rewrites the
// ucontext to skip the `svc` and fabricate the return value the
// caller expects (success for set_robust_list, -ENOSYS for the
// probe-style calls glibc falls back from).
// ---------------------------------------------------------------------------

#[cfg(target_arch = "aarch64")]
unsafe fn uc_set_syscall_nr(ctx: &mut libc::ucontext_t, nr: i64) {
    ctx.uc_mcontext.regs[8] = nr as u64;
}

#[cfg(target_arch = "aarch64")]
unsafe fn uc_set_return(ctx: &mut libc::ucontext_t, val: i64) {
    ctx.uc_mcontext.regs[0] = val as u64;
}

#[cfg(target_arch = "aarch64")]
unsafe fn uc_skip_trapping_insn(ctx: &mut libc::ucontext_t) {
    ctx.uc_mcontext.pc += 4;
}

#[cfg(target_arch = "x86_64")]
unsafe fn uc_set_syscall_nr(ctx: &mut libc::ucontext_t, nr: i64) {
    ctx.uc_mcontext.gregs[libc::REG_RAX as usize] = nr;
}

#[cfg(target_arch = "x86_64")]
unsafe fn uc_set_return(ctx: &mut libc::ucontext_t, val: i64) {
    ctx.uc_mcontext.gregs[libc::REG_RAX as usize] = val;
}

#[cfg(target_arch = "x86_64")]
unsafe fn uc_skip_trapping_insn(ctx: &mut libc::ucontext_t) {
    ctx.uc_mcontext.gregs[libc::REG_RIP as usize] += 2;
}

extern "C" fn sigsys_handler(
    _sig: c_int,
    info: *mut libc::siginfo_t,
    uc: *mut c_void,
) {
    unsafe {
        if info.is_null() || uc.is_null() {
            return;
        }
        // Kernel siginfo layout: si_signo(0) si_errno(4) si_code(8),
        // pad, si_call_addr(16), si_syscall(24), si_arch(28).
        // (libc::siginfo_t does not expose si_syscall on Android.)
        let base = info as *const u8;
        let si_code = unsafe { *(base.add(8) as *const c_int) };
        let si_syscall = unsafe { *(base.add(24) as *const c_int) } as i64;
        dbg(format_args!("sigsys_handler code={si_code} nr={si_syscall}"));
        let _ = &*info;
        if si_code != 1 {
            libc::signal(libc::SIGSYS, libc::SIG_DFL);
            libc::raise(libc::SIGSYS);
            return;
        }
        let nr = si_syscall;
        #[cfg(target_arch = "aarch64")]
        const NR_ROBUST: i64 = 99;
        #[cfg(target_arch = "x86_64")]
        const NR_ROBUST: i64 = 283;
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        const NR_ROBUST: i64 = 99;
        #[cfg(target_arch = "aarch64")]
        const NR_RSEQ: i64 = 293;
        #[cfg(target_arch = "x86_64")]
        const NR_RSEQ: i64 = 334;
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        const NR_RSEQ: i64 = 293;
        let ctx = &mut *(uc as *mut libc::ucontext_t);
        #[cfg(target_arch = "aarch64")]
        const NR_GETPID: i64 = 172;
        #[cfg(target_arch = "x86_64")]
        const NR_GETPID: i64 = 39;
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        const NR_GETPID: i64 = 172;
        if nr == NR_ROBUST {
            // Swap to getpid; let the svc execute harmlessly.
            uc_set_syscall_nr(ctx, NR_GETPID);
            return;
        }
        let fake: i64 = match nr {
            NR_RSEQ => -38,  // rseq: ENOSYS (glibc tolerates)
            435 => -38,      // clone3: ENOSYS (fall back to clone)
            437 => -38,      // openat2: ENOSYS (fall back to openat)
            _ => {
                libc::signal(libc::SIGSYS, libc::SIG_DFL);
                libc::raise(libc::SIGSYS);
                return;
            }
        };
        uc_set_return(ctx, fake);
        // Skip the trapping instruction (svc on aarch64, syscall on x86_64).
        uc_skip_trapping_insn(ctx);
    }
}

extern "C" fn shim_init() {
    // Runs from .init_array while the custom loader is still bringing up
    // the guest runtime. Stay on raw syscalls here: any libc call (or
    // allocation, which goes through libc malloc) may touch TLS or state
    // the guest libc has not initialised yet, and faults.
    // Raw rt_sigaction with the KERNEL struct layout: passing a
    // Bionic-layout libc::sigaction to glibc's sigaction() wrapper
    // corrupts the install (field order differs per libc).
    #[repr(C)]
    struct KernelSigaction {
        handler: usize,
        flags: u64,
        restorer: usize,
        mask: [u64; 1],
    }
    #[cfg(target_arch = "aarch64")]
    const NR_RT_SIGACTION: i64 = 134;
    #[cfg(target_arch = "x86_64")]
    const NR_RT_SIGACTION: i64 = 13;
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    const NR_RT_SIGACTION: i64 = 134;
    let act = KernelSigaction {
        handler: sigsys_handler as usize,
        flags: libc::SA_SIGINFO as u64,
        restorer: shim_restorer as usize,
        mask: [0],
    };
    unsafe {
        raw_syscall4(
            NR_RT_SIGACTION,
            libc::SIGSYS as usize,
            &act as *const KernelSigaction as usize,
            0,
            8, // kernel sigsetsize
        );
    }
}

/// rt_sigreturn trampoline required as sa_restorer by the kernel.
#[no_mangle]
pub unsafe extern "C" fn shim_restorer() {
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!("mov x8, #139", "svc #0", options(noreturn));
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!("mov rax, 15", "syscall", options(noreturn));
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    core::arch::asm!("ud2", options(noreturn));
}

#[used]
#[link_section = ".init_array"]
static SHIM_INIT: unsafe extern "C" fn() = shim_init;

/// Address of one of our own exports, to detect RTLD_NEXT returning
/// ourselves (observed with musl + PLT callers: the first real call
/// then recurses/crashes instead of reaching the guest libc).
fn own_symbol_addr(name: &str) -> usize {
    match name {
        "open" => open as *const () as usize,
        "openat" => openat as *const () as usize,
        "readlink" => readlink as *const () as usize,
        "dlopen" => dlopen as *const () as usize,
        "stat" => stat as *const () as usize,
        "realpath" => realpath as *const () as usize,
        "getaddrinfo" => getaddrinfo as *const () as usize,
        "execve" => execve as *const () as usize,
        _ => 0,
    }
}

static LIBC_HANDLE: AtomicUsize = AtomicUsize::new(0);

/// dlopen() of the guest libc via one guarded RTLD_NEXT lookup.
/// The loader passes the host path in RUSTOOT_GUEST_LIBC_PATH.
fn guest_libc_handle() -> usize {
    let cached = LIBC_HANDLE.load(Ordering::Relaxed);
    if cached != 0 {
        return cached;
    }
    type DlopenF = unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void;
    let cname = CString::new("dlopen").unwrap();
    let raw = unsafe { libc::dlsym(libc::RTLD_NEXT, cname.as_ptr()) } as usize;
    if raw == 0 || raw == own_symbol_addr("dlopen") {
        dbg(format_args!("guest_libc_handle: RTLD_NEXT dlopen unusable"));
        return 0;
    }
    let real_dlopen: DlopenF = unsafe { core::mem::transmute(raw) };
    let path = env_get("RUSTOOT_GUEST_LIBC_PATH").unwrap_or_else(|| "libc.so.6".to_string());
    let cpath = CString::new(path.clone()).unwrap();
    let handle = unsafe { real_dlopen(cpath.as_ptr(), libc::RTLD_NOW) } as usize;
    dbg(format_args!("guest_libc_handle {path} -> {handle:#x}"));
    if handle != 0 {
        LIBC_HANDLE.store(handle, Ordering::Relaxed);
    }
    handle
}

fn real_symbol(name: &str) -> usize {
    dbg(format_args!("real_symbol enter {name}"));
    let hash = sym_hash(name);
    unsafe {
        spin_lock();
        for slot in SYM_SLOTS.iter() {
            if slot.0 == hash && slot.1 != 0 {
                let p = slot.1;
                spin_unlock();
                return p;
            }
        }
        let cname = CString::new(name).unwrap();
        let own = own_symbol_addr(name);
        let mut p = 0usize;
        // Prefer RTLD_NEXT: it yields the FIRST (initialized) copy of
        // the guest libc. Handle-scoped dlsym via a path/saonme dlopen
        // can return a second, uninitialized copy under musl, whose
        // functions die on first TLS/malloc use (observed SIGBUS in
        // fdopendir). Self-address guard rejects RTLD_NEXT=cursor.
        let q = libc::dlsym(libc::RTLD_NEXT, cname.as_ptr()) as usize;
        dbg(format_args!("real_symbol RTLD_NEXT {name} -> {q:#x} (own={own:#x})"));
        if q != 0 && q != own {
            p = q;
        }
        if p == 0 {
            let handle = guest_libc_handle();
            if handle != 0 {
                p = libc::dlsym(handle as *mut c_void, cname.as_ptr()) as usize;
                dbg(format_args!("real_symbol handle-dlsym {name} -> {p:#x}"));
                if p == own {
                    p = 0;
                }
            }
        }
        for slot in SYM_SLOTS.iter_mut() {
            if slot.1 == 0 {
                *slot = (hash, p);
                break;
            }
        }
        spin_unlock();
        p
    }
}

macro_rules! real_fn {
    ($name:literal, $ty:ty) => {{
        let p = real_symbol($name);
        if p == 0 {
            core::ptr::null::<c_void>() as *const $ty
        } else {
            p as *const $ty
        }
    }};
}

fn real_readlink_str(link: &str) -> Option<String> {
    // Raw syscall: bypasses both PLT interposition (our own readlink
    // export) and any RTLD_NEXT resolution surprises in the guest ld.so.
    dbg(format_args!("real_readlink_str call {link}"));
    let cpath = CString::new(link).ok()?;
    dbg(format_args!("real_readlink_str cpath ok"));
    let mut buf = vec![0u8; 4096];
    dbg(format_args!("real_readlink_str buf ok {:p}", buf.as_ptr()));
    let n = unsafe {
        raw_syscall4(
            libc::SYS_readlinkat as i64,
            libc::AT_FDCWD as usize,
            cpath.as_ptr() as usize,
            buf.as_mut_ptr() as usize,
            buf.len(),
        )
    };
    dbg(format_args!("real_readlink_str -> {n}"));
    if n < 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&buf[..n as usize]).into_owned())
}

/// Raw-syscall openat for internal shim use (read_head).
fn raw_openat(path: &str, flags: c_int) -> c_int {
    let cpath = match CString::new(path) {
        Ok(c) => c,
        Err(_) => return -1,
    };
    (unsafe {
        raw_syscall4(
            libc::SYS_openat as i64,
            libc::AT_FDCWD as usize,
            cpath.as_ptr() as usize,
            flags as usize,
            0o644,
        )
    }) as c_int
}

/// Direct `svc` syscall helpers: bypass PLT lazy binding and guest
/// ld.so resolver quirks entirely for shim-internal operations.
#[cfg(target_arch = "aarch64")]
unsafe fn raw_syscall4(nr: i64, a1: usize, a2: usize, a3: usize, a4: usize) -> isize {
    let ret: isize;
    core::arch::asm!(
        "svc 0",
        inlateout("x0") a1 => ret,
        in("x1") a2,
        in("x2") a3,
        in("x3") a4,
        in("x8") nr,
        options(nostack),
    );
    ret
}

#[cfg(target_arch = "x86_64")]
unsafe fn raw_syscall4(nr: i64, a1: usize, a2: usize, a3: usize, a4: usize) -> isize {
    let ret: isize;
    core::arch::asm!(
        "syscall",
        inlateout("rax") nr => ret,
        in("rdi") a1,
        in("rsi") a2,
        in("rdx") a3,
        in("r10") a4,
        options(nostack),
    );
    ret
}

#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
unsafe fn raw_syscall4(nr: i64, a1: usize, a2: usize, a3: usize, a4: usize) -> isize {
    libc::syscall(nr as libc::c_long, a1, a2, a3, a4) as isize
}

#[cfg(target_arch = "aarch64")]
unsafe fn raw_syscall5(nr: i64, a1: usize, a2: usize, a3: usize, a4: usize, a5: usize) -> isize {
    let ret: isize;
    core::arch::asm!(
        "svc 0",
        inlateout("x0") a1 => ret,
        in("x1") a2,
        in("x2") a3,
        in("x3") a4,
        in("x4") a5,
        in("x8") nr,
        options(nostack),
    );
    ret
}

#[cfg(target_arch = "x86_64")]
unsafe fn raw_syscall5(nr: i64, a1: usize, a2: usize, a3: usize, a4: usize, a5: usize) -> isize {
    let ret: isize;
    core::arch::asm!(
        "syscall",
        inlateout("rax") nr => ret,
        in("rdi") a1,
        in("rsi") a2,
        in("rdx") a3,
        in("r10") a4,
        in("r8") a5,
        options(nostack),
    );
    ret
}

#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
unsafe fn raw_syscall5(nr: i64, a1: usize, a2: usize, a3: usize, a4: usize, a5: usize) -> isize {
    libc::syscall(nr as libc::c_long, a1, a2, a3, a4, a5) as isize
}

fn raw_ret(r: isize) -> c_int {
    if r < 0 {
        set_errno((-r) as c_int);
        -1
    } else {
        r as c_int
    }
}

/// Raw-syscall faccessat for internal shim use (PATH resolution).
fn raw_access(path: &str, mode: c_int) -> bool {
    let cpath = match CString::new(path) {
        Ok(c) => c,
        Err(_) => return false,
    };
    (unsafe {
        raw_syscall4(
            libc::SYS_faccessat as i64,
            libc::AT_FDCWD as usize,
            cpath.as_ptr() as usize,
            mode as usize,
            0,
        )
    }) == 0
}

fn last_errno() -> i32 {
    unsafe { *errno_ptr() }
}

fn set_errno(e: i32) {
    unsafe { *errno_ptr() = e };
}

// ---------------------------------------------------------------------------
// open family
// ---------------------------------------------------------------------------

type OpenReal = unsafe extern "C" fn(*const c_char, c_int, ...) -> c_int;
type OpenAtReal = unsafe extern "C" fn(c_int, *const c_char, c_int, ...) -> c_int;

#[no_mangle]
pub unsafe extern "C" fn open(path: *const c_char, flags: c_int, mode: ModeT) -> c_int {
    let Some(p) = cstr(path) else { return -1 };
    dbg(format_args!("open entry path={p} flags={flags:#x}"));
    let h0 = translated(&p, libc::AT_FDCWD);
    dbg(format_args!("open translated -> {}", h0.to_string_lossy()));
    let h = if flags & libc::O_NOFOLLOW != 0 { h0 } else { resolve_cstring(&h0) };
    dbg(format_args!("open resolved -> {}", h.to_string_lossy()));
    // Raw syscall: calling the guest libc's open through a dlsym'd
    // pointer proved fatal under musl preloads (SIGBUS in the callee);
    // the kernel syscall is the ground truth both libcs wrap anyway.
    let r = raw_syscall4(
        libc::SYS_openat as i64,
        libc::AT_FDCWD as usize,
        h.as_ptr() as usize,
        flags as usize,
        mode as usize,
    ) as c_int;
    if r < 0 {
        // raw_syscall4 returns -errno on aarch64/x86_64 Linux.
        set_errno(-r);
        dbg(format_args!("open raw -> {r}"));
        return -1;
    }
    dbg(format_args!("open raw -> {r}"));
    r
}

#[no_mangle]
pub unsafe extern "C" fn open64(path: *const c_char, flags: c_int, mode: ModeT) -> c_int {
    open(path, flags, mode)
}

#[no_mangle]
pub unsafe extern "C" fn openat(dirfd: c_int, path: *const c_char, flags: c_int, mode: ModeT) -> c_int {
    let Some(p) = cstr(path) else { return -1 };
    dbg(format_args!("openat entry dirfd={dirfd} path={p} flags={flags:#x}"));
    let h0 = translated(&p, dirfd);
    let h = if flags & libc::O_NOFOLLOW != 0 { h0 } else { resolve_cstring(&h0) };
    let _ = dirfd;
    let r = raw_syscall4(
        libc::SYS_openat as i64,
        libc::AT_FDCWD as usize,
        h.as_ptr() as usize,
        flags as usize,
        mode as usize,
    ) as c_int;
    if r < 0 {
        set_errno(-r);
        return -1;
    }
    r
}

#[no_mangle]
pub unsafe extern "C" fn openat64(dirfd: c_int, path: *const c_char, flags: c_int, mode: ModeT) -> c_int {
    openat(dirfd, path, flags, mode)
}

#[no_mangle]
pub unsafe extern "C" fn creat(path: *const c_char, mode: ModeT) -> c_int {
    open(path, libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC, mode)
}

type FdopenReal = unsafe extern "C" fn(c_int, *const c_char) -> *mut c_void;

fn mode_to_flags(mode: &str) -> c_int {
    let mut flags: c_int = match mode.as_bytes().first() {
        Some(b'w') => libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
        Some(b'a') => libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND,
        _ => libc::O_RDONLY,
    };
    if mode.contains('+') && mode.as_bytes().first() == Some(&b'r') {
        flags = libc::O_RDWR;
    } else if mode.contains('+') {
        flags = (flags & !(libc::O_WRONLY | libc::O_RDONLY)) | libc::O_RDWR;
    }
    if mode.contains('x') {
        flags |= libc::O_EXCL;
    }
    if mode.contains('e') {
        flags |= libc::O_CLOEXEC;
    }
    flags
}

#[no_mangle]
pub unsafe extern "C" fn fopen(path: *const c_char, mode: *const c_char) -> *mut c_void {
    let (Some(p), Some(m)) = (cstr(path), cstr(mode)) else { return core::ptr::null_mut() };
    let h0 = translated(&p, libc::AT_FDCWD);
    let h = resolve_cstring(&h0);
    let flags = mode_to_flags(&m);
    let fd = raw_syscall4(libc::SYS_openat as i64, libc::AT_FDCWD as usize, h.as_ptr() as usize, flags as usize, 0o666);
    if fd < 0 {
        set_errno((-fd) as c_int);
        return core::ptr::null_mut();
    }
    // Direct PLT call: the shim does not export fdopen, so the linker
    // binds this to the guest libc's fdopen (dlsym'd pointers proved
    // fatal under musl preloads; PLT calls work).
    extern "C" {
        fn fdopen(fd: c_int, mode: *const c_char) -> *mut c_void;
    }
    let f = unsafe { fdopen(fd as c_int, mode) };
    if f.is_null() {
        libc::close(fd as c_int);
    }
    f
}

#[no_mangle]
pub unsafe extern "C" fn fopen64(path: *const c_char, mode: *const c_char) -> *mut c_void {
    fopen(path, mode)
}

// ---------------------------------------------------------------------------
// path metadata + mutation family (raw syscalls)
// ---------------------------------------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn realpath(path: *const c_char, resolved: *mut c_char) -> *mut c_char {
    let Some(p) = cstr(path) else {
        set_errno(libc::EINVAL);
        return core::ptr::null_mut();
    };
    let h0 = translated(&p, libc::AT_FDCWD);
    let h1 = resolve_final_host(&h0.to_string_lossy());
    let hc = match CString::new(h1.clone()) {
        Ok(c) => c,
        Err(_) => {
            set_errno(libc::ENOENT);
            return core::ptr::null_mut();
        }
    };
    let mut st: libc::stat = core::mem::zeroed();
    let r = raw_syscall4(
        libc::SYS_newfstatat as i64,
        libc::AT_FDCWD as usize,
        hc.as_ptr() as usize,
        &mut st as *mut libc::stat as usize,
        0,
    );
    if r < 0 {
        set_errno((-r) as c_int);
        return core::ptr::null_mut();
    }
    let guest = guestify(&h1);
    let bytes = guest.as_bytes();
    if resolved.is_null() {
        let mem = libc::malloc(bytes.len() + 1) as *mut u8;
        if mem.is_null() {
            set_errno(libc::ENOMEM);
            return core::ptr::null_mut();
        }
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), mem, bytes.len());
        *mem.add(bytes.len()) = 0;
        return mem as *mut c_char;
    }
    if bytes.len() + 1 > 4096 {
        set_errno(libc::ENAMETOOLONG);
        return core::ptr::null_mut();
    }
    core::ptr::copy_nonoverlapping(bytes.as_ptr(), resolved as *mut u8, bytes.len());
    *resolved.add(bytes.len()) = 0;
    resolved
}

fn guest_hosts_lookup(name: &str) -> Option<String> {
    let host = resolve_final_host(&to_host("/etc/hosts"));
    let data = unsafe { read_head(&host, 64 * 1024) }?;
    let text = String::from_utf8_lossy(&data);
    let want = name.trim_end_matches('.');
    let mut fallback = None;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(ip) = fields.next() else { continue };
        if !fields.any(|h| h.trim_end_matches('.').eq_ignore_ascii_case(want)) {
            continue;
        }
        if !ip.contains(':') {
            return Some(ip.to_string());
        }
        fallback = Some(ip.to_string());
    }
    fallback
}

fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out = [0u8; 4];
    for (i, p) in parts.iter().enumerate() {
        out[i] = p.parse::<u8>().ok()?;
    }
    Some(out)
}

fn service_port(service: *const c_char) -> u16 {
    if service.is_null() {
        return 80u16.to_be();
    }
    let Some(s) = cstr(service) else { return 80u16.to_be() };
    match s.as_str() {
        "http" => 80u16.to_be(),
        "https" => 443u16.to_be(),
        _ => s.parse::<u16>().unwrap_or(80).to_be(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn getaddrinfo(
    node: *const c_char,
    service: *const c_char,
    hints: *const libc::addrinfo,
    res: *mut *mut libc::addrinfo,
) -> c_int {
    if res.is_null() {
        return libc::EAI_FAIL;
    }
    *res = core::ptr::null_mut();
    if node.is_null() {
        return libc::EAI_NONAME;
    }
    let Some(name) = cstr(node) else { return libc::EAI_NONAME };
    let ip = match guest_hosts_lookup(&name).and_then(|s| parse_ipv4(&s)) {
        Some(ip) => ip,
        None => return libc::EAI_NONAME,
    };
    let (family, socktype, protocol) = if hints.is_null() {
        (libc::AF_UNSPEC, libc::SOCK_STREAM, 0)
    } else {
        ((*hints).ai_family, (*hints).ai_socktype, (*hints).ai_protocol)
    };
    dbg(format_args!(
        "getaddrinfo {name} -> {}.{}.{}.{} family={family} type={socktype} proto={protocol}",
        ip[0], ip[1], ip[2], ip[3]
    ));
    if family != libc::AF_UNSPEC && family != libc::AF_INET {
        return libc::EAI_NONAME;
    }
    let ai = libc::calloc(1, core::mem::size_of::<libc::addrinfo>()) as *mut libc::addrinfo;
    let sa = libc::calloc(1, core::mem::size_of::<libc::sockaddr_in>()) as *mut libc::sockaddr_in;
    if ai.is_null() || sa.is_null() {
        if !ai.is_null() { libc::free(ai as *mut c_void); }
        if !sa.is_null() { libc::free(sa as *mut c_void); }
        return libc::EAI_MEMORY;
    }
    (*sa).sin_family = libc::AF_INET as u16;
    (*sa).sin_port = service_port(service);
    (*sa).sin_addr.s_addr = u32::from_ne_bytes(ip);
    (*ai).ai_family = libc::AF_INET;
    (*ai).ai_socktype = socktype;
    (*ai).ai_protocol = protocol;
    (*ai).ai_addrlen = core::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    (*ai).ai_addr = sa as *mut libc::sockaddr;
    dbg(format_args!(
        "getaddrinfo result ai={:p} addr={:p} addrlen={} port={:#x}",
        ai as *mut c_void,
        sa as *mut c_void,
        (*ai).ai_addrlen,
        (*sa).sin_port
    ));
    *res = ai;
    0
}

#[no_mangle]
pub unsafe extern "C" fn freeaddrinfo(mut res: *mut libc::addrinfo) {
    while !res.is_null() {
        let next = (*res).ai_next;
        if !(*res).ai_addr.is_null() {
            libc::free((*res).ai_addr as *mut c_void);
        }
        if !(*res).ai_canonname.is_null() {
            libc::free((*res).ai_canonname as *mut c_void);
        }
        libc::free(res as *mut c_void);
        res = next;
    }
}

#[no_mangle]
pub unsafe extern "C" fn __realpath_chk(
    path: *const c_char,
    resolved: *mut c_char,
    _buflen: usize,
) -> *mut c_char {
    realpath(path, resolved)
}

#[no_mangle]
pub unsafe extern "C" fn canonicalize_file_name(path: *const c_char) -> *mut c_char {
    realpath(path, core::ptr::null_mut())
}

#[no_mangle]
pub unsafe extern "C" fn stat(path: *const c_char, buf: *mut c_void) -> c_int {
    let Some(p) = cstr(path) else { return -1 };
    let h0 = translated(&p, libc::AT_FDCWD);
    let h = resolve_cstring(&h0);
    raw_ret(raw_syscall4(libc::SYS_newfstatat as i64, libc::AT_FDCWD as usize, h.as_ptr() as usize, buf as usize, 0))
}

#[no_mangle]
pub unsafe extern "C" fn lstat(path: *const c_char, buf: *mut c_void) -> c_int {
    let Some(p) = cstr(path) else { return -1 };
    let h = translated(&p, libc::AT_FDCWD);
    raw_ret(raw_syscall4(libc::SYS_newfstatat as i64, libc::AT_FDCWD as usize, h.as_ptr() as usize, buf as usize, libc::AT_SYMLINK_NOFOLLOW as usize))
}

#[no_mangle]
pub unsafe extern "C" fn stat64(path: *const c_char, buf: *mut c_void) -> c_int {
    stat(path, buf)
}

#[no_mangle]
pub unsafe extern "C" fn lstat64(path: *const c_char, buf: *mut c_void) -> c_int {
    lstat(path, buf)
}

#[no_mangle]
pub unsafe extern "C" fn access(path: *const c_char, mode: c_int) -> c_int {
    let Some(p) = cstr(path) else { return -1 };
    let h0 = translated(&p, libc::AT_FDCWD);
    let h = resolve_cstring(&h0);
    let s = h.to_string_lossy().into_owned();
    if raw_access(&s, mode) { 0 } else { set_errno(libc::EACCES); -1 }
}

#[no_mangle]
pub unsafe extern "C" fn faccessat(dirfd: c_int, path: *const c_char, mode: c_int, flags: c_int) -> c_int {
    let Some(p) = cstr(path) else { return -1 };
    let h0 = translated(&p, dirfd);
    let h = if flags & libc::AT_SYMLINK_NOFOLLOW != 0 { h0 } else { resolve_cstring(&h0) };
    raw_ret(raw_syscall4(libc::SYS_faccessat as i64, libc::AT_FDCWD as usize, h.as_ptr() as usize, mode as usize, flags as usize))
}

#[no_mangle]
pub unsafe extern "C" fn fstatat(dirfd: c_int, path: *const c_char, buf: *mut c_void, flags: c_int) -> c_int {
    let Some(p) = cstr(path) else { return -1 };
    let h0 = translated(&p, dirfd);
    let h = if flags & libc::AT_SYMLINK_NOFOLLOW != 0 { h0 } else { resolve_cstring(&h0) };
    raw_ret(raw_syscall4(libc::SYS_newfstatat as i64, libc::AT_FDCWD as usize, h.as_ptr() as usize, buf as usize, flags as usize))
}

#[no_mangle]
pub unsafe extern "C" fn fstatat64(dirfd: c_int, path: *const c_char, buf: *mut c_void, flags: c_int) -> c_int {
    fstatat(dirfd, path, buf, flags)
}

#[no_mangle]
pub unsafe extern "C" fn statx(dirfd: c_int, path: *const c_char, flags: c_int, mask: c_ulong, buf: *mut c_void) -> c_int {
    let Some(p) = cstr(path) else { return -1 };
    let h0 = translated(&p, dirfd);
    let h = if flags & libc::AT_SYMLINK_NOFOLLOW != 0 { h0 } else { resolve_cstring(&h0) };
    raw_ret(raw_syscall5(libc::SYS_statx as i64, libc::AT_FDCWD as usize, h.as_ptr() as usize, flags as usize, mask as usize, buf as usize))
}

#[no_mangle]
pub unsafe extern "C" fn mkdir(path: *const c_char, mode: ModeT) -> c_int {
    let Some(p) = cstr(path) else { return -1 };
    let h = translated(&p, libc::AT_FDCWD);
    raw_ret(raw_syscall4(libc::SYS_mkdirat as i64, libc::AT_FDCWD as usize, h.as_ptr() as usize, mode as usize, 0))
}

#[no_mangle]
pub unsafe extern "C" fn mkdirat(dirfd: c_int, path: *const c_char, mode: ModeT) -> c_int {
    let Some(p) = cstr(path) else { return -1 };
    let h = translated(&p, dirfd);
    raw_ret(raw_syscall4(libc::SYS_mkdirat as i64, libc::AT_FDCWD as usize, h.as_ptr() as usize, mode as usize, 0))
}

#[no_mangle]
pub unsafe extern "C" fn rmdir(path: *const c_char) -> c_int {
    let Some(p) = cstr(path) else { return -1 };
    let h = translated(&p, libc::AT_FDCWD);
    raw_ret(raw_syscall4(libc::SYS_unlinkat as i64, libc::AT_FDCWD as usize, h.as_ptr() as usize, libc::AT_REMOVEDIR as usize, 0))
}

#[no_mangle]
pub unsafe extern "C" fn unlink(path: *const c_char) -> c_int {
    let Some(p) = cstr(path) else { return -1 };
    let h = translated(&p, libc::AT_FDCWD);
    raw_ret(raw_syscall4(libc::SYS_unlinkat as i64, libc::AT_FDCWD as usize, h.as_ptr() as usize, 0, 0))
}

#[no_mangle]
pub unsafe extern "C" fn unlinkat(dirfd: c_int, path: *const c_char, flags: c_int) -> c_int {
    let Some(p) = cstr(path) else { return -1 };
    let h = translated(&p, dirfd);
    raw_ret(raw_syscall4(libc::SYS_unlinkat as i64, libc::AT_FDCWD as usize, h.as_ptr() as usize, flags as usize, 0))
}

#[no_mangle]
pub unsafe extern "C" fn rename(oldpath: *const c_char, newpath: *const c_char) -> c_int {
    let (Some(a), Some(b)) = (cstr(oldpath), cstr(newpath)) else { return -1 };
    let ha = translated(&a, libc::AT_FDCWD);
    let hb = translated(&b, libc::AT_FDCWD);
    raw_ret(raw_syscall5(libc::SYS_renameat2 as i64, libc::AT_FDCWD as usize, ha.as_ptr() as usize, libc::AT_FDCWD as usize, hb.as_ptr() as usize, 0))
}

#[no_mangle]
pub unsafe extern "C" fn renameat(olddirfd: c_int, oldpath: *const c_char, newdirfd: c_int, newpath: *const c_char) -> c_int {
    let (Some(a), Some(b)) = (cstr(oldpath), cstr(newpath)) else { return -1 };
    let ha = translated(&a, olddirfd);
    let hb = translated(&b, newdirfd);
    raw_ret(raw_syscall5(libc::SYS_renameat as i64, libc::AT_FDCWD as usize, ha.as_ptr() as usize, libc::AT_FDCWD as usize, hb.as_ptr() as usize, 0))
}

#[no_mangle]
pub unsafe extern "C" fn renameat2(olddirfd: c_int, oldpath: *const c_char, newdirfd: c_int, newpath: *const c_char, flags: c_ulong) -> c_int {
    let (Some(a), Some(b)) = (cstr(oldpath), cstr(newpath)) else { return -1 };
    let ha = translated(&a, olddirfd);
    let hb = translated(&b, newdirfd);
    raw_ret(raw_syscall5(libc::SYS_renameat2 as i64, libc::AT_FDCWD as usize, ha.as_ptr() as usize, libc::AT_FDCWD as usize, hb.as_ptr() as usize, flags as usize))
}

#[no_mangle]
pub unsafe extern "C" fn symlink(target: *const c_char, linkpath: *const c_char) -> c_int {
    let Some(lp) = cstr(linkpath) else { return -1 };
    let h = translated(&lp, libc::AT_FDCWD);
    raw_ret(raw_syscall4(libc::SYS_symlinkat as i64, target as usize, libc::AT_FDCWD as usize, h.as_ptr() as usize, 0))
}

#[no_mangle]
pub unsafe extern "C" fn symlinkat(target: *const c_char, newdirfd: c_int, linkpath: *const c_char) -> c_int {
    let Some(lp) = cstr(linkpath) else { return -1 };
    let h = translated(&lp, newdirfd);
    raw_ret(raw_syscall4(libc::SYS_symlinkat as i64, target as usize, libc::AT_FDCWD as usize, h.as_ptr() as usize, 0))
}

#[no_mangle]
pub unsafe extern "C" fn link(oldpath: *const c_char, newpath: *const c_char) -> c_int {
    let (Some(a), Some(b)) = (cstr(oldpath), cstr(newpath)) else { return -1 };
    let ha = translated(&a, libc::AT_FDCWD);
    let hb = translated(&b, libc::AT_FDCWD);
    raw_ret(raw_syscall5(libc::SYS_linkat as i64, libc::AT_FDCWD as usize, ha.as_ptr() as usize, libc::AT_FDCWD as usize, hb.as_ptr() as usize, 0))
}

#[no_mangle]
pub unsafe extern "C" fn linkat(olddirfd: c_int, oldpath: *const c_char, newdirfd: c_int, newpath: *const c_char, flags: c_int) -> c_int {
    let (Some(a), Some(b)) = (cstr(oldpath), cstr(newpath)) else { return -1 };
    let ha = translated(&a, olddirfd);
    let hb = translated(&b, newdirfd);
    raw_ret(raw_syscall5(libc::SYS_linkat as i64, libc::AT_FDCWD as usize, ha.as_ptr() as usize, libc::AT_FDCWD as usize, hb.as_ptr() as usize, flags as usize))
}

// Ownership changes are emulated; the guest runs as an unprivileged
// host user. Mode changes operate on the real rootfs fd.
#[no_mangle]
pub unsafe extern "C" fn fchown(fd: c_int, owner: u32, group: u32) -> c_int {
    let _ = (fd, owner, group);
    0
}

#[no_mangle]
pub unsafe extern "C" fn fchmod(fd: c_int, mode: ModeT) -> c_int {
    raw_ret(raw_syscall4(libc::SYS_fchmod as i64, fd as usize, mode as usize, 0, 0))
}

#[no_mangle]
pub unsafe extern "C" fn chmod(path: *const c_char, mode: ModeT) -> c_int {
    let Some(p) = cstr(path) else { return -1 };
    let h = translated(&p, libc::AT_FDCWD);
    raw_ret(raw_syscall4(libc::SYS_fchmodat as i64, libc::AT_FDCWD as usize, h.as_ptr() as usize, mode as usize, 0))
}

#[no_mangle]
pub unsafe extern "C" fn fchmodat(dirfd: c_int, path: *const c_char, mode: ModeT, flags: c_int) -> c_int {
    let Some(p) = cstr(path) else { return -1 };
    let h = translated(&p, dirfd);
    raw_ret(raw_syscall4(libc::SYS_fchmodat as i64, libc::AT_FDCWD as usize, h.as_ptr() as usize, mode as usize, flags as usize))
}

#[no_mangle]
pub unsafe extern "C" fn truncate(path: *const c_char, length: i64) -> c_int {
    let Some(p) = cstr(path) else { return -1 };
    let h = translated(&p, libc::AT_FDCWD);
    raw_ret(raw_syscall4(libc::SYS_truncate as i64, h.as_ptr() as usize, length as usize, 0, 0))
}

#[no_mangle]
pub unsafe extern "C" fn truncate64(path: *const c_char, length: i64) -> c_int {
    truncate(path, length)
}

unsafe fn tv_to_ts(t: &libc::timeval) -> libc::timespec {
    libc::timespec { tv_sec: t.tv_sec as _, tv_nsec: (t.tv_usec as i64) * 1000 }
}

unsafe fn timevals_to_ts(times: *const libc::timeval, out: &mut [libc::timespec; 2]) -> *const libc::timespec {
    if times.is_null() {
        return core::ptr::null();
    }
    out[0] = tv_to_ts(&*times);
    out[1] = tv_to_ts(&*times.add(1));
    out.as_ptr()
}

#[no_mangle]
pub unsafe extern "C" fn utimensat(dirfd: c_int, path: *const c_char, times: *const libc::timespec, flags: c_int) -> c_int {
    let Some(p) = cstr(path) else { return -1 };
    let h = translated(&p, dirfd);
    raw_ret(raw_syscall4(libc::SYS_utimensat as i64, libc::AT_FDCWD as usize, h.as_ptr() as usize, times as usize, flags as usize))
}

#[no_mangle]
pub unsafe extern "C" fn utimes(path: *const c_char, times: *const libc::timeval) -> c_int {
    let mut v = [libc::timespec { tv_sec: 0, tv_nsec: 0 }; 2];
    let ts = timevals_to_ts(times, &mut v);
    utimensat(libc::AT_FDCWD, path, ts, 0)
}

#[no_mangle]
pub unsafe extern "C" fn lutimes(path: *const c_char, times: *const libc::timeval) -> c_int {
    let mut v = [libc::timespec { tv_sec: 0, tv_nsec: 0 }; 2];
    let ts = timevals_to_ts(times, &mut v);
    utimensat(libc::AT_FDCWD, path, ts, libc::AT_SYMLINK_NOFOLLOW)
}

#[no_mangle]
pub unsafe extern "C" fn futimesat(dirfd: c_int, path: *const c_char, times: *const libc::timeval) -> c_int {
    let mut v = [libc::timespec { tv_sec: 0, tv_nsec: 0 }; 2];
    let ts = timevals_to_ts(times, &mut v);
    utimensat(dirfd, path, ts, 0)
}

#[no_mangle]
pub unsafe extern "C" fn futimens(fd: c_int, times: *const libc::timespec) -> c_int {
    raw_ret(raw_syscall4(libc::SYS_utimensat as i64, fd as usize, 0, times as usize, 0))
}

#[no_mangle]
pub unsafe extern "C" fn utime(path: *const c_char, times: *const libc::utimbuf) -> c_int {
    let mut v = [libc::timespec { tv_sec: 0, tv_nsec: 0 }; 2];
    let ts = if times.is_null() {
        core::ptr::null()
    } else {
        v[0] = libc::timespec { tv_sec: (*times).actime as _, tv_nsec: 0 };
        v[1] = libc::timespec { tv_sec: (*times).modtime as _, tv_nsec: 0 };
        v.as_ptr()
    };
    utimensat(libc::AT_FDCWD, path, ts, 0)
}

/// mkstemp without calling the guest libc: temp files must land in
/// the rootfs, and glibc's implementation can bypass our open wrapper.
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);
const TEMP_CHARS: &[u8; 62] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

unsafe fn mkstemp_impl(template: *mut c_char, suffixlen: usize, flags: c_int) -> c_int {
    let Some(guest) = cstr(template) else { return -1 };
    let Some(pos) = guest.find("XXXXXX") else {
        set_errno(libc::EINVAL);
        return -1;
    };
    let suffix_start = pos + 6;
    if suffix_start + suffixlen > guest.len() {
        set_errno(libc::EINVAL);
        return -1;
    }
    let suffix = &guest[suffix_start..suffix_start + suffixlen];
    let mut seed = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ^ ((libc::getpid() as u64) << 32)
        ^ 0x9e37_79b9_7f4a_7c15;
    for _ in 0..128 {
        let mut rand = [0u8; 6];
        for b in &mut rand {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *b = TEMP_CHARS[(seed as usize) % TEMP_CHARS.len()];
        }
        let mut cand = String::with_capacity(guest.len());
        cand.push_str(&guest[..pos]);
        cand.push_str(core::str::from_utf8_unchecked(&rand));
        cand.push_str(suffix);
        let host = to_host(&guest_abs(&cand, libc::AT_FDCWD));
        let hc = match CString::new(host) { Ok(c) => c, Err(_) => return -1 };
        let fd = raw_syscall4(
            libc::SYS_openat as i64,
            libc::AT_FDCWD as usize,
            hc.as_ptr() as usize,
            (flags | libc::O_CREAT | libc::O_EXCL | libc::O_RDWR) as usize,
            0o600,
        );
        if fd >= 0 {
            let dst = template as *mut u8;
            core::ptr::copy_nonoverlapping(rand.as_ptr(), dst.add(pos), 6);
            return fd as c_int;
        }
        let e = (-fd) as c_int;
        if e != libc::EEXIST {
            set_errno(e);
            return -1;
        }
    }
    set_errno(libc::EEXIST);
    -1
}

#[no_mangle]
pub unsafe extern "C" fn mkstemp(template: *mut c_char) -> c_int {
    mkstemp_impl(template, 0, 0)
}

#[no_mangle]
pub unsafe extern "C" fn mkstemp64(template: *mut c_char) -> c_int {
    mkstemp(template)
}

#[no_mangle]
pub unsafe extern "C" fn mkdtemp(template: *mut c_char) -> *mut c_char {
    let Some(guest) = cstr(template) else { return core::ptr::null_mut() };
    let Some(pos) = guest.find("XXXXXX") else { return core::ptr::null_mut() };
    let mut seed = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ^ ((libc::getpid() as u64) << 32);
    for _ in 0..128 {
        let mut rand = [0u8; 6];
        for b in &mut rand {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *b = TEMP_CHARS[(seed as usize) % TEMP_CHARS.len()];
        }
        let mut cand = String::with_capacity(guest.len());
        cand.push_str(&guest[..pos]);
        cand.push_str(core::str::from_utf8_unchecked(&rand));
        cand.push_str(&guest[pos + 6..]);
        let host = to_host(&guest_abs(&cand, libc::AT_FDCWD));
        let hc = match CString::new(host) { Ok(c) => c, Err(_) => return core::ptr::null_mut() };
        let r = raw_syscall4(libc::SYS_mkdirat as i64, libc::AT_FDCWD as usize, hc.as_ptr() as usize, 0o700, 0);
        if r == 0 {
            let dst = template as *mut u8;
            core::ptr::copy_nonoverlapping(rand.as_ptr(), dst.add(pos), 6);
            return template;
        }
        let e = (-r) as c_int;
        if e != libc::EEXIST {
            set_errno(e);
            return core::ptr::null_mut();
        }
    }
    set_errno(libc::EEXIST);
    core::ptr::null_mut()
}

#[no_mangle]
pub unsafe extern "C" fn mkostemp(template: *mut c_char, flags: c_int) -> c_int {
    mkstemp_impl(template, 0, flags)
}

#[no_mangle]
pub unsafe extern "C" fn mkostemp64(template: *mut c_char, flags: c_int) -> c_int {
    mkostemp(template, flags)
}

#[no_mangle]
pub unsafe extern "C" fn mkstemps(template: *mut c_char, suffixlen: c_int) -> c_int {
    mkstemp_impl(template, suffixlen as usize, 0)
}

#[no_mangle]
pub unsafe extern "C" fn mkostemps(template: *mut c_char, suffixlen: c_int, flags: c_int) -> c_int {
    mkstemp_impl(template, suffixlen as usize, flags)
}

// ---------------------------------------------------------------------------
// readlink / opendir / chdir / getcwd
// ---------------------------------------------------------------------------

fn guestify_link_result(host_result: &str, buf: *mut c_char, bufsiz: usize) -> isize {
    let g = guestify(host_result);
    let bytes = g.as_bytes();
    let n = bytes.len().min(bufsiz);
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf as *mut u8, n);
    }
    n as isize
}

#[no_mangle]
pub unsafe extern "C" fn readlink(path: *const c_char, buf: *mut c_char, bufsiz: usize) -> isize {
    let Some(p) = cstr(path) else { return -1 };
    let h = translated(&p, libc::AT_FDCWD);
    let mut tmp = vec![0u8; 4096];
    let n = raw_syscall4(libc::SYS_readlinkat as i64, libc::AT_FDCWD as usize, h.as_ptr() as usize, tmp.as_mut_ptr() as usize, tmp.len());
    if n < 0 {
        set_errno((-n) as c_int);
        return -1;
    }
    let target = String::from_utf8_lossy(&tmp[..n as usize]).into_owned();
    guestify_link_result(&target, buf, bufsiz)
}

#[no_mangle]
pub unsafe extern "C" fn readlinkat(dirfd: c_int, path: *const c_char, buf: *mut c_char, bufsiz: usize) -> isize {
    let Some(p) = cstr(path) else { return -1 };
    let h = translated(&p, dirfd);
    let mut tmp = vec![0u8; 4096];
    let n = raw_syscall4(libc::SYS_readlinkat as i64, libc::AT_FDCWD as usize, h.as_ptr() as usize, tmp.as_mut_ptr() as usize, tmp.len());
    if n < 0 {
        set_errno((-n) as c_int);
        return -1;
    }
    let target = String::from_utf8_lossy(&tmp[..n as usize]).into_owned();
    guestify_link_result(&target, buf, bufsiz)
}

type FdopendirReal = unsafe extern "C" fn(c_int) -> *mut c_void;

#[no_mangle]
pub unsafe extern "C" fn opendir(path: *const c_char) -> *mut c_void {
    let Some(p) = cstr(path) else { return core::ptr::null_mut() };
    let h0 = translated(&p, libc::AT_FDCWD);
    let h = resolve_cstring(&h0);
    let fd = raw_syscall4(libc::SYS_openat as i64, libc::AT_FDCWD as usize, h.as_ptr() as usize, (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) as usize, 0);
    if fd < 0 {
        set_errno((-fd) as c_int);
        return core::ptr::null_mut();
    }
    // Direct PLT call (shim does not export fdopendir): binds to the
    // guest libc. See fopen note on dlsym pointer calls under musl.
    extern "C" {
        fn fdopendir(fd: c_int) -> *mut c_void;
    }
    let dirp = unsafe { fdopendir(fd as c_int) };
    dbg(format_args!("opendir fdopendir -> {dirp:p}"));
    dirp
}

#[no_mangle]
pub unsafe extern "C" fn chdir(path: *const c_char) -> c_int {
    let Some(p) = cstr(path) else { return -1 };
    let g = guest_abs(&p, libc::AT_FDCWD);
    let h = to_host(&g);
    let hc = CString::new(h).unwrap_or_else(|_| CString::new(p.clone()).unwrap());
    let r = raw_ret(raw_syscall4(libc::SYS_chdir as i64, hc.as_ptr() as usize, 0, 0, 0));
    if r == 0 {
        set_logical_cwd(&g);
    }
    r
}

#[no_mangle]
pub unsafe extern "C" fn getcwd(buf: *mut c_char, size: usize) -> *mut c_char {
    let g = logical_cwd();
    let bytes = g.as_bytes();
    if buf.is_null() {
        let alloc = CString::new(g).unwrap();
        return alloc.into_raw() as *mut c_char;
    }
    if size <= bytes.len() {
        set_errno(libc::ERANGE);
        return core::ptr::null_mut();
    }
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf as *mut u8, bytes.len());
        *buf.add(bytes.len()) = 0;
    }
    buf
}

// ---------------------------------------------------------------------------
// exec family (path translation + script handling + env preservation)
// ---------------------------------------------------------------------------

type ExecveReal = unsafe extern "C" fn(*const c_char, *const *const c_char, *const *const c_char) -> c_int;

unsafe fn read_head(host_path: &str, n: usize) -> Option<Vec<u8>> {
    let fd = raw_openat(host_path, libc::O_RDONLY | libc::O_CLOEXEC);
    if fd < 0 {
        return None;
    }
    let mut buf = vec![0u8; n];
    let rd = libc::read(fd, buf.as_mut_ptr() as *mut c_void, n);
    libc::close(fd);
    if rd <= 0 {
        return None;
    }
    buf.truncate(rd as usize);
    Some(buf)
}

/// If `host` is a script, return (interpreter guest path, optional arg).
unsafe fn script_interp(host: &str) -> Option<(String, Option<String>)> {
    let head = read_head(host, 256)?;
    if !head.starts_with(b"#!") {
        return None;
    }
    let line_end = head.iter().position(|&b| b == b'\n').unwrap_or(head.len());
    let line = String::from_utf8_lossy(&head[2..line_end]).trim().to_string();
    let mut it = line.splitn(2, |c: char| c.is_whitespace());
    let interp = it.next()?.trim().to_string();
    if interp.is_empty() {
        return None;
    }
    let opt = it.next().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    Some((interp, opt))
}

/// Minimal ELF PT_INTERP extraction (no_std, raw syscalls only).
unsafe fn elf_interp(host_path: &str) -> Option<String> {
    let head = read_head(host_path, 65536)?;
    if head.len() < 52 || &head[0..4] != b"\x7fELF" {
        return None;
    }
    let is64 = head[4] == 2;
    let le = head[5] == 1;
    if !le {
        return None;
    }
    let rd16 = |o: usize| -> u16 { u16::from_le_bytes([head[o], head[o + 1]]) };
    let rd32 = |o: usize| -> u32 { u32::from_le_bytes([head[o], head[o + 1], head[o + 2], head[o + 3]]) };
    let rd64 = |o: usize| -> u64 {
        u64::from_le_bytes([head[o], head[o + 1], head[o + 2], head[o + 3], head[o + 4], head[o + 5], head[o + 6], head[o + 7]])
    };
    let (phoff, phentsize, phnum): (usize, usize, usize) = if is64 {
        (rd64(32) as usize, rd16(54) as usize, rd16(56) as usize)
    } else {
        (rd32(28) as usize, rd16(42) as usize, rd16(44) as usize)
    };
    if phoff == 0 || phentsize == 0 || phnum == 0 {
        return None;
    }
    for i in 0..phnum {
        let base = phoff + i * phentsize;
        if base + phentsize > head.len() {
            return None;
        }
        let ptype = rd32(base);
        if ptype != 3 {
            continue;
        }
        let (off, filesz) = if is64 {
            (rd64(base + 8) as usize, rd64(base + 32) as usize)
        } else {
            (rd32(base + 4) as usize, rd32(base + 16) as usize)
        };
        if filesz == 0 || filesz > 4096 {
            return None;
        }
        // pread the interp string.
        let fd = raw_openat(host_path, libc::O_RDONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return None;
        }
        let mut buf = vec![0u8; filesz];
        let n = raw_syscall4(libc::SYS_pread64 as i64, fd as usize, buf.as_mut_ptr() as usize, filesz, off);
        unsafe { libc::close(fd) };
        if n <= 0 {
            return None;
        }
        buf.truncate(n as usize);
        let s = String::from_utf8_lossy(&buf).trim_end_matches('\0').to_string();
        if s.starts_with('/') {
            return Some(s);
        }
        return None;
    }
    None
}

/// Ensure <argv0_dir>/<basename> -> host_target symlink exists; return its path.
unsafe fn ensure_argv0_link(guest_abs_path: &str, host_target: &str) -> String {
    let base = guest_abs_path.rsplit('/').next().unwrap_or("prog");
    let dir = env_get("RUSTOOT_ARGV0_DIR").unwrap_or_else(|| {
        let root = rootfs();
        match root.rsplit_once('/') {
            Some((parent, _)) => format!("{parent}/.argv0"),
            None => "/tmp/.rustoot-argv0".to_string(),
        }
    });
    let dir_c = CString::new(dir.clone()).unwrap_or_default();
    let _ = raw_syscall4(libc::SYS_mkdirat as i64, libc::AT_FDCWD as usize, dir_c.as_ptr() as usize, 0o755, 0);
    let pid_dir = format!("{}/{}", dir.trim_end_matches('/'), libc::getpid());
    let link = format!("{pid_dir}/{base}");
    let pid_c = CString::new(pid_dir.clone()).unwrap_or_default();
    let _ = raw_syscall4(libc::SYS_mkdirat as i64, libc::AT_FDCWD as usize, pid_c.as_ptr() as usize, 0o755, 0);
    if raw_access(&link, libc::F_OK) {
        // Verify it points at our target; recreate if stale (best effort).
        let cur = real_readlink_str(&link).unwrap_or_default();
        if cur == host_target {
            return link;
        }
    }
    let target_c = CString::new(host_target).unwrap_or_default();
    let link_c = CString::new(link.clone()).unwrap_or_default();
    let _ = raw_syscall4(libc::SYS_unlinkat as i64, libc::AT_FDCWD as usize, link_c.as_ptr() as usize, 0, 0);
    let _ = raw_syscall4(libc::SYS_symlinkat as i64, target_c.as_ptr() as usize, libc::AT_FDCWD as usize, link_c.as_ptr() as usize, 0);
    link
}

/// Exec a resolved guest binary honoring PT_INTERP: dynamic binaries
/// go through their guest interpreter (host-resolved), static ones
/// exec directly. Never returns on success.
unsafe fn exec_program(
    guest_abs_path: &str,
    host_path: &str,
    argv_owned: &[CString],
    env_owned: &[CString],
) -> c_int {
    let make_ptrs = |v: &[CString]| -> Vec<*const c_char> {
        v.iter().map(|c| c.as_ptr()).chain(core::iter::once(core::ptr::null())).collect()
    };
    match elf_interp(host_path) {
        None => {
            let prog = CString::new(host_path).unwrap_or_default();
            let a = make_ptrs(argv_owned);
            let e = make_ptrs(env_owned);
            raw_syscall4(libc::SYS_execve as i64, prog.as_ptr() as usize, a.as_ptr() as usize, e.as_ptr() as usize, 0) as c_int
        }
        Some(interp_guest) => {
            let interp_host = resolve_final_host(&to_host(&guest_abs(&interp_guest, libc::AT_FDCWD)));
            let file_arg = ensure_argv0_link(guest_abs_path, host_path);
            let mut argv2: Vec<CString> = Vec::new();
            argv2.push(CString::new(interp_guest.clone()).unwrap());
            // glibc's ld.so accepts --argv0; without it the guest sees the
            // host .argv0 symlink as $0 instead of the guest path.
            if interp_guest.contains("ld-linux") || interp_guest.contains("ld64") {
                argv2.push(CString::new("--argv0").unwrap());
                argv2.push(argv_owned.first().cloned().unwrap_or_else(|| CString::new(guest_abs_path).unwrap()));
            }
            argv2.push(CString::new(file_arg).unwrap());
            for a in argv_owned.iter().skip(1) {
                argv2.push(a.clone());
            }
            // Ensure LD_LIBRARY_PATH covers guest lib dirs (host paths)
            // when the caller envp lacks it (ash execs inherit ours).
            let mut env2: Vec<CString> = env_owned.to_vec();
            if !env2.iter().any(|e| e.to_string_lossy().starts_with("LD_LIBRARY_PATH=")) {
                let root = rootfs().to_string();
                let interp_dir = interp_host.rsplit_once('/').map(|(d, _)| d.to_string()).unwrap_or_default();
                let dirs = [
                    interp_dir,
                    format!("{root}/lib"),
                    format!("{root}/usr/lib"),
                    format!("{root}/lib/aarch64-linux-gnu"),
                    format!("{root}/usr/lib/aarch64-linux-gnu"),
                    format!("{root}/lib/aarch64-linux-musl"),
                    format!("{root}/usr/lib/aarch64-linux-musl"),
                    format!("{root}/lib/x86_64-linux-gnu"),
                    format!("{root}/usr/lib/x86_64-linux-gnu"),
                    format!("{root}/lib64"),
                ];
                env2.push(CString::new(format!("LD_LIBRARY_PATH={}", dirs.join(":"))).unwrap());
            }
            let prog = CString::new(interp_host).unwrap_or_default();
            let a = make_ptrs(&argv2);
            let e = make_ptrs(&env2);
            dbg(format_args!("exec_program via interp {guest_abs_path}"));
            raw_syscall4(libc::SYS_execve as i64, prog.as_ptr() as usize, a.as_ptr() as usize, e.as_ptr() as usize, 0) as c_int
        }
    }
}

unsafe fn execve_translated(
    guest_path: &str,
    argv: *const *const c_char,
    envp: *const *const c_char,
) -> c_int {
    export_logical_cwd_env();
    let root = rootfs().to_string();
    let guest_abs_path = guest_abs(guest_path, libc::AT_FDCWD);
    let host_path = resolve_final_host(&to_host(&guest_abs_path));
    dbg(format_args!("execve_translated guest={guest_path} abs={guest_abs_path} host={host_path}"));

    // Build owned copies of argv/envp (caller pointers may be anywhere).
    let mut argv_owned: Vec<CString> = Vec::new();
    if !argv.is_null() {
        let mut i = 0;
        loop {
            let p = *argv.add(i);
            if p.is_null() {
                break;
            }
            argv_owned.push(CStr::from_ptr(p).to_str().map(|s| CString::new(s).unwrap_or_default()).unwrap_or_default());
            i += 1;
        }
    }
    let mut env_owned: Vec<CString> = Vec::new();
    if !envp.is_null() {
        let mut i = 0;
        loop {
            let p = *envp.add(i);
            if p.is_null() {
                break;
            }
            env_owned.push(CStr::from_ptr(p).to_str().map(|s| CString::new(s).unwrap_or_default()).unwrap_or_default());
            i += 1;
        }
    }
    let exec_base = guest_abs_path.rsplit('/').next().unwrap_or("");
    if exec_base == "ldconfig" && !argv_owned.iter().any(|a| a.to_string_lossy().starts_with("-C")) {
        // ldconfig's default cache path is the host /etc; point it at the
        // guest cache so unprivileged dpkg postinst hooks can succeed.
        argv_owned.push(CString::new("-C").unwrap());
        argv_owned.push(CString::new(format!("{}/etc/ld.so.cache", rootfs())).unwrap());
    }

    // Preserve loader-critical vars even if the caller handed us a
    // sanitized envp (sudo-style env clearing must not drop the shim).
    for key in ["LD_PRELOAD", "LD_LIBRARY_PATH", "RUSTOOT_ROOTFS", "RUSTOOT_GUEST_CWD", "RUSTOOT_GUEST_UID", "RUSTOOT_GUEST_GID", "RUSTOOT_HOST_HOME"] {
        if !env_owned.iter().any(|e| e.to_string_lossy().starts_with(&format!("{key}="))) {
            if let Some(v) = env_get(key) {
                env_owned.push(CString::new(format!("{key}={v}")).unwrap());
            }
        }
    }


    // Script? The kernel would look up the interpreter on the HOST
    // (missing) — so translate here: exec host(interp) [interp, host_script, ...].
    if let Some((interp_guest, opt_arg)) = script_interp(&host_path) {
        // #!/usr/bin/env prog -> resolve prog in the guest PATH.
        let (final_interp_guest, script_arg_override): (String, Option<String>) =
            if interp_guest.ends_with("/env") || interp_guest == "/usr/bin/env" {
                let prog_name = opt_arg.clone().unwrap_or_default();
                let prog_name = prog_name.split_whitespace().next().unwrap_or("").to_string();
                match resolve_in_guest_path(&prog_name) {
                    Some(resolved) => (resolved, None),
                    None => {
                        set_errno(libc::ENOENT);
                        return -1;
                    }
                }
            } else {
                (interp_guest, None)
            };
        let _ = script_arg_override;
        let interp_host = to_host(&guest_abs(&final_interp_guest, libc::AT_FDCWD));
        let interp_bin = match interp_binary(final_interp_guest.as_str(), &host_path) {
            Some(b) => b,
            None => {
                set_errno(libc::ENOENT);
                return -1;
            }
        };
        let _ = interp_host;
        let mut new_argv: Vec<CString> = Vec::new();
        new_argv.push(CString::new(interp_bin.0.clone()).unwrap()); // argv0 = interp guest path
        if let Some(opt) = &interp_bin.1 {
            new_argv.push(CString::new(opt.clone()).unwrap());
        }
        new_argv.push(CString::new(host_path.clone()).unwrap()); // script, host path
        // Original argv[1..] become the script's arguments.
        for a in argv_owned.iter().skip(1) {
            new_argv.push(a.clone());
        }
        let interp_host_resolved = resolve_final_host(&interp_bin.2);
        return exec_program(&guest_abs(&final_interp_guest, libc::AT_FDCWD), &interp_host_resolved, &new_argv, &env_owned);
    }

    let _ = root;
    exec_program(&guest_abs_path, &host_path, &argv_owned, &env_owned)
}

/// For script interpreters: (guest argv0 name, optional arg, host path).
/// When the env-trick resolved to a real binary, the interpreter IS that
/// binary and the script becomes its first argument.
fn interp_binary(final_interp_guest: &str, _script_host: &str) -> Option<(String, Option<String>, String)> {
    let host = to_host(final_interp_guest);
    Some((final_interp_guest.to_string(), None, host))
}

fn resolve_in_guest_path(prog: &str) -> Option<String> {
    if prog.contains('/') {
        let g = guest_abs(prog, libc::AT_FDCWD);
        let h = to_host(&g);
        if raw_access(&h, libc::X_OK) {
            return Some(g);
        }
        return None;
    }
    let path_env = env_get("PATH").unwrap_or_else(|| "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string());
    for dir in path_env.split(':').filter(|d| !d.is_empty()) {
        let cand = format!("{}/{prog}", dir.trim_end_matches('/'));
        let g = guest_abs(&cand, libc::AT_FDCWD);
        let h = to_host(&g);
        if raw_access(&h, libc::X_OK) {
            return Some(g);
        }
    }
    None
}

#[no_mangle]
pub unsafe extern "C" fn execve(
    path: *const c_char,
    argv: *const *const c_char,
    envp: *const *const c_char,
) -> c_int {
    let Some(p) = cstr(path) else { return -1 };
    execve_translated(&p, argv, envp)
}

type ExecvReal = unsafe extern "C" fn(*const c_char, *const *const c_char) -> c_int;

#[no_mangle]
pub unsafe extern "C" fn execv(path: *const c_char, argv: *const *const c_char) -> c_int {
    let Some(p) = cstr(path) else { return -1 };
    collect_envp_from_environ(|envp| execve_translated(&p, argv, envp))
}

type ExecvpReal = unsafe extern "C" fn(*const c_char, *const *const c_char) -> c_int;

#[no_mangle]
pub unsafe extern "C" fn execvp(file: *const c_char, argv: *const *const c_char) -> c_int {
    let Some(f) = cstr(file) else { return -1 };
    if !f.contains('/') {
        if let Some(resolved) = resolve_in_guest_path(&f) {
            return collect_envp_from_environ(|envp| execve_translated(&resolved, argv, envp));
        }
        set_errno(libc::ENOENT);
        return -1;
    }
    collect_envp_from_environ(|envp| execve_translated(&f, argv, envp))
}

unsafe fn collect_envp_from_environ<F: FnOnce(*const *const c_char) -> c_int>(f: F) -> c_int {
    extern "C" {
        static environ: *mut *mut c_char;
    }
    f(environ as *const *const c_char)
}

// ---------------------------------------------------------------------------
// dlopen + fake identity
// ---------------------------------------------------------------------------

type DlopenReal = unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void;

#[no_mangle]
pub unsafe extern "C" fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void {
    let real = real_fn!("dlopen", DlopenReal);
    if real.is_null() {
        set_errno(libc::ENOSYS);
        return core::ptr::null_mut();
    }
    if filename.is_null() {
        return (*real)(core::ptr::null(), flags);
    }
    let Some(p) = cstr(filename) else { return core::ptr::null_mut() };
    if !p.contains('/') {
        // Bare soname: guest ld.so searches LD_LIBRARY_PATH (host dirs
        // prepared by rustoot) — correct as-is.
        return (*real)(filename, flags);
    }
    let h = translated(&p, libc::AT_FDCWD);
    (*real)(h.as_ptr(), flags)
}

// Stateful fake identity: starts at the requested guest uid/gid and
// tracks setuid/setgid calls so privilege-drop dances (e.g. apt's
// _apt sandbox verification getuid()==setuid target) stay consistent
// inside the guest's view. Real ownership stays the host uid.
static CUR_UID: AtomicU32 = AtomicU32::new(u32::MAX);
static CUR_GID: AtomicU32 = AtomicU32::new(u32::MAX);

fn cur_uid() -> u32 {
    let v = CUR_UID.load(Ordering::Relaxed);
    if v == u32::MAX {
        let g = guest_uid();
        CUR_UID.store(g, Ordering::Relaxed);
        g
    } else {
        v
    }
}

fn cur_gid() -> u32 {
    let v = CUR_GID.load(Ordering::Relaxed);
    if v == u32::MAX {
        let g = guest_gid();
        CUR_GID.store(g, Ordering::Relaxed);
        g
    } else {
        v
    }
}

#[no_mangle]
pub unsafe extern "C" fn getuid() -> u32 {
    cur_uid()
}

#[no_mangle]
pub unsafe extern "C" fn geteuid() -> u32 {
    cur_uid()
}

#[no_mangle]
pub unsafe extern "C" fn getgid() -> u32 {
    cur_gid()
}

#[no_mangle]
pub unsafe extern "C" fn getegid() -> u32 {
    cur_gid()
}

#[no_mangle]
pub unsafe extern "C" fn getresuid(ruid: *mut u32, euid: *mut u32, suid: *mut u32) -> c_int {
    unsafe {
        if !ruid.is_null() { *ruid = cur_uid(); }
        if !euid.is_null() { *euid = cur_uid(); }
        if !suid.is_null() { *suid = cur_uid(); }
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn getresgid(rgid: *mut u32, egid: *mut u32, sgid: *mut u32) -> c_int {
    unsafe {
        if !rgid.is_null() { *rgid = cur_gid(); }
        if !egid.is_null() { *egid = cur_gid(); }
        if !sgid.is_null() { *sgid = cur_gid(); }
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn getgroups(size: c_int, list: *mut u32) -> c_int {
    if list.is_null() || size == 0 {
        return 1;
    }
    if size < 1 {
        set_errno(libc::EINVAL);
        return -1;
    }
    unsafe { *list = cur_gid() };
    1
}

#[no_mangle]
pub unsafe extern "C" fn setgroups(_size: c_int, _list: *const u32) -> c_int {
    0
}

#[no_mangle]
pub unsafe extern "C" fn getgrouplist(
    _name: *const c_char,
    _base_gid: u32,
    groups: *mut u32,
    ngroups: *mut c_int,
) -> c_int {
    if ngroups.is_null() {
        return -1;
    }
    unsafe {
        if *ngroups < 1 {
            *ngroups = 1;
            return -1;
        }
        if !groups.is_null() {
            *groups = cur_gid();
        }
        *ngroups = 1;
    }
    1
}

#[no_mangle]
pub unsafe extern "C" fn setuid(v: u32) -> c_int {
    CUR_UID.store(v, Ordering::Relaxed);
    0
}

#[no_mangle]
pub unsafe extern "C" fn seteuid(v: u32) -> c_int {
    CUR_UID.store(v, Ordering::Relaxed);
    0
}

#[no_mangle]
pub unsafe extern "C" fn setgid(v: u32) -> c_int {
    CUR_GID.store(v, Ordering::Relaxed);
    0
}

#[no_mangle]
pub unsafe extern "C" fn setegid(v: u32) -> c_int {
    CUR_GID.store(v, Ordering::Relaxed);
    0
}

#[no_mangle]
pub unsafe extern "C" fn setreuid(ruid: u32, euid: u32) -> c_int {
    if euid != u32::MAX {
        CUR_UID.store(euid, Ordering::Relaxed);
    } else if ruid != u32::MAX {
        CUR_UID.store(ruid, Ordering::Relaxed);
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn setregid(rgid: u32, egid: u32) -> c_int {
    if egid != u32::MAX {
        CUR_GID.store(egid, Ordering::Relaxed);
    } else if rgid != u32::MAX {
        CUR_GID.store(rgid, Ordering::Relaxed);
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn setresuid(ruid: u32, euid: u32, _suid: u32) -> c_int {
    if euid != u32::MAX {
        CUR_UID.store(euid, Ordering::Relaxed);
    } else if ruid != u32::MAX {
        CUR_UID.store(ruid, Ordering::Relaxed);
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn setresgid(rgid: u32, egid: u32, _sgid: u32) -> c_int {
    if egid != u32::MAX {
        CUR_GID.store(egid, Ordering::Relaxed);
    } else if rgid != u32::MAX {
        CUR_GID.store(rgid, Ordering::Relaxed);
    }
    0
}

// Ownership changes under the rootfs would fail host-side (real uid
// owns the files); the guest-visible result is success, like
// fakechroot. Ownership OUTSIDE the rootfs (e.g. /sdcard) uses the
// real call so shared-storage semantics stay truthful.
#[no_mangle]
pub unsafe extern "C" fn chown(path: *const c_char, _uid: u32, _gid: u32) -> c_int {
    let Some(p) = cstr(path) else { return -1 };
    let g = guest_abs(&p, libc::AT_FDCWD);
    if is_passthrough(&g) {
        type R = unsafe extern "C" fn(*const c_char, u32, u32) -> c_int;
        let real = real_fn!("chown", R);
        if real.is_null() { return 0; }
        let h = translated(&p, libc::AT_FDCWD);
        return (*real)(h.as_ptr(), _uid, _gid);
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn lchown(path: *const c_char, uid: u32, gid: u32) -> c_int {
    chown(path, uid, gid)
}

#[no_mangle]
pub unsafe extern "C" fn fchownat(dirfd: c_int, path: *const c_char, uid: u32, gid: u32, flags: c_int) -> c_int {
    let _ = (dirfd, uid, gid, flags);
    let Some(p) = cstr(path) else { return -1 };
    let g = guest_abs(&p, dirfd);
    if is_passthrough(&g) {
        type R = unsafe extern "C" fn(c_int, *const c_char, u32, u32, c_int) -> c_int;
        let real = real_fn!("fchownat", R);
        if real.is_null() { return 0; }
        let h = translated(&p, dirfd);
        return (*real)(dirfd, h.as_ptr(), uid, gid, flags);
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn statfs(path: *const c_char, buf: *mut libc::statfs) -> c_int {
    let Some(p) = cstr(path) else { return -1 };
    let h = translated(&p, libc::AT_FDCWD);
    raw_ret(raw_syscall4(libc::SYS_statfs as i64, h.as_ptr() as usize, buf as usize, 0, 0))
}

#[no_mangle]
pub unsafe extern "C" fn statfs64(path: *const c_char, buf: *mut libc::statfs) -> c_int {
    statfs(path, buf)
}

#[no_mangle]
pub unsafe extern "C" fn fstatfs(fd: c_int, buf: *mut libc::statfs) -> c_int {
    raw_ret(raw_syscall4(libc::SYS_fstatfs as i64, fd as usize, buf as usize, 0, 0))
}

#[no_mangle]
pub unsafe extern "C" fn fstatfs64(fd: c_int, buf: *mut libc::statfs) -> c_int {
    fstatfs(fd, buf)
}

unsafe fn copy_statvfs(dst: *mut libc::statvfs, src: &libc::statfs) {
    (*dst).f_bsize = src.f_bsize as _;
    (*dst).f_frsize = src.f_frsize as _;
    (*dst).f_blocks = src.f_blocks as _;
    (*dst).f_bfree = src.f_bfree as _;
    (*dst).f_bavail = src.f_bavail as _;
    (*dst).f_files = src.f_files as _;
    (*dst).f_ffree = src.f_ffree as _;
    (*dst).f_favail = src.f_ffree as _;
    (*dst).f_fsid = 0;
    (*dst).f_flag = 0;
    (*dst).f_namemax = src.f_namelen as _;
}

#[no_mangle]
pub unsafe extern "C" fn statvfs(path: *const c_char, buf: *mut libc::statvfs) -> c_int {
    let mut st: libc::statfs = core::mem::zeroed();
    let r = statfs(path, &mut st);
    if r == 0 {
        copy_statvfs(buf, &st);
    }
    r
}

#[no_mangle]
pub unsafe extern "C" fn statvfs64(path: *const c_char, buf: *mut libc::statvfs) -> c_int {
    statvfs(path, buf)
}

#[no_mangle]
pub unsafe extern "C" fn fstatvfs(fd: c_int, buf: *mut libc::statvfs) -> c_int {
    let mut st: libc::statfs = core::mem::zeroed();
    let r = fstatfs(fd, &mut st);
    if r == 0 {
        copy_statvfs(buf, &st);
    }
    r
}

#[no_mangle]
pub unsafe extern "C" fn fstatvfs64(fd: c_int, buf: *mut libc::statvfs) -> c_int {
    fstatvfs(fd, buf)
}

// ---------------------------------------------------------------------------
// passwd lookup against the GUEST /etc/passwd (translated, raw reads).
// ---------------------------------------------------------------------------

#[repr(C)]
struct Passwd {
    pw_name: *const c_char,
    pw_passwd: *const c_char,
    pw_uid: u32,
    pw_gid: u32,
    pw_gecos: *const c_char,
    pw_dir: *const c_char,
    pw_shell: *const c_char,
}

struct PwEntry {
    name: String,
    passwd: String,
    uid: u32,
    gid: u32,
    gecos: String,
    dir: String,
    shell: String,
}

fn root_entry() -> PwEntry {
    PwEntry {
        name: env_get("USER").filter(|s| !s.is_empty()).unwrap_or_else(|| "root".to_string()),
        passwd: "x".to_string(),
        uid: 0,
        gid: 0,
        gecos: "root".to_string(),
        dir: "/root".to_string(),
        shell: guest_shell().to_string(),
    }
}

fn read_guest_passwd() -> Vec<PwEntry> {
    let host = resolve_final_host(&to_host("/etc/passwd"));
    let fd = raw_openat(&host, libc::O_RDONLY | libc::O_CLOEXEC);
    if fd < 0 {
        return Vec::new();
    }
    let mut data: Vec<u8> = Vec::new();
    loop {
        let mut buf = [0u8; 4096];
        let n = unsafe { raw_syscall4(libc::SYS_read as i64, fd as usize, buf.as_mut_ptr() as usize, buf.len(), 0) };
        if n <= 0 {
            break;
        }
        data.extend_from_slice(&buf[..n as usize]);
    }
    unsafe { libc::close(fd) };
    let text = String::from_utf8_lossy(&data).into_owned();
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.splitn(7, ':').collect();
        if f.len() < 7 {
            continue;
        }
        let (Ok(uid), Ok(gid)) = (f[2].parse::<u32>(), f[3].parse::<u32>()) else {
            continue;
        };
        out.push(PwEntry {
            name: f[0].to_string(),
            passwd: f[1].to_string(),
            uid,
            gid,
            gecos: f[4].to_string(),
            dir: f[5].to_string(),
            shell: f[6].to_string(),
        });
    }
    out
}

fn find_pw_by_uid(uid: u32) -> Option<PwEntry> {
    if uid == 0 {
        if let Some(e) = read_guest_passwd().into_iter().find(|e| e.uid == 0) {
            return Some(e);
        }
        return Some(root_entry());
    }
    read_guest_passwd().into_iter().find(|e| e.uid == uid)
}

fn find_pw_by_name(name: &str) -> Option<PwEntry> {
    if let Some(e) = read_guest_passwd().into_iter().find(|e| e.name == name) {
        return Some(e);
    }
    let guest_user = env_get("USER").unwrap_or_default();
    if name == "root" || name == guest_user {
        return Some(root_entry());
    }
    None
}

static mut PW_STRUCT: Passwd = Passwd {
    pw_name: core::ptr::null(),
    pw_passwd: core::ptr::null(),
    pw_uid: 0,
    pw_gid: 0,
    pw_gecos: core::ptr::null(),
    pw_dir: core::ptr::null(),
    pw_shell: core::ptr::null(),
};
static mut PW_STORAGE: [u8; 4096] = [0; 4096];

fn fill_static_pw(e: &PwEntry) -> *mut Passwd {
    unsafe {
        let mut off = 0usize;
        let mut put = |s: &str, storage: &mut [u8; 4096], off: &mut usize| -> *const c_char {
            let bytes = s.as_bytes();
            let start = *off;
            if start + bytes.len() + 1 > storage.len() {
                // Truncated (empty) field instead of panicking.
                storage[start] = 0;
                return storage.as_ptr().add(start) as *const c_char;
            }
            storage[start..start + bytes.len()].copy_from_slice(bytes);
            storage[start + bytes.len()] = 0;
            *off += bytes.len() + 1;
            storage.as_ptr().add(start) as *const c_char
        };
        PW_STRUCT.pw_name = put(&e.name, &mut PW_STORAGE, &mut off);
        PW_STRUCT.pw_passwd = put(&e.passwd, &mut PW_STORAGE, &mut off);
        PW_STRUCT.pw_uid = e.uid;
        PW_STRUCT.pw_gid = e.gid;
        PW_STRUCT.pw_gecos = put(&e.gecos, &mut PW_STORAGE, &mut off);
        PW_STRUCT.pw_dir = put(&e.dir, &mut PW_STORAGE, &mut off);
        PW_STRUCT.pw_shell = put(&e.shell, &mut PW_STORAGE, &mut off);
        &raw mut PW_STRUCT
    }
}

fn pack_pw_r(e: &PwEntry, pwd: *mut Passwd, buf: *mut c_char, buflen: usize, result: *mut *mut Passwd) -> c_int {
    let need = e.name.len() + e.passwd.len() + e.gecos.len() + e.dir.len() + e.shell.len() + 5;
    if need > buflen {
        set_errno(libc::ERANGE);
        return libc::ERANGE;
    }
    unsafe {
        let mut off = 0usize;
        let mut put = |s: &str, off: &mut usize| -> *const c_char {
            let bytes = s.as_bytes();
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf.add(*off) as *mut u8, bytes.len());
            *buf.add(*off + bytes.len()) = 0;
            let p = buf.add(*off) as *const c_char;
            *off += bytes.len() + 1;
            p
        };
        (*pwd).pw_name = put(&e.name, &mut off);
        (*pwd).pw_passwd = put(&e.passwd, &mut off);
        (*pwd).pw_uid = e.uid;
        (*pwd).pw_gid = e.gid;
        (*pwd).pw_gecos = put(&e.gecos, &mut off);
        (*pwd).pw_dir = put(&e.dir, &mut off);
        (*pwd).pw_shell = put(&e.shell, &mut off);
        if !result.is_null() {
            *result = pwd;
        }
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn getpwuid(uid: u32) -> *mut c_void {
    match find_pw_by_uid(uid) {
        Some(e) => fill_static_pw(&e) as *mut c_void,
        None => core::ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn getpwnam(name: *const c_char) -> *mut c_void {
    let Some(n) = cstr(name) else { return core::ptr::null_mut() };
    match find_pw_by_name(&n) {
        Some(e) => fill_static_pw(&e) as *mut c_void,
        None => core::ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn getpwuid_r(
    uid: u32,
    pwd: *mut Passwd,
    buf: *mut c_char,
    buflen: usize,
    result: *mut *mut Passwd,
) -> c_int {
    if pwd.is_null() || buf.is_null() {
        return libc::EINVAL;
    }
    match find_pw_by_uid(uid) {
        Some(e) => pack_pw_r(&e, pwd, buf, buflen, result),
        None => {
            if !result.is_null() {
                unsafe { *result = core::ptr::null_mut() };
            }
            0
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn getpwnam_r(
    name: *const c_char,
    pwd: *mut Passwd,
    buf: *mut c_char,
    buflen: usize,
    result: *mut *mut Passwd,
) -> c_int {
    if pwd.is_null() || buf.is_null() {
        return libc::EINVAL;
    }
    let Some(n) = cstr(name) else { return libc::EINVAL };
    match find_pw_by_name(&n) {
        Some(e) => pack_pw_r(&e, pwd, buf, buflen, result),
        None => {
            if !result.is_null() {
                unsafe { *result = core::ptr::null_mut() };
            }
            0
        }
    }
}
