//! Native loader: a minimal custom dynamic linker for glibc guests.
//!
//! Replaces kernel `execve(interpreter)` with an in-process
//! bootstrap: parse ELFs (goblin), map PT_LOAD segments at a random
//! bias, resolve DT_NEEDED breadth-first, relocate everything
//! (RELATIVE/GLOB_DAT/JUMP_SLOT/COPY/I​RELATIVE/TLS), allocate static
//! TLS + TCB (variant I), provide the `_dl_*` symbol surface glibc's
//! libc expects from rtld, run init arrays, build the initial stack
//! (argc/argv/envp/auxv), and jump to the guest `_start`.
//!
//! The LD_PRELOAD shim is mapped as a regular preload object so
//! path confinement semantics are unchanged. Musl guests do not use
//! this path (musl's ld.so + interp-exec already works and musl
//! sets up its own TLS); the caller routes musl to interp-exec.
//!
//! Any failure before the jump is returned as Err — the supervisor
//! then retries the guest via the interp-exec path, so a loader
//! bug degrades to the proven path instead of a broken guest.

use anyhow::{Context, Result};
use std::ffi::CString;
use goblin::elf::program_header::{PT_LOAD, PT_TLS};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

pub struct NativeRequest {
    pub rootfs: PathBuf,
    /// Guest-absolute program path (resolved).
    pub guest_prog: String,
    /// Original user argv (argv[0] as typed).
    pub argv: Vec<String>,
    /// Full guest environment (curated by engine_loader).
    pub env: Vec<(String, String)>,
    pub shim: Option<PathBuf>,
    pub guest_uid: u32,
    pub guest_gid: u32,
    pub guest_cwd: String,
}

// --- relocation type numbers -------------------------------------------------
#[cfg(target_arch = "aarch64")]
mod rt {
    pub const RELATIVE: u32 = 1027;
    pub const GLOB_DAT: u32 = 1025;
    pub const JUMP_SLOT: u32 = 1026;
    pub const COPY: u32 = 1024;
    pub const ABS64: u32 = 257;
    pub const IRELATIVE: u32 = 1032;
    pub const TLS_DTPMOD64: u32 = 1038;
    pub const TLS_DTPOFF64: u32 = 1039;
    pub const TLS_TPREL64: u32 = 1030;
    pub const TLS_DESC: u32 = 1031;
    pub const NR_GETPID: i64 = 172;
}
#[cfg(target_arch = "x86_64")]
mod rt {
    pub const RELATIVE: u32 = 8;
    pub const GLOB_DAT: u32 = 6;
    pub const JUMP_SLOT: u32 = 7;
    pub const COPY: u32 = 5;
    pub const ABS64: u32 = 1;
    pub const IRELATIVE: u32 = 37;
    pub const TLS_DTPMOD64: u32 = 16;
    pub const TLS_DTPOFF64: u32 = 17;
    pub const TLS_TPREL64: u32 = 18;
    pub const TLS_DESC: u32 = 38;
    pub const NR_GETPID: i64 = 39;
}
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
mod rt {
    pub const RELATIVE: u32 = 1027;
    pub const GLOB_DAT: u32 = 1025;
    pub const JUMP_SLOT: u32 = 1026;
    pub const COPY: u32 = 1024;
    pub const ABS64: u32 = 257;
    pub const IRELATIVE: u32 = 1032;
    pub const TLS_DTPMOD64: u32 = 1038;
    pub const TLS_DTPOFF64: u32 = 1039;
    pub const TLS_TPREL64: u32 = 1030;
    pub const TLS_DESC: u32 = 1031;
    pub const NR_GETPID: i64 = 172;
}

const PAGE: usize = 4096;
fn page_down(x: usize) -> usize {
    x & !(PAGE - 1)
}
fn page_up(x: usize) -> usize {
    (x + PAGE - 1) & !(PAGE - 1)
}

struct TlsInfo {
    vaddr: usize,
    filesz: usize,
    memsz: usize,
    align: usize,
}

struct Obj {
    host_path: PathBuf,
    guest_path: String,
    soname: Option<String>,
    bytes: Vec<u8>,
    bias: usize,
    entry: u64,
    tls: Option<TlsInfo>,
    tls_index: usize, // 0 = none, else dtv index (1-based)
    tls_block: usize, // runtime addr of this module's static TLS block
    is_interp: bool,
    is_main: bool,
}

impl Obj {
    fn parse(&self) -> Result<goblin::elf::Elf<'_>> {
        goblin::elf::Elf::parse(&self.bytes)
            .with_context(|| format!("parsing {}", self.host_path.display()))
    }
    fn needed(&self) -> Result<Vec<String>> {
        let elf = self.parse()?;
        Ok(elf.libraries.iter().map(|s| s.to_string()).collect())
    }
    fn soname_of(&self) -> Option<String> {
        self.parse().ok().and_then(|e| e.soname.map(|s| s.to_string()))
    }
    fn dyns(&self) -> Result<Vec<(u64, u64)>> {
        let elf = self.parse()?;
        match &elf.dynamic {
            Some(d) => Ok(d.dyns.iter().map(|d| (d.d_tag, d.d_val)).collect()),
            None => Ok(Vec::new()),
        }
    }
    fn dyn_val(&self, tag: u64) -> Option<u64> {
        self.dyns().ok()?.into_iter().find(|(t, _)| *t == tag).map(|(_, v)| v)
    }
}

fn read_file(p: &Path) -> Result<Vec<u8>> {
    std::fs::read(p).with_context(|| format!("reading {}", p.display()))
}

/// Find a needed library inside the rootfs. Search order: the
/// needing object's RUNPATH/RPATH (guest-absolute entries), then
/// the standard guest lib dirs. Returns (guest_abs, host_path).
fn find_lib(
    rootfs: &Path,
    name: &str,
    runpaths: &[String],
) -> Option<(String, PathBuf)> {
    if name.contains('/') {
        let guest = if name.starts_with('/') {
            name.to_string()
        } else {
            format!("/{name}")
        };
        let host = crate::elfload::resolve_in_rootfs(rootfs, &guest);
        if host.exists() {
            return Some((guest, host));
        }
        return None;
    }
    let mut dirs: Vec<String> = Vec::new();
    for rp in runpaths {
        if rp.starts_with('/') {
            dirs.push(rp.trim_end_matches('/').to_string());
        }
    }
    for d in crate::elfload::guest_lib_dirs() {
        dirs.push(d.trim_end_matches('/').to_string());
    }
    for d in dirs {
        let guest = format!("{d}/{name}");
        let host = crate::elfload::resolve_in_rootfs(rootfs, &guest);
        if host.exists() {
            return Some((guest, host));
        }
    }
    None
}

fn map_object(obj: &mut Obj) -> Result<()> {
    let (is_dyn, phdrs, entry_val): (bool, Vec<goblin::elf::program_header::ProgramHeader>, u64) = {
        let elf = obj.parse()?;
        (
            elf.header.e_type == goblin::elf::header::ET_DYN,
            elf.program_headers.iter().cloned().collect(),
            elf.entry,
        )
    };
    let mut min_v = usize::MAX;
    let mut max_v = 0usize;
    for ph in phdrs.iter().filter(|p| p.p_type == PT_LOAD) {
        min_v = min_v.min(ph.p_vaddr as usize);
        max_v = max_v.max((ph.p_vaddr + ph.p_memsz) as usize);
    }
    if min_v == usize::MAX {
        anyhow::bail!("{}: no PT_LOAD segments", obj.host_path.display());
    }
    let lo = page_down(min_v);
    let span = page_up(max_v - lo);
    let (map_addr, bias) = if is_dyn {
        let addr = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                span,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if addr == libc::MAP_FAILED {
            anyhow::bail!(
                "mmap reserve for {} failed: {}",
                obj.host_path.display(),
                std::io::Error::last_os_error()
            );
        }
        let bias = (addr as usize).wrapping_sub(lo);
        (addr as usize, bias)
    } else {
        // ET_EXEC: fixed addresses, fail rather than clobber mappings.
        let addr = unsafe {
            libc::mmap(
                lo as *mut libc::c_void,
                span,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | 0x100000 /* MAP_FIXED_NOREPLACE */,
                -1,
                0,
            )
        };
        if addr == libc::MAP_FAILED {
            anyhow::bail!(
                "mmap fixed reserve for {} at {lo:#x} failed: {}",
                obj.host_path.display(),
                std::io::Error::last_os_error()
            );
        }
        (addr as usize, 0usize)
    };
    let _ = map_addr;
    obj.bias = bias;
    for ph in phdrs.iter().filter(|p| p.p_type == PT_LOAD) {
        let seg_addr = page_down(bias.wrapping_add(ph.p_vaddr as usize));
        let seg_len = page_up(ph.p_memsz as usize + (ph.p_vaddr as usize - page_down(ph.p_vaddr as usize)));
        let mut prot = 0i32;
        if ph.p_flags & 4 != 0 {
            prot |= libc::PROT_READ;
        }
        if ph.p_flags & 2 != 0 {
            prot |= libc::PROT_WRITE;
        }
        if ph.p_flags & 1 != 0 {
            prot |= libc::PROT_EXEC;
        }
        // Map writable first (final prot applied via mprotect after
        // copying file bytes - copying into PROT_EXEC pages faults).
        let r = unsafe {
            libc::mmap(
                seg_addr as *mut libc::c_void,
                seg_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                -1,
                0,
            )
        };
        if r == libc::MAP_FAILED {
            anyhow::bail!("mmap segment {} failed: {}", obj.host_path.display(), std::io::Error::last_os_error());
        }
        let dst = bias.wrapping_add(ph.p_vaddr as usize);
        let src_off = ph.p_offset as usize;
        let copy_len = ph.p_filesz as usize;
        if copy_len > 0 {
            if src_off + copy_len > obj.bytes.len() {
                anyhow::bail!("{}: PT_LOAD file range out of bounds", obj.host_path.display());
            }
            unsafe {
                core::ptr::copy_nonoverlapping(
                    obj.bytes[src_off..].as_ptr(),
                    dst as *mut u8,
                    copy_len,
                )
            };
        }
        unsafe {
            libc::mprotect(seg_addr as *mut libc::c_void, seg_len, prot);
        }
        if ph.p_type == PT_TLS {
            obj.tls = Some(TlsInfo {
                vaddr: ph.p_vaddr as usize,
                filesz: ph.p_filesz as usize,
                memsz: ph.p_memsz as usize,
                align: (ph.p_align as usize).max(1),
            });
        }
    }
    obj.entry = entry_val;
    Ok(())
}

// ---------------------------------------------------------------------------
// _dl_* provider surface (symbols glibc's libc expects from rtld)
// ---------------------------------------------------------------------------

static mut DL_PLATFORM: *const std::ffi::c_char = b"aarch64\0".as_ptr() as *const std::ffi::c_char;
static mut DL_PAGESIZE: usize = 4096;
static mut TLS_GENERATION: usize = 1;
#[repr(C)]
struct RDebug {
    r_version: i32,
    _pad: i32,
    r_map: *mut std::ffi::c_void,
    r_brk: usize,
    r_state: i32,
    _pad2: i32,
    r_ldbase: usize,
}
static mut DL_DEBUG: RDebug = RDebug {
    r_version: 1,
    _pad: 0,
    r_map: core::ptr::null_mut(),
    r_brk: 0,
    r_state: 0,
    _pad2: 0,
    r_ldbase: 0,
};
pub static mut EXPORT_DL_ARGV: *mut *mut std::ffi::c_char = core::ptr::null_mut();
pub static mut EXPORT_DL_ARGC: i32 = 0;
pub static mut EXPORT_DL_STACK_END: *mut std::ffi::c_void = core::ptr::null_mut();
pub static mut EXPORT_DL_PLATFORM: *const std::ffi::c_char = b"aarch64\0".as_ptr() as *const std::ffi::c_char;
pub static mut EXPORT_DL_PAGESIZE: usize = 4096;
pub static mut EXPORT_TLS_GENERATION: usize = 1;
pub static mut EXPORT_DL_DEBUG: RDebug = RDebug {
    r_version: 1,
    _pad: 0,
    r_map: core::ptr::null_mut(),
    r_brk: 0,
    r_state: 0,
    _pad2: 0,
    r_ldbase: 0,
};
pub static mut EXPORT_LIBC_STACK_END: *mut std::ffi::c_void = core::ptr::null_mut();

// glibc 2.34+ reads _rtld_global._dl_ns[0]._ns_loaded in
// __libc_start_main to call _dl_init(). We are the rtld, so hand libc
// a zeroed structure whose first word points at our fake main link_map;
// l_info[] then reads as NULL and the already-run init arrays are skipped.
#[repr(C, align(16))]
pub struct FakeRtldGlobal([usize; 512]);
pub static mut FAKE_RTLD_GLOBAL: FakeRtldGlobal = FakeRtldGlobal([0; 512]);
pub static mut FAKE_RTLD_GLOBAL_RO: FakeRtldGlobal = FakeRtldGlobal([0; 512]);

// Final trampoline.  It runs after the TLS remap (and, on x86_64, after
// switching FS) so no Rust/stdio code executes with the guest thread
// pointer.  Args are the C ABI order: funcs, len, entry, stack, fini, tp.
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".global rustoot_run_guest",
    ".type rustoot_run_guest, %function",
    "rustoot_run_guest:",
    "sub sp, sp, #64",
    "str x3, [sp, #0]",
    "str x4, [sp, #8]",
    "str x2, [sp, #16]",
    "str x19, [sp, #24]",
    "str x20, [sp, #32]",
    "str x5, [sp, #40]",
    "mov x22, x3",
    "mov x23, x4",
    "mov x21, x2",
    "mov x19, x0",
    "mov x20, x1",
    "ldr x5, [sp, #40]",
    "msr tpidr_el0, x5",
    "1:",
    "cbz x20, 2f",
    "ldr x24, [x19], #8",
    "str x19, [sp, #24]",
    "sub x20, x20, #1",
    "str x20, [sp, #32]",
    "ldr x0, [x22]",
    "add x1, x22, #8",
    "add x2, x1, x0, lsl #3",
    "add x2, x2, #8",
    "blr x24",
    "b 1b",
    "2:",
    "ldr x22, [sp, #0]",
    "ldr x23, [sp, #8]",
    "ldr x21, [sp, #16]",
    "add sp, sp, #64",
    "mov sp, x22",
    "mov x0, x23",
    "mov x30, #0",
    "br x21",
);

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".global rustoot_run_guest",
    ".type rustoot_run_guest, @function",
    "rustoot_run_guest:",
    "sub rsp, 40",
    "mov [rsp+0], rcx",
    "mov [rsp+8], r8",
    "mov [rsp+16], rdx",
    "mov [rsp+24], rdi",
    "mov [rsp+32], rsi",
    "mov r10, r9",
    "test r10, r10",
    "jz 3f",
    "mov rax, 158",
    "mov rdi, 0x1002",
    "mov rsi, r10",
    "syscall",
    "3:",
    "1:",
    "cmp qword ptr [rsp+32], 0",
    "je 2f",
    "mov rax, [rsp+24]",
    "mov rax, [rax]",
    "add qword ptr [rsp+24], 8",
    "dec qword ptr [rsp+32]",
    "call rax",
    "jmp 1b",
    "2:",
    "mov rcx, [rsp+0]",
    "mov r8, [rsp+8]",
    "mov rax, [rsp+16]",
    "add rsp, 40",
    "mov rsp, rcx",
    "mov rdx, r8",
    "xor rbp, rbp",
    "jmp rax",
);

#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
extern "C" {
    fn rustoot_run_guest(
        funcs: *const usize,
        len: usize,
        entry: usize,
        stack: usize,
        fini: usize,
        tp: usize,
    ) -> !;
}

#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
unsafe fn rustoot_run_guest(
    _funcs: *const usize,
    _len: usize,
    _entry: usize,
    _stack: usize,
    _fini: usize,
    _tp: usize,
) -> ! {
    unreachable!()
}

pub unsafe extern "C" fn stub_relocate_object(_obj: *mut std::ffi::c_void) -> u32 {
    0 // already relocated by our loader
}
pub unsafe extern "C" fn stub_fixup(_map: *mut std::ffi::c_void, _reloc: usize) -> usize {
    0
}
pub unsafe extern "C" fn stub_tlsdesc_return(arg: *const std::ffi::c_void) -> *const std::ffi::c_void {
    arg
}
pub unsafe extern "C" fn stub_tlsdesc_undefweak(_arg: *const std::ffi::c_void) -> *const std::ffi::c_void {
    core::ptr::null()
}
pub unsafe extern "C" fn stub_tlsdesc_dynamic(_desc: *const std::ffi::c_void) -> *const std::ffi::c_void {
    core::ptr::null()
}
pub unsafe extern "C" fn stub_non_dynamic_init(_ptr: *mut std::ffi::c_void) {}
pub unsafe extern "C" fn stub_debug_state() {}
pub unsafe extern "C" fn stub_find_dso_for_object(addr: *const std::ffi::c_void) -> *mut std::ffi::c_void {
    unsafe {
        let table = &*TLS_OBJECTS;
        for (lo, hi, link_map) in table.iter() {
            if (addr as usize) >= *lo && (addr as usize) < *hi {
                return *link_map as *mut std::ffi::c_void;
            }
        }
        core::ptr::null_mut()
    }
}

// Globals populated by enter() before relocations.
static mut TLS_OBJECTS: Vec<(usize, usize, usize)> = Vec::new(); // (lo, hi, link_map)
static mut TLS_TOTAL_SIZE: usize = 0;
static mut TLS_TCB_SIZE: usize = 2048;
static mut TLS_DTV: usize = 0;
static mut TLS_TEMPLATES: Vec<(isize, usize, usize)> = Vec::new(); // (off_from_tp, filesz, src_addr)
static mut ORIGIN_DIR: Option<String> = None;
static mut FINI_FUNCS: Vec<usize> = Vec::new();

fn tls_copy_templates(dst_tp: usize) {
    unsafe {
        for (off, filesz, src) in TLS_TEMPLATES.iter() {
            let dst = (dst_tp as isize + *off) as usize;
            if *filesz > 0 && *src != 0 {
                core::ptr::copy_nonoverlapping(*src as *const u8, dst as *mut u8, *filesz);
            }
        }
    }
}

pub unsafe extern "C" fn stub_allocate_tls_storage() -> *mut std::ffi::c_void {
    unsafe {
        let (total, tp_off) = if cfg!(target_arch = "aarch64") {
            (TLS_TOTAL_SIZE, 0usize)
        } else {
            (TLS_TOTAL_SIZE + TLS_TCB_SIZE, TLS_TOTAL_SIZE)
        };
        let region = libc::mmap(
            core::ptr::null_mut(),
            total,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if region == libc::MAP_FAILED {
            return core::ptr::null_mut();
        }
        let tp = (region as usize) + tp_off;
        tls_copy_templates(tp);
        if cfg!(target_arch = "aarch64") {
            *(tp as *mut usize) = TLS_DTV;
        } else {
            *(tp as *mut usize) = tp;
            *((tp + 8) as *mut usize) = TLS_DTV;
            *((tp + 16) as *mut usize) = tp;
        }
        tp as *mut std::ffi::c_void
    }
}

pub unsafe extern "C" fn stub_allocate_tls(tcb: *mut std::ffi::c_void) -> *mut std::ffi::c_void {
    unsafe {
        let tp = tcb as usize;
        tls_copy_templates(tp);
        if cfg!(target_arch = "aarch64") {
            *(tp as *mut usize) = TLS_DTV;
        } else {
            *(tp as *mut usize) = tp;
            *((tp + 8) as *mut usize) = TLS_DTV;
            *((tp + 16) as *mut usize) = tp;
        }
        tcb
    }
}

pub unsafe extern "C" fn stub_determine_tlsoffset() -> usize {
    unsafe { TLS_TOTAL_SIZE }
}

#[repr(C)]
struct DlPhdrInfo {
    addr: usize,
    name: *const std::ffi::c_char,
    phdr: *const std::ffi::c_void,
    phnum: u16,
}

pub unsafe extern "C" fn stub_iterate_phdr(
    cb: unsafe extern "C" fn(*mut DlPhdrInfo, *mut std::ffi::c_void) -> i32,
    data: *mut std::ffi::c_void,
) -> i32 {
    unsafe {
        // Object table: (bias, name_ptr, phdr_addr, phnum) in TLS_OBJECTS2.
        for (bias, name, phdr, phnum) in TLS_PHDRS.iter() {
            let mut info = DlPhdrInfo {
                addr: *bias,
                name: *name,
                phdr: *phdr as *const std::ffi::c_void,
                phnum: *phnum,
            };
            let r = cb(&mut info, data);
            if r != 0 {
                return r;
            }
        }
        0
    }
}

static mut TLS_PHDRS: Vec<(usize, *const std::ffi::c_char, usize, u16)> = Vec::new();

pub unsafe extern "C" fn stub_get_origin(result: *mut std::ffi::c_char, len: usize) -> i32 {
    unsafe {
        let origin = ORIGIN_DIR.as_deref().unwrap_or("");
        let bytes = origin.as_bytes();
        let cap = if len == 0 { 0 } else { len - 1 };
        let n = bytes.len().min(cap);
        if !result.is_null() && len > 0 {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), result as *mut u8, n);
            *result.add(n) = 0;
        }
        bytes.len() as i32
    }
}

pub unsafe extern "C" fn stub_dl_fini() {
    unsafe {
        for &f in FINI_FUNCS.iter().rev() {
            if f != 0 {
                let fun: unsafe extern "C" fn() = core::mem::transmute(f);
                fun();
            }
        }
    }
}

fn provider_symbols() -> HashMap<String, usize> {
    let mut m: HashMap<String, usize> = HashMap::new();
    let mut add = |name: &str, addr: usize| {
        m.insert(name.to_string(), addr);
    };
    add("_dl_relocate_object", stub_relocate_object as *const () as usize);
    add("_dl_fixup", stub_fixup as *const () as usize);
    add("_dl_tlsdesc_return", stub_tlsdesc_return as *const () as usize);
    add("_dl_tlsdesc_undefweak", stub_tlsdesc_undefweak as *const () as usize);
    add("_dl_tlsdesc_dynamic", stub_tlsdesc_dynamic as *const () as usize);
    add("_dl_non_dynamic_init", stub_non_dynamic_init as *const () as usize);
    add("_dl_debug_state", stub_debug_state as *const () as usize);
    add("_dl_find_dso_for_object", stub_find_dso_for_object as *const () as usize);
    add("_dl_allocate_tls_storage", stub_allocate_tls_storage as *const () as usize);
    add("_dl_allocate_tls", stub_allocate_tls as *const () as usize);
    add("_dl_determine_tlsoffset", stub_determine_tlsoffset as *const () as usize);
    add("_dl_iterate_phdr", stub_iterate_phdr as *const () as usize);
    add("_dl_get_origin", stub_get_origin as *const () as usize);
    add("_dl_fini", stub_dl_fini as *const () as usize);
    // Variables glibc's libc reads from rtld (addresses supplied
    // directly; no ELF exports needed from the loader binary).
    add("_dl_argv", core::ptr::addr_of!(EXPORT_DL_ARGV) as usize);
    add("_dl_argc", core::ptr::addr_of!(EXPORT_DL_ARGC) as usize);
    add("_dl_stack_end", core::ptr::addr_of!(EXPORT_DL_STACK_END) as usize);
    add("__libc_stack_end", core::ptr::addr_of!(EXPORT_LIBC_STACK_END) as usize);
    add("_dl_platform", core::ptr::addr_of!(EXPORT_DL_PLATFORM) as usize);
    add("_dl_pagesize", core::ptr::addr_of!(EXPORT_DL_PAGESIZE) as usize);
    add("_dl_tls_generation", core::ptr::addr_of!(EXPORT_TLS_GENERATION) as usize);
    add("_dl_debug", core::ptr::addr_of!(EXPORT_DL_DEBUG) as usize);
    add("_rtld_global", core::ptr::addr_of!(FAKE_RTLD_GLOBAL) as usize);
    add("_rtld_global_ro", core::ptr::addr_of!(FAKE_RTLD_GLOBAL_RO) as usize);
    m
}

// ---------------------------------------------------------------------------
// loader core
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Resolved {
    addr: usize,   // bias + st_value (non-TLS only)
    st_value: usize, // raw st_value from symbol table
    size: u64,
    obj_idx: usize,
    is_ifunc: bool,
}

fn align_up(x: usize, a: usize) -> usize {
    if a <= 1 {
        x
    } else {
        (x + a - 1) & !(a - 1)
    }
}

/// Apply a DT_RELR (packed relative relocation) table. glibc links its
/// shared objects with RELR now, so skipping it leaves relative
/// pointers in .data.rel.ro/.init_array as raw link-time vaddrs.
fn apply_relr(bias: usize, table: usize, size: usize, ent: usize) {
    if ent != core::mem::size_of::<usize>() {
        return;
    }
    let word = core::mem::size_of::<usize>();
    let mut off = 0usize;
    let mut where_: usize = 0;
    while off + ent <= size {
        let entry = unsafe { *((table + off) as *const usize) };
        if entry & 1 == 0 {
            where_ = entry;
            let p = bias.wrapping_add(where_) as *mut usize;
            unsafe { *p = (*p).wrapping_add(bias) };
        } else {
            let mut bits = entry >> 1;
            let mut i = 0usize;
            while bits != 0 {
                if bits & 1 != 0 {
                    let p = bias
                        .wrapping_add(where_)
                        .wrapping_add((i + 1) * word) as *mut usize;
                    unsafe { *p = (*p).wrapping_add(bias) };
                }
                bits >>= 1;
                i += 1;
            }
            where_ = where_.wrapping_add(63 * word);
        }
        off += ent;
    }
}

/// DT_INIT_ARRAY entries may already be absolute (RELA/RELR applied by
/// the loop above, e.g. rust-lld emits R_*_RELATIVE per slot) or still
/// hold a link-time vaddr. Adding the bias unconditionally turns the
/// former into a wild pointer.
fn init_array_entry(bias: usize, raw: usize) -> usize {
    if bias != 0 && raw >= bias {
        raw
    } else {
        bias.wrapping_add(raw)
    }
}

/// Custom-linker entry. Runs in the forked guest child (before any
/// guest code executes). On success this diverges into the guest
/// `_start`. On pre-jump errors returns Err(String) and the caller
/// (supervisor) falls back to interp-exec.
pub fn enter(req: &NativeRequest) -> std::result::Result<(), String> {
    enter_inner(req).map_err(|e| format!("{e:#}"))
}

fn enter_inner(req: &NativeRequest) -> Result<()> {
    if std::env::var_os("RUSTOOT_NATIVE_DEBUG").is_some() { eprintln!("[native] enter start"); }
    // ---- discovery: BFS over DT_NEEDED ---------------------------------
    let rootfs = req.rootfs.clone();
    let mut objects: Vec<Obj> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let main_host = crate::elfload::resolve_in_rootfs(&rootfs, &req.guest_prog);
    if !main_host.exists() {
        anyhow::bail!("native loader: guest program {} not found in rootfs", req.guest_prog);
    }
    let main_bytes = read_file(&main_host)?;
    let main_elf = goblin::elf::Elf::parse(&main_bytes)
        .with_context(|| "native loader: parsing main ELF")?;
    if main_elf.header.e_type == goblin::elf::header::ET_REL {
        anyhow::bail!("native loader: relocatable object is not executable");
    }
    let interp_guest: Option<String> = main_elf.interpreter.map(|s| s.to_string());
    let is_main_dyn = interp_guest.is_some();
    if !is_main_dyn {
        anyhow::bail!("native loader: static guest (use interp-exec path)");
    }

    let push_obj = |host_path: PathBuf, guest_path: String, is_interp: bool, is_main: bool, bytes: Vec<u8>, objects: &mut Vec<Obj>, seen: &mut HashSet<String>| -> bool {
        let key = host_path.display().to_string();
        if !seen.insert(key) {
            return false;
        }
        objects.push(Obj {
            host_path,
            guest_path,
            soname: None,
            bytes,
            bias: 0,
            entry: 0,
            tls: None,
            tls_index: 0,
            tls_block: 0,
            is_interp,
            is_main,
        });
        true
    };

    push_obj(main_host.clone(), req.guest_prog.clone(), false, true, main_bytes.clone(), &mut objects, &mut seen);
    // Shim first after main in scope order (preload semantics).
    if std::env::var_os("RUSTOOT_NATIVE_NO_SHIM").is_none() {
        if let Some(shim_path) = &req.shim {
            if let Ok(bytes) = read_file(shim_path) {
                push_obj(shim_path.clone(), shim_path.display().to_string(), false, false, bytes, &mut objects, &mut seen);
            }
        }
    }
    let interp_host_opt: Option<PathBuf> = interp_guest.as_ref().map(|g| {
        crate::elfload::resolve_in_rootfs(&rootfs, g)
    });
    if let (Some(ig), Some(ih)) = (&interp_guest, &interp_host_opt) {
        if ih.exists() {
            let b = read_file(ih)?;
            push_obj(ih.clone(), ig.clone(), true, false, b, &mut objects, &mut seen);
        }
    }

    // BFS dependencies (main, shim, interp in order).
    let mut qi = 0usize;
    while qi < objects.len() {
        let (needed, runpaths) = {
            let o = &objects[qi];
            let elf = o.parse()?;
            (
                elf.libraries.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                {
                    let mut rp: Vec<String> = Vec::new();
                    for v in [&elf.runpaths, &elf.rpaths] {
                        for s in v.iter() {
                            for part in s.split(':') {
                                if !part.is_empty() {
                                    rp.push(part.to_string());
                                }
                            }
                        }
                    }
                    rp
                },
            )
        };
        for name in needed {
            if name == "libc.so" {
                // Shim's Bionic dep: satisfied by the guest libc object.
                continue;
            }
            // Already loaded? (by soname or path)
            let already = objects.iter().any(|o| {
                o.soname_of().as_deref() == Some(name.as_str())
                    || o.host_path.file_name().map(|f| f.to_string_lossy().to_string()) == Some(name.clone())
            });
            if already {
                continue;
            }
            match find_lib(&rootfs, &name, &runpaths) {
                Some((guest, host)) => {
                    let b = read_file(&host)?;
                    push_obj(host, guest, false, false, b, &mut objects, &mut seen);
                }
                None => {
                    anyhow::bail!("native loader: library {name} needed by {} not found in rootfs", objects[qi].host_path.display());
                }
            }
        }
        qi += 1;
    }
    // Fill sonames (for dedup display / TLS / _dl_find_dso).
    for o in objects.iter_mut() {
        o.soname = o.soname_of();
    }

    // ---- map segments -----------------------------------------------------
    if std::env::var_os("RUSTOOT_NATIVE_DEBUG").is_some() { eprintln!("[native] mapped phase, {} objects", objects.len()); }
    for o in objects.iter_mut() {
        map_object(o)?;
    }
    // PT_TLS scan (separate phdr pass; map_object only sees PT_LOAD loop).
    for o in objects.iter_mut() {
        let elf = o.parse()?;
        for ph in elf.program_headers.iter().filter(|p| p.p_type == PT_TLS) {
            o.tls = Some(TlsInfo {
                vaddr: ph.p_vaddr as usize,
                filesz: ph.p_filesz as usize,
                memsz: ph.p_memsz as usize,
                align: (ph.p_align as usize).max(1),
            });
        }
    }

    // Build the initial stack before the aarch64 TLS MAP_FIXED below.
    // The request's argv/env live in heap boxes that can sit next to the
    // inherited TLS page; mapping over them empties the vectors we need
    // at jump time.
    let stack = build_stack(req, &objects)?;
    let argc = req.argv.len();
    unsafe {
        EXPORT_DL_STACK_END = stack as *mut std::ffi::c_void;
        EXPORT_LIBC_STACK_END = stack as *mut std::ffi::c_void;
    }
    if std::env::var_os("RUSTOOT_NATIVE_DEBUG").is_some() {
        let stack_slice = unsafe { core::slice::from_raw_parts(stack as *const u64, 8) };
        eprintln!("[native] argv: {:?}", req.argv);
        eprintln!("[native] env count: {}", req.env.len());
        eprintln!("[native] stack[0..8]: {:?}", stack_slice);
    }

    // ---- TLS layout (glibc variant I) ------------------------------------
    if std::env::var_os("RUSTOOT_NATIVE_DEBUG").is_some() {
        eprintln!("[native] segments mapped");
        for (i, o) in objects.iter().enumerate() {
            eprintln!("[native] obj {i} bias={:#x} path={}", o.bias, o.guest_path);
        }
    }
    let mut next_tls_idx = 1usize;
    for o in objects.iter_mut() {
        if o.tls.is_some() {
            o.tls_index = next_tls_idx;
            next_tls_idx += 1;
        }
    }
    let n_tls = next_tls_idx - 1;
    // aarch64 glibc uses TLS variant I (TLS_DTV_AT_TP): TP points at the
    // tcbhead_t, static blocks live at positive offsets after it, and a
    // struct pthread sits before TP.  x86_64 uses variant II: the TCB is
    // at TP and blocks live below it.
    let tcb_size: usize = if cfg!(target_arch = "aarch64") { 16 } else { 2048 };
    let pre_tcb_size: usize = if cfg!(target_arch = "aarch64") { 8192 } else { 0 };
    let pre_tcb_padded = align_up(pre_tcb_size, 4096);
    let mut tls_offsets: Vec<isize> = vec![0; objects.len()];
    let total_tls: usize;
    if cfg!(target_arch = "aarch64") {
        let mut used = tcb_size;
        for i in 0..objects.len() {
            if let Some(tls) = &objects[i].tls {
                used = align_up(used, tls.align.max(16));
                tls_offsets[i] = used as isize;
                used += tls.memsz;
            }
        }
        total_tls = used;
    } else {
        let mut used = 0usize;
        for i in (0..objects.len()).rev() {
            if let Some(tls) = &objects[i].tls {
                used = align_up(used, tls.align.max(16));
                used += tls.memsz;
                tls_offsets[i] = -(used as isize);
            }
        }
        total_tls = used;
    }
    let total_tls_padded = align_up(total_tls, 4096);
    // Always use a fresh TLS region.  Reusing the inherited Bionic TP
    // would overlay glibc's TCB/static blocks on the Android TLS area
    // (and the main-thread stack); the loader only switches TP in the
    // trampoline, after all host-side work is done.
    let inherited_tp: Option<usize> = None;
    let tls_fixed_addr = inherited_tp
        .map(|itp| page_down(itp.wrapping_sub(pre_tcb_padded)));
    let tls_region_len = match (tls_fixed_addr, inherited_tp) {
        (Some(start), Some(itp)) => page_up(itp.wrapping_add(total_tls_padded)) - start,
        _ if cfg!(target_arch = "aarch64") => pre_tcb_padded + total_tls_padded,
        _ => total_tls_padded + tcb_size,
    };
    let mut tls_region: usize = 0;
    if tls_fixed_addr.is_none() {
        let r = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                tls_region_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if r == libc::MAP_FAILED {
            anyhow::bail!("native loader: TLS mmap failed");
        }
        tls_region = r as usize;
    }
    let tp = inherited_tp.unwrap_or(if cfg!(target_arch = "aarch64") {
        tls_region + pre_tcb_padded
    } else {
        tls_region + total_tls_padded
    });
    let mut templates: Vec<(isize, usize, usize)> = Vec::new();
    for (i, o) in objects.iter_mut().enumerate() {
        if let Some(tls) = &o.tls {
            let block = (tp as isize + tls_offsets[i]) as usize;
            o.tls_block = block;
            let src = o.bias.wrapping_add(tls.vaddr);
            templates.push((tls_offsets[i], tls.filesz, src));
        }
    }
    if std::env::var_os("RUSTOOT_NATIVE_DEBUG").is_some() {
        eprintln!(
            "[native] tls plan tp={tp:#x} total={total_tls:#x} region={tls_region:#x} len={tls_region_len:#x} inherited={inherited_tp:?} fixed={tls_fixed_addr:?}"
        );
    }
    unsafe {
        TLS_TOTAL_SIZE = total_tls;
        TLS_TCB_SIZE = tcb_size;
        TLS_TEMPLATES = templates;
    }

    // ---- symbol index ------------------------------------------------------
    if std::env::var_os("RUSTOOT_NATIVE_DEBUG").is_some() { eprintln!("[native] tls done tp={tp:#x}", tp = tp); }
    let provider = provider_symbols();
    let mut index: HashMap<String, (usize, usize, u64)> = HashMap::new(); // name -> (obj, symtab_idx, size)
    for (oi, o) in objects.iter().enumerate() {
        let elf = o.parse()?;
        for (si, sym) in elf.dynsyms.iter().enumerate() {
            if sym.st_shndx == 0 {
                continue; // undefined
            }
            let name = match elf.dynstrtab.get_at(sym.st_name as usize) {
                Some(n) => n.to_string(),
                None => continue,
            };
            if name.is_empty() {
                continue;
            }
            let bind = sym.st_info >> 4;
            if bind == 0 {
                continue; // LOCAL: only relevant inside its own object
            }
            if sym.st_other & 0x3 == 2 || sym.st_other & 0x3 == 3 {
                continue; // HIDDEN/INTERNAL visibility
            }
            index.entry(name).or_insert((oi, si, sym.st_size as u64));
        }
    }
    let resolve_name = |name: &str, objects: &[Obj]| -> Option<Resolved> {
        if let Some(addr) = provider.get(name) {
            return Some(Resolved {
                addr: *addr,
                st_value: 0,
                size: 0,
                obj_idx: usize::MAX,
                is_ifunc: false,
            });
        }
        let (oi, si, size) = *index.get(name)?;
        let o = &objects[oi];
        let elf = o.parse().ok()?;
        let sym = elf.dynsyms.iter().nth(si)?;
        let addr = o.bias.wrapping_add(sym.st_value as usize);
        Some(Resolved {
            addr,
            st_value: sym.st_value as usize,
            size,
            obj_idx: oi,
            is_ifunc: (sym.st_info & 0xf) == 10,
        })
    };

    // ---- relocations (dependencies first: reverse scope order) ----------
    if std::env::var_os("RUSTOOT_NATIVE_DEBUG").is_some() { eprintln!("[native] symbol index done"); }
    // IFUNC/IRELATIVE resolvers must run after every normal relocation
    // (they read relocated CPU-feature globals). Collect them and run
    // the resolvers once all objects' relocation loops are done.
    let mut deferred_ifunc: Vec<(usize, usize, i64, u32)> = Vec::new();
    // TLS must be set up numerically before TPREL relocs; TP register
    // is set before init calls below.
    for oi in (0..objects.len()).rev() {
        if std::env::var_os("RUSTOOT_NATIVE_DEBUG").is_some() { eprintln!("[native] relocating obj {oi}"); }
        let (relocs, dynsym_names, relr): (
            Vec<(u64, Option<i64>, usize, u32)>,
            Vec<String>,
            Option<(usize, usize, usize)>,
        ) = {
            let elf = objects[oi].parse()?;
            let mut v: Vec<(u64, Option<i64>, usize, u32)> = Vec::new();
            let mut names: Vec<String> = Vec::new();
            for s in elf.dynsyms.iter() {
                names.push(
                    elf.dynstrtab
                        .get_at(s.st_name as usize)
                        .unwrap_or("")
                        .to_string(),
                );
            }
            for r in elf.dynrelas.iter() {
                v.push((r.r_offset, r.r_addend, r.r_sym, r.r_type));
            }
            for r in elf.dynrels.iter() {
                v.push((r.r_offset, None, r.r_sym, r.r_type));
            }
            for r in elf.pltrelocs.iter() {
                v.push((r.r_offset, r.r_addend, r.r_sym, r.r_type));
            }
            let mut relr_addr: Option<usize> = None;
            let mut relr_size: Option<usize> = None;
            let mut relr_ent: Option<usize> = None;
            if let Some(d) = &elf.dynamic {
                for e in d.dyns.iter() {
                    match e.d_tag {
                        36 => relr_addr = Some(e.d_val as usize), // DT_RELR
                        35 => relr_size = Some(e.d_val as usize), // DT_RELRSZ
                        37 => relr_ent = Some(e.d_val as usize),  // DT_RELRENT
                        _ => {}
                    }
                }
            }
            let relr = match (relr_addr, relr_size) {
                (Some(a), Some(s)) => Some((a, s, relr_ent.unwrap_or(8))),
                _ => None,
            };
            (v, names, relr)
        };
        let bias = objects[oi].bias;
        if let Some((table, size, ent)) = relr {
            apply_relr(bias, bias.wrapping_add(table), size, ent);
        }
        let mut done_offsets: HashSet<u64> = HashSet::new();
        for (r_offset, r_addend, r_sym, r_type) in relocs {
            if !done_offsets.insert(r_offset) {
                continue;
            }
            let target = bias.wrapping_add(r_offset as usize);
            let addend: i64 = r_addend.unwrap_or(0);
            // Resolve symbol (own defined first, then global scope).
            let sym_name: &str = if r_sym > 0 && r_sym < dynsym_names.len() {
                &dynsym_names[r_sym]
            } else {
                ""
            };
            let own_defined: Option<Resolved> = if r_sym > 0 {
                let elf = objects[oi].parse()?;
                if let Some(sym) = elf.dynsyms.iter().nth(r_sym) {
                    if sym.st_shndx != 0 {
                        Some(Resolved {
                            addr: bias.wrapping_add(sym.st_value as usize),
                            st_value: sym.st_value as usize,
                            size: sym.st_size as u64,
                            obj_idx: oi,
                            is_ifunc: (sym.st_info & 0xf) == 10,
                        })
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };
            let force_provider = matches!(sym_name, "_rtld_global" | "_rtld_global_ro");
            let resolved: Option<Resolved> = if force_provider {
                resolve_name(sym_name, &objects)
            } else {
                own_defined.clone().or_else(|| {
                    if sym_name.is_empty() {
                        None
                    } else {
                        resolve_name(sym_name, &objects)
                    }
                })
            };
            if std::env::var_os("RUSTOOT_NATIVE_DEBUG").is_some()
                && (sym_name == "__libc_start_main" || sym_name == "_start")
            {
                eprintln!(
                    "[native] reloc {sym_name} obj={oi} off={r_offset:#x} target={target:#x} own={:?} resolved={:?}",
                    own_defined.as_ref().map(|r| (r.addr, r.obj_idx)),
                    resolved.as_ref().map(|r| (r.addr, r.obj_idx)),
                );
            }
            let put64 = |target: usize, val: u64| unsafe {
                *(target as *mut u64) = val;
            };
            let puti64 = |target: usize, val: i64| unsafe {
                *(target as *mut i64) = val;
            };
            match r_type {
                rt::RELATIVE => {
                    put64(target, (bias as i64).wrapping_add(addend) as u64);
                }
                rt::GLOB_DAT | rt::JUMP_SLOT => {
                    let v = resolved.as_ref().map(|r| r.addr).unwrap_or(0);
                    if resolved.as_ref().map(|r| r.is_ifunc).unwrap_or(false) {
                        deferred_ifunc.push((target, v, 0, r_type));
                    } else {
                        put64(target, v as u64);
                    }
                }
                rt::ABS64 => {
                    let v = resolved.as_ref().map(|r| r.addr).unwrap_or(0);
                    if resolved.as_ref().map(|r| r.is_ifunc).unwrap_or(false) {
                        deferred_ifunc.push((target, v, addend, r_type));
                    } else {
                        put64(target, (v as i64).wrapping_add(addend) as u64);
                    }
                }
                rt::COPY => {
                    if let Some(r) = &resolved {
                        let n = r.size as usize;
                        if n > 0 {
                            unsafe {
                                core::ptr::copy_nonoverlapping(
                                    r.addr as *const u8,
                                    target as *mut u8,
                                    n,
                                )
                            };
                        }
                    }
                }
                rt::IRELATIVE => {
                    let resolver = bias.wrapping_add(addend as usize);
                    deferred_ifunc.push((target, resolver, 0, r_type));
                }
                rt::TLS_TPREL64 => {
                    let off = match &resolved {
                        Some(r) if r.obj_idx != usize::MAX => {
                            (objects[r.obj_idx].tls_block as i64 - tp as i64)
                                .wrapping_add(r.st_value as i64)
                        }
                        Some(_) => 0,
                        None => objects[oi].tls_block as i64 - tp as i64,
                    };
                    puti64(target, off.wrapping_add(addend));
                }
                rt::TLS_DTPOFF64 => {
                    let off = match &resolved {
                        Some(r) if r.obj_idx != usize::MAX => r.st_value as i64,
                        _ => 0,
                    };
                    puti64(target, off.wrapping_add(addend));
                }
                rt::TLS_DTPMOD64 => {
                    let v = match &resolved {
                        Some(r) if r.obj_idx != usize::MAX => objects[r.obj_idx].tls_index as i64,
                        _ => objects[oi].tls_index as i64,
                    };
                    puti64(target, v.wrapping_add(addend));
                }
                rt::TLS_DESC => {
                    // desc = { fun: _dl_tlsdesc_return, arg: offset-from-TP }
                    let off = match &resolved {
                        Some(r) if r.obj_idx != usize::MAX => {
                            (objects[r.obj_idx].tls_block as i64 - tp as i64)
                                .wrapping_add(r.st_value as i64)
                        }
                        Some(_) => 0,
                        None => objects[oi].tls_block as i64 - tp as i64,
                    };
                    let arg = off.wrapping_add(addend);
                    put64(target, provider["_dl_tlsdesc_return"] as u64);
                    puti64(target + 8, arg);
                    // Skip the argument slot (8 bytes ahead) to avoid re-processing
                    done_offsets.insert((target + 8) as u64);
                }
                0 => {}
                other => {
                    anyhow::bail!(
                        "native loader: unsupported relocation type {other} in {}",
                        objects[oi].host_path.display()
                    );
                }
            }
        }
    }

    if !deferred_ifunc.is_empty() {
        let hwcap = unsafe { libc::getauxval(libc::AT_HWCAP) } as u64;
        let hwcap2 = unsafe { libc::getauxval(libc::AT_HWCAP2) } as u64;
        let mut cache: HashMap<usize, usize> = HashMap::new();
        for (target, resolver, addend, _r_type) in deferred_ifunc {
            let impl_addr = match cache.get(&resolver) {
                Some(v) => *v,
                None => {
                    let fun: unsafe extern "C" fn(u64, *const u64) -> usize =
                        unsafe { core::mem::transmute(resolver) };
                    let v = unsafe { fun(hwcap, &hwcap2) };
                    cache.insert(resolver, v);
                    v
                }
            };
            let val = (impl_addr as i64).wrapping_add(addend);
            unsafe { *(target as *mut u64) = val as u64 };
        }
        if std::env::var_os("RUSTOOT_NATIVE_DEBUG").is_some() {
            eprintln!("[native] resolved {} IFUNC resolvers", cache.len());
            for o in objects.iter() {
                if o.guest_path.contains("libc.so.6") {
                }
            }
        }
    }

    // ---- globals for _dl stubs -------------------------------------------
    if std::env::var_os("RUSTOOT_NATIVE_DEBUG").is_some() { eprintln!("[native] relocations done"); }
    unsafe {
        let mut objs: Vec<(usize, usize, usize)> = Vec::new();
        let mut phdrs_list: Vec<(usize, *const std::ffi::c_char, usize, u16)> = Vec::new();
        let mut finis: Vec<usize> = Vec::new();
        for o in objects.iter() {
            let elf = o.parse()?;
            // link_map fake: 512 zeroed bytes, l_addr@0, l_name@8, l_ld@16
            let lm = Box::leak(Box::new([0u8; 512]));
            let lm_addr = lm.as_mut_ptr() as usize;
            *(lm_addr as *mut usize) = o.bias;
            if o.is_main {
                FAKE_RTLD_GLOBAL.0[0] = lm_addr; // _dl_ns[0]._ns_loaded
                FAKE_RTLD_GLOBAL.0[1] = 1; // _dl_ns[0]._ns_nloaded
            }
            // rtld_global_ro: _dl_debug_mask@0, _dl_platform@8,
            // _dl_platformlen@16, _dl_pagesize@24.
            FAKE_RTLD_GLOBAL_RO.0[3] = PAGE;
            let name_c = CString::new(o.guest_path.clone()).unwrap_or_default();
            let name_ptr = name_c.into_raw();
            *((lm_addr + 8) as *mut *const std::ffi::c_char) = name_ptr;
            let mut lo = usize::MAX;
            let mut hi = 0usize;
            for ph in elf.program_headers.iter().filter(|p| p.p_type == PT_LOAD) {
                lo = lo.min(o.bias.wrapping_add(ph.p_vaddr as usize));
                hi = hi.max(o.bias.wrapping_add((ph.p_vaddr + ph.p_memsz) as usize));
            }
            if lo == usize::MAX {
                lo = o.bias;
                hi = o.bias;
            }
            objs.push((lo, hi, lm_addr));
            // phdr runtime addr
            let phdr_addr = elf
                .program_headers
                .iter()
                .find(|p| p.p_type == 6) // PT_PHDR
                .map(|p| o.bias.wrapping_add(p.p_vaddr as usize))
                .unwrap_or_else(|| o.bias.wrapping_add(elf.header.e_phoff as usize));
            phdrs_list.push((o.bias, name_ptr, phdr_addr, elf.header.e_phnum));
            // fini funcs
            if let Some(d) = &elf.dynamic {
                for dynent in d.dyns.iter() {
                    if dynent.d_tag == 26 {
                        // DT_FINI_ARRAY
                        let arr = o.bias.wrapping_add(dynent.d_val as usize);
                        let sz_dyn = d.dyns.iter().find(|x| x.d_tag == 28);
                        let sz = sz_dyn.map(|x| x.d_val as usize).unwrap_or(0);
                        let mut off = 0usize;
                        while off + 8 <= sz {
                            let raw = unsafe { *((arr + off) as *const u64) } as usize;
                            off += 8;
                            if raw == 0 || raw == usize::MAX {
                                continue;
                            }
                            finis.push(init_array_entry(o.bias, raw));
                        }
                    }
                    if dynent.d_tag == 13 {
                        // DT_FINI
                        finis.push(init_array_entry(o.bias, dynent.d_val as usize));
                    }
                }
            }
        }
        TLS_OBJECTS = objs;
        TLS_PHDRS = phdrs_list;
        FINI_FUNCS = finis;
        let main_guest = &objects[0].guest_path;
        ORIGIN_DIR = Some(
            main_guest
                .rsplit_once('/')
                .map(|(d, _)| d.to_string())
                .unwrap_or_else(|| "/".to_string()),
        );
        EXPORT_DL_DEBUG.r_ldbase = objects
            .iter()
            .find(|o| o.is_interp)
            .map(|o| o.bias)
            .unwrap_or(0);
    }

    // ---- host-side init planning + TLS materialization --------------------
    let debug = std::env::var_os("RUSTOOT_NATIVE_DEBUG").is_some();
    let skip_inits = std::env::var_os("RUSTOOT_NATIVE_NO_INIT").is_some();
    let skip_tp = std::env::var_os("RUSTOOT_NATIVE_NO_TP").is_some();
    // Collect constructors before the TLS remap: after it the loader's own
    // TLS may be gone, so the post-remap path must not parse, allocate, or
    // do debug I/O.
    let mut init_calls: Vec<(usize, usize)> = Vec::new();
    let skip_shim_init = std::env::var_os("RUSTOOT_NATIVE_NO_SHIM_INIT").is_some();
    for oi in (0..objects.len()).rev() {
        if skip_shim_init && objects[oi].guest_path.contains("librustoot_shim") {
            continue;
        }
        let elf = objects[oi].parse()?;
        let bias = objects[oi].bias;
        if let Some(d) = &elf.dynamic {
            for dynent in d.dyns.iter() {
                if dynent.d_tag == 12 {
                    // DT_INIT
                    let f = bias.wrapping_add(dynent.d_val as usize);
                    if f != 0 {
                        init_calls.push((oi, f));
                    }
                }
                if dynent.d_tag == 25 {
                    // DT_INIT_ARRAY
                    let arr = bias.wrapping_add(dynent.d_val as usize);
                    let sz = d
                        .dyns
                        .iter()
                        .find(|x| x.d_tag == 27)
                        .map(|x| x.d_val as usize)
                        .unwrap_or(0);
                    let mut off = 0usize;
                    while off + 8 <= sz {
                        let raw = unsafe { *((arr + off) as *const u64) } as usize;
                        off += 8;
                        if raw == 0 || raw == usize::MAX {
                            continue;
                        }
                        init_calls.push((oi, init_array_entry(bias, raw)));
                    }
                }
            }
        }
    }
    if debug {
        for &(oi, f) in init_calls.iter() {
            eprintln!(
                "[native] init call obj={oi} path={} addr={f:#x}",
                objects[oi].guest_path
            );
        }
    }

    let main_obj = &objects[0];
    let entry = main_obj.bias.wrapping_add(main_obj.entry as usize);
    let argv_ptr = stack + 8;
    let envp_ptr = stack + 8 + (argc + 1) * 8;
    // ld.so normally initializes libc's __environ before entering _start;
    // we are the rtld, so do it here.
    unsafe {
        for o in objects.iter() {
            if let Ok(elf) = o.parse() {
                for sym in elf.dynsyms.iter() {
                    if sym.st_shndx == 0 {
                        continue;
                    }
                    let name = elf.dynstrtab.get_at(sym.st_name);
                    if name == Some("__environ") || name == Some("environ") {
                        let addr = o.bias.wrapping_add(sym.st_value as usize);
                        *(addr as *mut usize) = envp_ptr;
                    }
                }
            }
        }
    }
    if debug {
        let argc_on_stack = unsafe { *(stack as *const u64) };
        let argv0 = unsafe { *(argv_ptr as *const u64) };
        let env0 = unsafe { *(envp_ptr as *const u64) };
        eprintln!("[native] stack argc={argc_on_stack} argv0={argv0:#x} env0={env0:#x}");
        eprintln!("[native] __environ={envp_ptr:#x}");
        eprintln!(
            "[native] host trampoline={:p} fini={:p}",
            rustoot_run_guest as *const (),
            stub_dl_fini as *const ()
        );
        eprintln!("[native] inits done, jumping");
        eprintln!("[native] jumping to entry {entry:#x}, stack {stack:#x}");
    }

    let init_funcs: Vec<usize> = init_calls.iter().map(|&(_, f)| f).collect();
    let init_len = if skip_inits { 0 } else { init_funcs.len() };
    let init_ptr = init_funcs.as_ptr();
    let dtv_len = (n_tls + 2) * 16;
    let dtv_raw = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            dtv_len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if dtv_raw == libc::MAP_FAILED {
        anyhow::bail!("native loader: dtv mmap failed");
    }
    let dtv_base = dtv_raw as usize;
    let (templates_ptr, templates_len) =
        unsafe { (TLS_TEMPLATES.as_ptr(), TLS_TEMPLATES.len()) };

    // Point of no return: on aarch64 the inherited tpidr_el0 region
    // overlaps the loader's own TLS.  From here only guest calls and raw
    // syscalls are safe.
    if let Some(start) = tls_fixed_addr {
        let r = unsafe {
            libc::mmap(
                start as *mut libc::c_void,
                tls_region_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                -1,
                0,
            )
        };
        if r == libc::MAP_FAILED {
            unsafe { libc::_exit(127) };
        }
    }
    unsafe {
        for i in 0..templates_len {
            let (off, filesz, src) = *templates_ptr.add(i);
            if filesz > 0 {
                core::ptr::copy_nonoverlapping(
                    src as *const u8,
                    (tp as isize + off) as *mut u8,
                    filesz,
                );
            }
        }
    }
    unsafe {
        // dtv[-1] = length, dtv[0] = generation, dtv[1..] = modules.
        *(dtv_base as *mut usize) = n_tls;
        *((dtv_base + 8) as *mut usize) = 0;
        *((dtv_base + 16) as *mut usize) = 0;
        for o in objects.iter() {
            if o.tls_index > 0 {
                let slot = dtv_base + (o.tls_index + 1) * 16;
                *(slot as *mut usize) = o.tls_block;
                *((slot + 8) as *mut usize) = 0;
            }
        }
        if cfg!(target_arch = "aarch64") {
            // tcbhead_t { dtv_t *dtv; void *private; }
            *(tp as *mut usize) = dtv_base + 16;
            *((tp + 8) as *mut usize) = 0;
        } else {
            // tcbhead_t { void *tcb; dtv_t *dtv; void *self; int multiple_threads; }
            *(tp as *mut usize) = tp;
            *((tp + 8) as *mut usize) = dtv_base + 16;
            *((tp + 16) as *mut usize) = tp;
            *((tp + 24) as *mut u32) = 0;
        }
        TLS_DTV = dtv_base + 16;
    }
    let tp_arg = if cfg!(target_arch = "x86_64") && skip_tp { 0 } else { tp };
    if debug {
        eprintln!(
            "[native] jump args entry={entry:#x} stack={stack:#x} fini={:#x} tp={tp_arg:#x} init_ptr={:#x} init_len={init_len} templates_ptr={:#x}",
            stub_dl_fini as usize, init_ptr as usize, templates_ptr as usize
        );
    }
    unsafe {
        rustoot_run_guest(
            init_ptr,
            init_len,
            entry,
            stack,
            stub_dl_fini as usize,
            tp_arg,
        )
    }
}

fn build_stack(req: &NativeRequest, objects: &[Obj]) -> Result<usize> {
    const STACK_SIZE: usize = 8 * 1024 * 1024;
    let base = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            STACK_SIZE + PAGE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if base == libc::MAP_FAILED {
        anyhow::bail!("native loader: stack mmap failed");
    }
    let base = base as usize;
    if std::env::var_os("RUSTOOT_NATIVE_DEBUG").is_some() { eprintln!("[native] stack base={base:#x}"); }
    unsafe {
        libc::mprotect(base as *mut libc::c_void, PAGE, libc::PROT_NONE);
        let mut sp = base + STACK_SIZE + PAGE;
        if std::env::var_os("RUSTOOT_NATIVE_DEBUG").is_some() { eprintln!("[native] stack initial sp={sp:#x}"); }
        // Reserve AT_RANDOM bytes.
        let mut rnd = [0u8; 16];
        // getrandom not available in no_std; use fixed bytes for AT_RANDOM
        // (AT_RANDOM is just entropy for ASLR, not security-critical here)
        let mut put_bytes = |sp: &mut usize, bytes: &[u8], tag: &str| -> usize {
            *sp -= bytes.len();
            if std::env::var_os("RUSTOOT_NATIVE_DEBUG").is_some() { eprintln!("[native] stack put {tag} at {:#x} len={}", *sp, bytes.len()); }
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), *sp as *mut u8, bytes.len());
            *sp
        };
        let mut put_str = |sp: &mut usize, s: &str, tag: &str| -> usize {
            let mut b = s.as_bytes().to_vec();
            b.push(0);
            put_bytes(sp, &b, tag)
        };
        if std::env::var_os("RUSTOOT_NATIVE_DEBUG").is_some() { eprintln!("[native] stack before align sp={sp:#x}"); }
        sp &= !15usize;
        if std::env::var_os("RUSTOOT_NATIVE_DEBUG").is_some() { eprintln!("[native] stack after align sp={sp:#x}"); }
        let random_ptr = put_bytes(&mut sp, &rnd, "random");
        sp &= !15usize;
        let platform_ptr = put_str(&mut sp, "aarch64", "platform");
        let execfn_ptr = put_str(&mut sp, &req.guest_prog, "execfn");
        if std::env::var_os("RUSTOOT_NATIVE_DEBUG").is_some() { eprintln!("[native] stack after strings sp={sp:#x}"); }
        let mut env_ptrs: Vec<usize> = Vec::new();
        for (k, v) in &req.env {
            let s = format!("{k}={v}");
            env_ptrs.push(put_str(&mut sp, &s, "env"));
        }
        let mut argv_ptrs: Vec<usize> = Vec::new();
        for a in &req.argv {
            argv_ptrs.push(put_str(&mut sp, a, "argv"));
        }
        // auxv
        let main_obj = &objects[0];
        let elf = main_obj.parse()?;
        let phdr_addr = elf
            .program_headers
            .iter()
            .find(|p| p.p_type == 6)
            .map(|p| main_obj.bias.wrapping_add(p.p_vaddr as usize))
            .unwrap_or_else(|| main_obj.bias.wrapping_add(elf.header.e_phoff as usize));
        let interp_bias = objects
            .iter()
            .find(|o| o.is_interp)
            .map(|o| o.bias)
            .unwrap_or(0);
        let hwcap = libc::getauxval(libc::AT_HWCAP);
        let aux: Vec<(u64, u64)> = vec![
            (3, phdr_addr as u64),                                        // AT_PHDR
            (4, elf.header.e_phentsize as u64),                           // AT_PHENT
            (5, elf.header.e_phnum as u64),                               // AT_PHNUM
            (6, PAGE as u64),                                             // AT_PAGESZ
            (7, interp_bias as u64),                                      // AT_BASE
            (8, 0),                                                       // AT_FLAGS
            (9, main_obj.bias.wrapping_add(main_obj.entry as usize) as u64), // AT_ENTRY
            (11, req.guest_uid as u64),                                   // AT_UID
            (12, req.guest_uid as u64),                                   // AT_EUID
            (13, req.guest_gid as u64),                                   // AT_GID
            (14, req.guest_gid as u64),                                   // AT_EGID
            (16, hwcap),                                                  // AT_HWCAP
            (25, random_ptr as u64),                                      // AT_RANDOM
            (15, platform_ptr as u64),                                    // AT_PLATFORM
            (26, 100),                                                    // AT_CLKTCK
            (31, execfn_ptr as u64),                                      // AT_EXECFN
            (0, 0),                                                       // AT_NULL
        ];
        let total_words = 1 + (argv_ptrs.len() + 1) + (env_ptrs.len() + 1) + aux.len() * 2;
        if std::env::var_os("RUSTOOT_NATIVE_DEBUG").is_some() { eprintln!("[native] stack before auxv sp={sp:#x} total_words={total_words}"); }
        sp -= total_words * 8;
        sp &= !15usize;
        let mut p = sp;
        let mut push = |p: &mut usize, v: u64| {
            *( *p as *mut u64) = v;
            *p += 8;
        };
        push(&mut p, req.argv.len() as u64); // argc
        for a in &argv_ptrs {
            push(&mut p, *a as u64);
        }
        push(&mut p, 0);
        for e in &env_ptrs {
            push(&mut p, *e as u64);
        }
        push(&mut p, 0);
        for (k, v) in &aux {
            push(&mut p, *k);
            push(&mut p, *v);
        }
        unsafe {
            EXPORT_DL_ARGV = (sp + 8) as *mut *mut std::ffi::c_char;
            EXPORT_DL_ARGC = req.argv.len() as i32;
        }
        Ok(sp)
    }
}
