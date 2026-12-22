//! Guest ELF preflight using `goblin` + `memmap2`.
//!
//! Before exec we parse the guest binary header (mmap'd, zero-copy head
//! pages): CPU architecture vs host, ELF class, dynamic-loader
//! interpreter path. A foreign-architecture binary fails here with a
//! clear message instead of a cryptic `Exec format error` from the
//! kernel. Scripts (shebang) and static binaries are reported as such.

use anyhow::Result;
use goblin::elf::header;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfInfo {
    pub machine: String,
    pub bits: u32,
    pub interpreter: Option<String>,
    pub is_dynamic: bool,
    pub is_script: bool,
}

pub fn host_machine() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "AArch64",
        "x86_64" => "x86-64",
        other => other,
    }
}

fn machine_name(m: u16) -> String {
    match m {
        header::EM_AARCH64 => "AArch64".to_string(),
        header::EM_X86_64 => "x86-64".to_string(),
        header::EM_ARM => "ARM".to_string(),
        header::EM_386 => "i386".to_string(),
        header::EM_RISCV => "RISC-V".to_string(),
        other => format!("machine-{other}"),
    }
}

/// Inspect the file at `host_path` (already jailed/resolved by caller).
/// Returns Ok(None) for non-ELF non-script files (e.g. data hardened).
pub fn inspect(host_path: &Path) -> Result<Option<ElfInfo>> {
    let file = std::fs::File::open(host_path)?;
    let mmap = unsafe { memmap2::Mmap::map(&file) }?;
    if mmap.len() < 4 {
        return Ok(None);
    }
    if mmap.starts_with(b"#!") {
        return Ok(Some(ElfInfo {
            machine: "script".to_string(),
            bits: 0,
            interpreter: None,
            is_dynamic: false,
            is_script: true,
        }));
    }
    let obj = match goblin::Object::parse(&mmap) {
        Ok(o) => o,
        Err(_) => return Ok(None),
    };
    match obj {
        goblin::Object::Elf(elf) => Ok(Some(ElfInfo {
            machine: machine_name(elf.header.e_machine),
            bits: if elf.is_64 { 64 } else { 32 },
            interpreter: elf.interpreter.map(|s| s.to_string()),
            is_dynamic: elf.is_lib || elf.interpreter.is_some(),
            is_script: false,
        })),
        _ => Ok(None),
    }
}

/// Error text when `info` cannot run on this host; None when compatible.
pub fn incompatibility(info: &ElfInfo) -> Option<String> {
    if info.is_script {
        return None; // interpreter resolves inside the guest at exec time
    }
    let host = host_machine();
    if (host == "AArch64" && info.machine == "AArch64")
        || (host == "x86-64" && info.machine == "x86-64")
    {
        None
    } else {
        Some(format!(
            "binary architecture '{}' does not match host '{}' (install the {} rootfs variant)",
            info.machine, host, host
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_exe_parses_and_matches_host() {
        let exe = std::env::current_exe().unwrap();
        let info = inspect(&exe).unwrap().expect("test binary is ELF");
        assert!(!info.is_script);
        assert!(info.bits == 64 || info.bits == 32);
        // The test binary runs on this host by definition.
        assert_eq!(incompatibility(&info), None);
    }

    #[test]
    fn script_detection() {
        let p = std::env::temp_dir().join(format!("rustoot-elfscript-{}", std::process::id()));
        std::fs::write(&p, "#!/bin/sh\necho hi\n").unwrap();
        let info = inspect(&p).unwrap().unwrap();
        assert!(info.is_script);
        let _ = std::fs::remove_file(&p);
    }
}
