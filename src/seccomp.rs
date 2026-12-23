//! Seccomp-BPF hardening profiles built with the `seccompiler` crate.
//!
//! Profiles are allowlists (default/strict) or a denylist of escape-class
//! syscalls (permissive). The filter is installed in the guest process
//! *after* pivot_root/chroot and immediately before execve in namespace
//! mode, so the engine's own mount setup is never recalled under the
//! filter. In proot mode the filter is not applied to the guest (proot's
//! tracer performs the syscalls the guest makes; filtering the tracee
//! would break path translation), and `run` warns accordingly.
//!
//! Application requires PR_SET_NO_NEW_PRIVS; Android's own seccomp
//! filter composes with ours (intersection of allowances).
//!
//! Syscall lists use libc constants (correct numbering per host arch).
//! x86-64-only calls (fork, pipe, poll, stat, ...) do not exist in the
//! aarch64 generic table — aarch64 guests use clone/pipe2/ppoll/
//! newfstatat instead — so they are compiled in only for x86_64 hosts.

use crate::config::SeccompProfileName;
use crate::error::RustootError;
use seccompiler::{apply_filter, BpfProgram, SeccompAction, SeccompFilter, SeccompRule, TargetArch};
use std::collections::BTreeMap;

pub fn target_arch() -> TargetArch {
    match std::env::consts::ARCH {
        "x86_64" => TargetArch::x86_64,
        _ => TargetArch::aarch64,
    }
}

/// Syscalls available on both aarch64 and x86_64 (verified against the
/// Android libc headers for aarch64-linux-android).
fn base_allowlist() -> Vec<i64> {
    vec![
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_openat,
        libc::SYS_close,
        libc::SYS_fstat,
        libc::SYS_newfstatat,
        libc::SYS_lseek,
        libc::SYS_mmap,
        libc::SYS_mprotect,
        libc::SYS_munmap,
        libc::SYS_brk,
        libc::SYS_set_tid_address,
        libc::SYS_futex,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_clone,
        libc::SYS_clone3,
        libc::SYS_wait4,
        libc::SYS_getpid,
        libc::SYS_getuid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_getegid,
        libc::SYS_gettid,
        libc::SYS_getppid,
        libc::SYS_sched_yield,
        libc::SYS_nanosleep,
        libc::SYS_clock_gettime,
        libc::SYS_clock_getres,
        libc::SYS_gettimeofday,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_ioctl,
        libc::SYS_fcntl,
        libc::SYS_dup,
        libc::SYS_dup3,
        libc::SYS_pipe2,
        libc::SYS_socket,
        libc::SYS_connect,
        libc::SYS_bind,
        libc::SYS_listen,
        libc::SYS_accept,
        libc::SYS_accept4,
        libc::SYS_sendto,
        libc::SYS_recvfrom,
        libc::SYS_sendmsg,
        libc::SYS_recvmsg,
        libc::SYS_setsockopt,
        libc::SYS_getsockopt,
        libc::SYS_getpeername,
        libc::SYS_getsockname,
        libc::SYS_shutdown,
        libc::SYS_ppoll,
        libc::SYS_pselect6,
        libc::SYS_epoll_create1,
        libc::SYS_epoll_ctl,
        libc::SYS_epoll_pwait,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_pread64,
        libc::SYS_pwrite64,
        libc::SYS_statx,
        libc::SYS_faccessat,
        libc::SYS_getcwd,
        libc::SYS_chdir,
        libc::SYS_fchdir,
        libc::SYS_mkdirat,
        libc::SYS_unlinkat,
        libc::SYS_renameat,
        libc::SYS_renameat2,
        libc::SYS_symlinkat,
        libc::SYS_linkat,
        libc::SYS_readlinkat,
        libc::SYS_truncate,
        libc::SYS_ftruncate,
        libc::SYS_utimensat,
        libc::SYS_statfs,
        libc::SYS_fstatfs,
        libc::SYS_fallocate,
        libc::SYS_sync,
        libc::SYS_fsync,
        libc::SYS_fdatasync,
        libc::SYS_getdents64,
        libc::SYS_umask,
        libc::SYS_fchmod,
        libc::SYS_fchmodat,
        libc::SYS_fchown,
        libc::SYS_fchownat,
        libc::SYS_getxattr,
        libc::SYS_lgetxattr,
        libc::SYS_fgetxattr,
        libc::SYS_setxattr,
        libc::SYS_lsetxattr,
        libc::SYS_fsetxattr,
        libc::SYS_listxattr,
        libc::SYS_llistxattr,
        libc::SYS_flistxattr,
        libc::SYS_removexattr,
        libc::SYS_lremovexattr,
        libc::SYS_fremovexattr,
        libc::SYS_fadvise64,
        libc::SYS_madvise,
        libc::SYS_mlock,
        libc::SYS_munlock,
        libc::SYS_mincore,
        libc::SYS_getrandom,
        libc::SYS_restart_syscall,
        libc::SYS_kill,
        libc::SYS_tkill,
        libc::SYS_tgkill,
        libc::SYS_prctl,
        libc::SYS_uname,
        libc::SYS_sysinfo,
        libc::SYS_getrusage,
        libc::SYS_setrlimit,
        libc::SYS_getrlimit,
        libc::SYS_prlimit64,
        libc::SYS_sched_getaffinity,
        libc::SYS_sched_setaffinity,
        libc::SYS_getcpu,
        libc::SYS_getpgid,
        libc::SYS_setpgid,
        libc::SYS_getsid,
        libc::SYS_setsid,
        libc::SYS_membarrier,
        libc::SYS_rseq,
        libc::SYS_set_robust_list,
    ]
    .into_iter()
    .map(|v| v as i64)
    .collect()
}

#[cfg(target_arch = "x86_64")]
fn x86_only_allowlist() -> Vec<i64> {
    vec![
        libc::SYS_arch_prctl,
        libc::SYS_fork,
        libc::SYS_vfork,
        libc::SYS_time,
        libc::SYS_dup2,
        libc::SYS_pipe,
        libc::SYS_poll,
        libc::SYS_select,
        libc::SYS_epoll_create,
        libc::SYS_epoll_wait,
        libc::SYS_stat,
        libc::SYS_lstat,
        libc::SYS_access,
        libc::SYS_utimes,
        libc::SYS_futimesat,
        libc::SYS_mkdir,
        libc::SYS_rmdir,
        libc::SYS_unlink,
        libc::SYS_rename,
        libc::SYS_symlink,
        libc::SYS_link,
        libc::SYS_readlink,
        libc::SYS_chmod,
        libc::SYS_chown,
        libc::SYS_lchown,
        libc::SYS_pause,
    ]
    .into_iter()
    .map(|v| v as i64)
    .collect()
}

#[cfg(not(target_arch = "x86_64"))]
fn x86_only_allowlist() -> Vec<i64> {
    Vec::new()
}

fn dedup_sorted(mut v: Vec<i64>) -> Vec<i64> {
    v.sort_unstable();
    v.dedup();
    v
}

pub fn default_allowlist() -> Vec<i64> {
    let mut v = base_allowlist();
    v.extend(x86_only_allowlist());
    // getpgrp: no libc constant on Android; numeric per-arch fallback.
    #[cfg(target_arch = "aarch64")]
    v.push(155);
    #[cfg(target_arch = "x86_64")]
    v.push(libc::SYS_getpgrp as i64);
    dedup_sorted(v)
}

fn strict_allowlist() -> Vec<i64> {
    let mut v: Vec<i64> = vec![
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_openat,
        libc::SYS_close,
        libc::SYS_fstat,
        libc::SYS_newfstatat,
        libc::SYS_lseek,
        libc::SYS_mmap,
        libc::SYS_mprotect,
        libc::SYS_munmap,
        libc::SYS_brk,
        libc::SYS_set_tid_address,
        libc::SYS_futex,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_execve,
        libc::SYS_clone,
        libc::SYS_wait4,
        libc::SYS_getpid,
        libc::SYS_getuid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_gettid,
        libc::SYS_clock_gettime,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_ioctl,
        libc::SYS_fcntl,
        libc::SYS_dup3,
        libc::SYS_pipe2,
        libc::SYS_getdents64,
        libc::SYS_readlinkat,
        libc::SYS_getcwd,
        libc::SYS_faccessat,
        libc::SYS_nanosleep,
        libc::SYS_sched_yield,
        libc::SYS_getrandom,
        libc::SYS_madvise,
    ]
    .into_iter()
    .map(|v| v as i64)
    .collect();
    v.extend(x86_strict_extras());
    dedup_sorted(v)
}

#[cfg(target_arch = "x86_64")]
fn x86_strict_extras() -> Vec<i64> {
    vec![
        libc::SYS_fork as i64,
        libc::SYS_vfork as i64,
        libc::SYS_arch_prctl as i64,
        libc::SYS_dup2 as i64,
    ]
}

#[cfg(not(target_arch = "x86_64"))]
fn x86_strict_extras() -> Vec<i64> {
    Vec::new()
}

/// Escape-class syscalls denied by the permissive profile.
fn permissive_denylist() -> Vec<i64> {
    let mut v: Vec<i64> = vec![
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_setns,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_kexec_load,
        libc::SYS_reboot,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_open_by_handle_at,
        libc::SYS_name_to_handle_at,
        libc::SYS_unshare,
    ]
    .into_iter()
    .map(|v| v as i64)
    .collect();
    v.extend(x86_denylist_extras());
    dedup_sorted(v)
}

#[cfg(target_arch = "x86_64")]
fn x86_denylist_extras() -> Vec<i64> {
    // create_module (174) / get_kernel_syms (177) were dropped from
    // modern glibc headers; literal x86_64 numbers keep the denylist
    // complete without depending on removed libc constants.
    vec![
        libc::SYS_iopl as i64,
        libc::SYS_ioperm as i64,
        174,
        177,
        libc::SYS_modify_ldt as i64,
    ]
}

#[cfg(not(target_arch = "x86_64"))]
fn x86_denylist_extras() -> Vec<i64> {
    Vec::new()
}

pub fn build_program(profile: &SeccompProfileName) -> Result<BpfProgram, RustootError> {
    let arch = target_arch();
    let prog = match profile {
        SeccompProfileName::Off => BpfProgram::new(),
        SeccompProfileName::Strict | SeccompProfileName::Default => {
            let list = if matches!(profile, SeccompProfileName::Strict) {
                strict_allowlist()
            } else {
                default_allowlist()
            };
            let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
            for nr in list {
                rules.insert(nr, Vec::new());
            }
            let filter = SeccompFilter::new(
                rules,
                SeccompAction::Errno(libc::EPERM as u32),
                SeccompAction::Allow,
                arch,
            )
            .map_err(|e| RustootError::Seccomp(format!("building allowlist filter: {e}")))?;
            BpfProgram::try_from(filter)
                .map_err(|e| RustootError::Seccomp(format!("compiling filter: {e}")))?
        }
        SeccompProfileName::Permissive => {
            let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
            for nr in permissive_denylist() {
                rules.insert(nr, Vec::new());
            }
            let filter = SeccompFilter::new(
                rules,
                SeccompAction::Allow,
                SeccompAction::Errno(libc::EPERM as u32),
                arch,
            )
            .map_err(|e| RustootError::Seccomp(format!("building denylist filter: {e}")))?;
            BpfProgram::try_from(filter)
                .map_err(|e| RustootError::Seccomp(format!("compiling filter: {e}")))?
        }
    };
    Ok(prog)
}

fn set_no_new_privs() -> Result<(), RustootError> {
    let r = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if r != 0 {
        return Err(RustootError::Seccomp(format!(
            "PR_SET_NO_NEW_PRIVS failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Install `profile` on the calling thread. `Off` is a no-op success.
pub fn install(profile: &SeccompProfileName) -> Result<(), RustootError> {
    if matches!(profile, SeccompProfileName::Off) {
        return Ok(());
    }
    let prog = build_program(profile)?;
    if prog.is_empty() {
        return Err(RustootError::Seccomp("empty seccomp program".into()));
    }
    set_no_new_privs()?;
    apply_filter(&prog).map_err(|e| RustootError::Seccomp(format!("seccomp install: {e}")))?;
    Ok(())
}

/// Describe rule counts for `doctor` / startup logs without installing.
pub fn profile_rule_count(profile: &SeccompProfileName) -> usize {
    match profile {
        SeccompProfileName::Off => 0,
        SeccompProfileName::Strict => strict_allowlist().len(),
        SeccompProfileName::Permissive => permissive_denylist().len(),
        SeccompProfileName::Default => default_allowlist().len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SeccompProfileName as P;

    #[test]
    fn programs_build_nonempty() {
        for p in [P::Strict, P::Default, P::Permissive] {
            let prog = build_program(&p).unwrap();
            assert!(!prog.is_empty(), "profile {} built empty program", p.as_str());
            assert!(prog.len() >= 4);
        }
        assert!(build_program(&P::Off).unwrap().is_empty());
    }

    #[test]
    fn strict_is_stricter_than_default() {
        assert!(profile_rule_count(&P::Strict) < profile_rule_count(&P::Default));
        assert!(profile_rule_count(&P::Default) > 80);
    }

    #[test]
    fn read_write_always_allowed() {
        for p in [P::Strict, P::Default] {
            let list = if matches!(p, P::Strict) { strict_allowlist() } else { default_allowlist() };
            assert!(list.contains(&(libc::SYS_read as i64)));
            assert!(list.contains(&(libc::SYS_write as i64)));
            assert!(list.contains(&(libc::SYS_execve as i64)));
        }
        assert!(permissive_denylist().contains(&(libc::SYS_mount as i64)));
    }
}
