//! Command-line interface (clap derive).

use clap::{Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "rustoot",
    version,
    about = "Rootless Linux environment engine for Android (Termux): openat2 jail, seccomp-bpf, namespaces where permitted, proot fallback on stock kernels",
    after_help = "Examples:\n  rustoot install alpine\n  rustoot login debian\n  rustoot run ubuntu -- apt update\n  rustoot run alpine -- /bin/sh -c 'apk add python3'\n  rustoot snapshot create debian before-upgrade\n  rustoot snapshot restore debian before-upgrade --yes\n  rustoot doctor"
)]
pub struct Cli {
    /// Increase log verbosity (-v info, -vv debug).
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    pub verbose: u8,

    /// Override the rustoot data directory (same as RUSTOOT_HOME).
    #[arg(long, global = true, value_name = "DIR")]
    pub data_dir: Option<String>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Download, verify and install a distro rootfs.
    Install(InstallArgs),
    /// Install the rustoot binary and shim into PATH (Termux $PREFIX/bin
    /// or ~/.local/bin), making `rustoot` available globally.
    Setup {
        /// Installation prefix (default: $PREFIX, else $HOME/.local).
        #[arg(long, value_name = "DIR")]
        prefix: Option<String>,
        /// Overwrite an existing installation.
        #[arg(long)]
        force: bool,
    },
    /// Run a command in a distro (or a login shell with no command).
    Run(RunArgs),
    /// Open an interactive login shell in a distro.
    Login(RunArgs),
    /// List installed distros.
    List,
    /// Remove an installed distro and all its snapshots.
    Remove {
        /// Distro name.
        distro: String,
        /// Skip the confirmation prompt (required non-interactively).
        #[arg(long)]
        yes: bool,
    },
    /// Manage distro snapshots.
    Snapshot {
        #[command(subcommand)]
        action: SnapshotAction,
    },
    /// Probe host capabilities (namespaces, openat2, seccomp, FUSE, proot).
    Doctor {
        /// Emit machine-readable JSON instead of a table.
        #[arg(long)]
        json: bool,
    },
    /// Show host + distro information.
    Info {
        /// Distro to inspect (omit for host summary).
        distro: Option<String>,
    },
    /// Resolve a guest absolute path to its host path via the O(1) index.
    Path {
        distro: String,
        guest_path: String,
        /// Rebuild the path index from disk first.
        #[arg(long)]
        rebuild: bool,
    },
    /// Inspect or modify rustoot configuration.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Benchmark rustoot modes against an optional external baseline.
    Bench(BenchArgs),
}

#[derive(Debug, Subcommand)]
pub enum SnapshotAction {
    /// Create a snapshot of the distro's writable layer.
    Create {
        distro: String,
        name: String,
    },
    /// List snapshots of a distro.
    List {
        distro: String,
    },
    /// Restore a snapshot (replaces the writable layer).
    Restore {
        distro: String,
        name: String,
        /// Skip confirmation.
        #[arg(long)]
        yes: bool,
    },
    /// Delete a snapshot.
    Delete {
        distro: String,
        name: String,
        /// Skip confirmation.
        #[arg(long)]
        yes: bool,
    },
    /// Verify a snapshot against its stored tree hash.
    Verify {
        distro: String,
        name: String,
        /// Concurrent (tokio) hashing for large trees.
        #[arg(long)]
        parallel: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ConfigAction {
    /// Print the effective configuration.
    Show,
    /// Set a key: seccomp_profile|keep_cache|force_loader|force_namespace|default_binds
    Set {
        key: String,
        value: String,
    },
}

#[derive(Debug, Args)]
pub struct BenchArgs {
    /// Installed distro to benchmark.
    #[arg(long, default_value = "debian")]
    pub distro: String,
    /// Repetitions per workload/mode.
    #[arg(long, default_value_t = 30)]
    pub reps: usize,
    /// Write the JSON result to this path (also printed to stdout).
    #[arg(long, value_name = "PATH")]
    pub json: Option<String>,
    /// Optional external baseline command prefix, e.g. "proot-distro login debian --".
    #[arg(long, value_name = "CMD")]
    pub baseline_cmd: Option<String>,
    /// Comma-separated modes: interp,native,trace,proot.
    #[arg(long, default_value = "interp,native,trace")]
    pub modes: String,
}

#[derive(Debug, Args)]
pub struct InstallArgs {
    /// Distro name (debian, ubuntu, alpine, archlinuxarm) or custom name
    /// when --from-file is used.
    pub distro: String,
    /// Install from a local .tar.gz/.tar.xz rootfs archive instead of downloading.
    #[arg(long, value_name = "PATH")]
    pub from_file: Option<String>,
    /// Reinstall over an existing installation.
    #[arg(long)]
    pub force: bool,
    /// Skip the SHA-256 verification download (registry installs only;
    /// not recommended — recorded in metadata as unverified).
    #[arg(long)]
    pub skip_checksum: bool,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Installed distro name.
    pub distro: String,
    /// Guest command and arguments (after `--`). Omit for a login shell.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
    /// Guest working directory (absolute). Default: host cwd mapped
    /// under /root/host-home when inside $HOME, else /root.
    #[arg(long, value_name = "DIR")]
    pub workdir: Option<String>,
    /// Bind host path into the guest: src[:dst[:ro|rw]] (repeatable).
    #[arg(long = "bind", value_name = "SPEC")]
    pub binds: Vec<String>,
    /// Extra guest environment variable KEY=VAL (repeatable).
    #[arg(long = "env", value_name = "KEY=VAL")]
    pub env: Vec<String>,
    /// Guest user: name in guest /etc/passwd, numeric uid, or root (default).
    #[arg(long, value_name = "USER")]
    pub user: Option<String>,
    /// Seccomp profile: strict|default|permissive|off (default: config).
    #[arg(long, value_name = "PROFILE")]
    pub seccomp: Option<String>,
    /// Run without overlayfs in namespace mode (bind writable rootfs).
    #[arg(long)]
    pub no_overlay: bool,
    /// Create a private network namespace (loopback only; needs namespaces).
    #[arg(long)]
    pub netns: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn parses_run_with_hyphen_command() {
        let cli = Cli::try_parse_from([
            "rustoot", "run", "alpine", "--", "apt", "-y", "install", "curl",
        ])
        .unwrap();
        match cli.command {
            Command::Run(a) => {
                assert_eq!(a.distro, "alpine");
                assert_eq!(a.command, vec!["apt", "-y", "install", "curl"]);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parses_snapshot_create() {
        let cli = Cli::try_parse_from([
            "rustoot", "snapshot", "create", "debian", "before-apt",
        ])
        .unwrap();
        match cli.command {
            Command::Snapshot { action: SnapshotAction::Create { distro, name } } => {
                assert_eq!(distro, "debian");
                assert_eq!(name, "before-apt");
            }
            _ => panic!("expected snapshot create"),
        }
    }
}
