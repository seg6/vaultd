//! Global CLI options, top-level commands and help formatting.

use clap::{Parser, Subcommand};
use std::path::PathBuf;

use crate::{
    access::{ConsentCommand, GrantCommand, PolicyCommand},
    apps,
    audit::AuditCommand,
    collections::CollectionCommand,
    execute::Run,
    items::ItemCommand,
    keys::KeyCommand,
    ssh::SshCommand,
    store::{RecoveryCommand, Unlock},
};

/// How help and usage errors look on a terminal.
const STYLES: clap::builder::Styles = {
    use clap::builder::styling::{AnsiColor, Style};
    clap::builder::Styles::styled()
        .header(Style::new().bold())
        .usage(Style::new().bold())
        .literal(AnsiColor::Cyan.on_default())
        .placeholder(AnsiColor::Green.on_default())
        .error(AnsiColor::Red.on_default().bold())
        .valid(AnsiColor::Green.on_default())
        .invalid(AnsiColor::Yellow.on_default())
};

/// The heading of the options every command takes.
const GLOBAL: &str = "Global options";

const GROUPS: &[(&str, &[&str])] = &[
    (
        "Inspect",
        &[
            "status", "app", "item", "access", "request", "audit", "whoami",
        ],
    ),
    ("Use", &["lock", "unlock", "run"]),
    (
        "Manage",
        &["collection", "key", "ssh", "policy", "passwd", "recovery"],
    ),
    (
        "Maintain",
        &[
            "init",
            "setup",
            "doctor",
            "check",
            "export",
            "import",
            "completions",
        ],
    ),
];

pub(super) fn command() -> clap::Command {
    use clap::CommandFactory;
    use std::fmt::Write;

    let cmd = Cli::command();
    let heading = STYLES.get_header();
    let literal = STYLES.get_literal();
    let mut template = String::from("{about}\n\n{usage-heading} {usage}\n");
    for &(title, names) in GROUPS {
        let _ = writeln!(template, "\n{heading}{title}{heading:#}");
        for name in names {
            if let Some(about) = cmd.find_subcommand(name).and_then(|sub| sub.get_about()) {
                let _ = writeln!(template, "  {literal}{name:14}{literal:#}{about}");
            }
        }
    }
    let _ = writeln!(template, "\n{heading}Options{heading:#}");
    template.push_str("{options}\n\nRun 'vaultctl <command> --help' for details.\n");
    cmd.help_template(template)
        .color(if crate::output::colour_out() {
            clap::ColorChoice::Always
        } else {
            clap::ColorChoice::Never
        })
}

#[derive(Parser)]
#[command(
    name = "vaultctl",
    version,
    about = "Manage secrets and application access with vaultd",
    styles = STYLES,
    term_width = 80,
    disable_help_subcommand = true
)]
pub(super) struct Cli {
    /// Path of the vaultd socket
    #[arg(long, global = true, value_name = "PATH", help_heading = GLOBAL)]
    pub(super) socket: Option<PathBuf>,

    /// Manage a system vault as root by user name or uid
    #[arg(long, global = true, value_name = "USER", help_heading = GLOBAL)]
    pub(super) owner: Option<String>,

    /// Read passwords from a file descriptor, one per line
    #[arg(long, global = true, value_name = "FD", help_heading = GLOBAL)]
    pub(super) password_fd: Option<i32>,

    #[command(subcommand)]
    pub(super) command: Option<Command>,
    /// Return a structured result
    #[arg(long, global = true, help_heading = GLOBAL)]
    pub(super) json: bool,
    /// Never ask for input or a security key gesture
    #[arg(long, global = true, help_heading = GLOBAL)]
    pub(super) no_input: bool,
    /// Write the recovery code to a private descriptor
    #[arg(long, global = true, value_name = "FD", help_heading = GLOBAL)]
    pub(super) recovery_fd: Option<i32>,
}

#[derive(Subcommand)]
pub(super) enum Command {
    /// Create a vault and save its recovery code
    Init,
    /// Show vault state, approval method and item counts (default)
    Status,
    /// Show how vaultd identifies this program
    Whoami {
        #[arg(short, long)]
        verbose: bool,
    },
    /// Unlock the store
    Unlock(Unlock),
    /// Lock the store
    Lock,
    /// Change the store password
    Passwd {
        /// Use the recovery code instead of the old password
        #[arg(long)]
        recovery: bool,
    },
    /// Replace the recovery code
    Recovery {
        #[command(subcommand)]
        command: Option<RecoveryCommand>,
    },
    /// Inspect application ownership, grants and recent activity
    #[command(name = "app", alias = "apps")]
    Apps {
        #[command(subcommand)]
        command: Option<apps::Command>,
    },
    /// Manage collections
    Collection {
        #[command(subcommand)]
        command: Option<CollectionCommand>,
    },
    /// Add, find, read and delete items
    Item {
        #[command(subcommand)]
        command: Option<ItemCommand>,
    },
    /// Manage the SSH keys that vaultd signs with
    Ssh {
        #[command(subcommand)]
        command: Option<SshCommand>,
    },
    /// Answer pending consent requests
    #[command(name = "request", alias = "consent")]
    Consent {
        #[command(subcommand)]
        command: Option<ConsentCommand>,
    },
    /// Manage security keys and approval
    #[command(
        alias = "keys",
        after_help = "System mode requires admin approval for key changes."
    )]
    Key {
        #[command(subcommand)]
        command: Option<KeyCommand>,
    },
    /// Inspect, check and revoke application permissions
    #[command(name = "access", alias = "grant")]
    Grant {
        #[command(subcommand)]
        command: Option<GrantCommand>,
    },
    /// Show or replace the access policy
    Policy {
        #[command(subcommand)]
        command: Option<PolicyCommand>,
    },
    /// Read and verify the audit log
    Audit {
        #[command(subcommand)]
        command: Option<AuditCommand>,
        #[command(flatten)]
        filter: crate::audit::Filter,
    },
    /// Pass secrets to a command through its environment or stdin
    ///
    /// Asks for the store password every time, so it does not suit
    /// unattended jobs.
    Run(Run),
    /// Verify that every item and the audit log can be read
    Check,
    /// Print a shell completion script
    Completions {
        /// The shell to write completions for
        shell: clap_complete::Shell,
    },
    /// Set up the desktop keyring or undo setup
    ///
    /// Imports the keyring that provides the Secret Service now, stops it
    /// from starting again, starts vaultd in its place and points the
    /// Flatpak portal at vaultd. It shows what it will change and asks
    /// first. What needs root it only explains.
    Setup {
        /// Reverse what earlier runs of setup changed
        #[arg(long, conflicts_with_all = ["dry_run", "skip_import", "allow_known"])]
        undo: bool,
        /// Show what would change, and change nothing
        #[arg(long)]
        dry_run: bool,
        /// Go ahead without asking
        #[arg(long, short = 'y')]
        yes: bool,
        /// Leave the current keyring's items where they are
        #[arg(long)]
        skip_import: bool,
        /// Grant known browsers access to their own imported keys without
        /// asking about each one
        #[arg(long)]
        allow_known: bool,
    },
    /// Check the installation and report problems
    Doctor {
        /// Check the D-Bus at this address instead of the session bus
        #[arg(long, value_name = "ADDRESS")]
        bus: Option<String>,
        /// List every check, with an explanation of each finding
        #[arg(short, long)]
        verbose: bool,
    },
    /// Export an encrypted backup or plain JSON
    Export {
        /// Output file. With --plain, `-` means standard output
        file: PathBuf,
        /// Write readable JSON with every secret unencrypted, to move to
        /// another tool or to inspect the store
        #[arg(long)]
        plain: bool,
        /// Encrypt the backup with a separate passphrase instead of the
        /// store password
        #[arg(long, conflicts_with = "plain")]
        passphrase: bool,
    },
    /// Import items from a backup or another keyring
    ///
    /// Only what the store does not have yet is added. Nothing is
    /// overwritten.
    Import {
        /// The backup file
        #[arg(required_unless_present = "from_secret_service")]
        file: Option<PathBuf>,
        /// Ask for the backup's passphrase without trying the store
        /// password first
        #[arg(long)]
        passphrase: bool,
        /// Do not import grants, so every program has to ask again
        #[arg(long)]
        no_permissions: bool,
        /// Import from the keyring that currently provides the Secret
        /// Service (GNOME Keyring, KWallet, KeePassXC and others)
        #[arg(long, conflicts_with_all = ["file", "passphrase", "no_permissions"])]
        from_secret_service: bool,
        /// D-Bus address of that keyring's bus, if it is not the session
        /// bus
        #[arg(long, value_name = "ADDRESS", requires = "from_secret_service")]
        bus: Option<String>,
        /// Grant known browsers access to their own imported keys without
        /// asking about each one
        #[arg(long, requires = "from_secret_service")]
        allow_known: bool,
    },
}

impl Command {
    pub fn admin(&self) -> Option<String> {
        match self {
            Self::Key { command: Some(cmd) } => cmd.admin(),
            Self::Grant {
                command: Some(GrantCommand::Add { .. } | GrantCommand::Grant { .. }),
            } => Some("access grant".into()),
            Self::Policy {
                command: Some(PolicyCommand::Set { .. }),
            } => Some("policy set".into()),
            Self::Apps {
                command: Some(apps::Command::ApproveUpdate { .. }),
            } => Some("app approve-update".into()),
            Self::Item {
                command:
                    Some(ItemCommand::Connect { read: Some(_), .. } | ItemCommand::Assign { .. }),
            } => Some("item permissions".into()),
            Self::Export { .. } => Some("export".into()),
            Self::Import { .. } => Some("import".into()),
            _ => None,
        }
    }

    pub fn purpose(&self) -> &'static str {
        match self {
            Self::Apps {
                command: Some(apps::Command::Inspect { .. }),
            } => "inspect this application",
            Self::Apps {
                command: Some(apps::Command::ApproveUpdate { .. }),
            } => "approve this update",
            Self::Apps { .. } => "inspect applications",
            Self::Item {
                command: None | Some(ItemCommand::List { .. } | ItemCommand::Search { .. }),
            } => "list items",
            Self::Item {
                command: Some(ItemCommand::Show { .. }),
            } => "inspect this item",
            Self::Item {
                command: Some(ItemCommand::Create { .. }),
            } => "create a personal item",
            Self::Item {
                command: Some(ItemCommand::Connect { .. }),
            } => "detect a lookup",
            Self::Key {
                command: Some(KeyCommand::Test { .. }),
            } => "test it",
            Self::Policy {
                command: Some(PolicyCommand::Set { .. }),
            } => "replace the policy",
            Self::Policy { .. } => "inspect policy",
            Self::Recovery { .. } => "rotate the recovery code",
            Self::Passwd { .. } => "change the vault password",
            Self::Grant {
                command: Some(GrantCommand::Check { .. }),
            } => "check access",
            Self::Grant {
                command: None | Some(GrantCommand::List { .. } | GrantCommand::Show { .. }),
            } => "inspect permissions",
            Self::Ssh {
                command: Some(SshCommand::Rm { .. }),
            } => "delete this SSH key",
            Self::Export { .. } => "export the vault",
            Self::Import { .. } => "import into the vault",
            Self::Run(_) => "run this command with secrets",
            _ => "approve this operation",
        }
    }

    pub fn structured(&self) -> bool {
        matches!(
            self,
            Self::Status
                | Self::Whoami { .. }
                | Self::Apps {
                    command: None
                        | Some(apps::Command::List { .. } | apps::Command::Inspect { .. })
                }
                | Self::Item {
                    command: None
                        | Some(
                            ItemCommand::List { .. }
                                | ItemCommand::Show { .. }
                                | ItemCommand::Search { .. }
                        )
                }
                | Self::Collection {
                    command: None | Some(CollectionCommand::List)
                }
                | Self::Grant {
                    command: None
                        | Some(
                            GrantCommand::Check { .. }
                                | GrantCommand::List { .. }
                                | GrantCommand::Show { .. }
                        )
                }
                | Self::Key {
                    command: None
                        | Some(
                            KeyCommand::List
                                | KeyCommand::Devices
                                | KeyCommand::Show { .. }
                                | KeyCommand::Consent { setting: None, .. }
                        )
                }
                | Self::Policy {
                    command: None | Some(PolicyCommand::Summary)
                }
                | Self::Ssh {
                    command: None
                        | Some(SshCommand::List { public: false } | SshCommand::Show { .. })
                }
                | Self::Consent {
                    command: None | Some(ConsentCommand::List | ConsentCommand::Show { .. })
                }
                | Self::Audit {
                    command: None | Some(AuditCommand::Tail { .. } | AuditCommand::Show { .. }),
                    ..
                }
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_describes_every_public_command_once() {
        let mut cmd = command();
        let help = cmd.render_long_help().to_string();
        assert!(help.is_ascii() && !help.contains('\x1b'));
        assert!(help.lines().all(|l| l.len() <= 80 && l.trim_end() == l));
        for sub in cmd.get_subcommands().filter(|s| !s.is_hide_set()) {
            let name = sub.get_name();
            let about = sub.get_about().unwrap();
            let line = format!("  {name:14}{about}");
            assert_eq!(help.lines().filter(|l| *l == line).count(), 1, "{name}");
        }
        for option in cmd.get_arguments().filter(|arg| arg.is_global_set()) {
            assert!(help.contains(&format!("--{}", option.get_long().unwrap())));
        }
    }
}
