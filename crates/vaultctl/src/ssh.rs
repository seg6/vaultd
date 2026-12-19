//! SSH agent paths and ssh-add work without opening a vaultctl connection.

use crate::output::{self, short, table};
use crate::resolve::named;
use crate::session::{Failure, Result, Session};
use clap::Subcommand;
use std::path::{Path, PathBuf};
use vaultd_proto::client::unexpected;
use vaultd_proto::{ById, Call, Reply, SshGenerate, SshKeyInfo};

#[derive(Subcommand)]
pub(super) enum SshCommand {
    /// List SSH keys
    List {
        /// Print only the public keys, one per line, in the format of
        /// `authorized_keys`
        #[arg(long)]
        public: bool,
    },
    /// Generate a new key inside vaultd and print the public key
    Generate {
        /// Name for the key
        #[arg(long, hide = true, conflicts_with = "name")]
        label: Option<String>,
        #[arg(required_unless_present = "label")]
        name: Option<String>,
    },
    /// Add existing private key files to vaultd (runs `ssh-add`)
    Add {
        /// Private key files
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Inspect a public key
    Show { key: String },
    /// Delete a key
    #[command(name = "delete", alias = "rm")]
    Rm {
        /// Key id or label
        key: String,
    },
    /// Print the path of the SSH agent socket, the value for SSH_AUTH_SOCK
    Socket,
}

fn ssh_keys(session: &mut Session) -> Result<Vec<SshKeyInfo>> {
    match session.request(|| Call::SshList)? {
        Reply::SshKeys(keys) => Ok(keys),
        other => Err(unexpected(&other).into()),
    }
}

pub(super) fn run(
    command: SshCommand,
    socket: &Path,
    connect: impl FnOnce() -> Result<Session>,
) -> Result<()> {
    match command {
        SshCommand::Socket => {
            println!("{}", vaultd_proto::agent_socket_beside(socket).display());
        }
        // The key goes from `ssh-add` to the core's agent socket and not
        // through this program. A locked store is opened at the prompt.
        SshCommand::Add { files } => {
            use std::os::unix::process::CommandExt;
            let err = std::process::Command::new("ssh-add")
                .arg("--")
                .args(files)
                .env("SSH_AUTH_SOCK", vaultd_proto::agent_socket_beside(socket))
                .exec();
            return Err(Failure::message(format!("cannot run ssh-add: {err}")));
        }
        SshCommand::List { public: true } => {
            for key in ssh_keys(&mut connect()?)? {
                println!("{} {}", key.public, key.label);
            }
        }
        SshCommand::List { public: false } => {
            let keys = ssh_keys(&mut connect()?)?;
            if output::structured() {
                return output::json(&keys);
            }
            let ids = output::identifiers(keys.iter().map(|k| k.id));
            let rows = keys
                .into_iter()
                .map(|k| vec![ids[&k.id].clone(), k.label, k.algorithm])
                .collect::<Vec<_>>();
            table(&["KEY", "NAME", "TYPE"], &rows, "");
        }
        SshCommand::Show { key } => {
            let keys = ssh_keys(&mut connect()?)?;
            let id = named(
                &key,
                keys.iter().map(|k| (k.id, k.label.as_str())),
                "SSH key",
            )?;
            let k = keys
                .iter()
                .find(|k| k.id == id)
                .ok_or_else(|| Failure::new("unknown SSH key"))?;
            if output::structured() {
                return output::json(k);
            }
            output::fields(&[
                ("Name", k.label.clone()),
                ("Key", id.to_string()),
                ("Fingerprint", k.fingerprint.clone()),
                ("Public key", k.public.clone()),
            ]);
        }
        SshCommand::Generate { label, name } => {
            let label = label
                .or(name)
                .ok_or_else(|| Failure::new("expected a key name"))?;
            let make = || {
                Call::SshGenerate(SshGenerate {
                    label: label.clone(),
                })
            };
            match connect()?.request(make)? {
                Reply::SshKey(key) => println!("{} {}", key.public, key.label),
                other => return Err(unexpected(&other).into()),
            }
        }
        SshCommand::Rm { key } => {
            let mut session = connect()?;
            let keys = ssh_keys(&mut session)?;
            let id = named(
                &key,
                keys.iter().map(|k| (k.id, k.label.as_str())),
                "SSH key",
            )?;
            let selected = keys
                .iter()
                .find(|k| k.id == id)
                .ok_or_else(|| Failure::new("unknown SSH key"))?;
            if !session.supplied() {
                crate::interaction::confirm(&format!(
                    "Delete SSH key {} ({})?",
                    output::plain(&selected.label),
                    short(id)
                ))?
            }
            session.request(|| Call::DeleteItem(ById { id }))?;
        }
    }
    Ok(())
}
