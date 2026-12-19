//! Security key enrollment, removal and consent settings.

use crate::output;
use crate::output::{short, table, time};

use crate::session::{Failure, Result, Session};
use clap::Subcommand;
use vaultd_proto::client::unexpected;
use vaultd_proto::{ById, Call, Credential, KeyAdd, Reply, SetKeyConsent};

#[derive(Subcommand)]
pub(super) enum KeyCommand {
    /// Inspect an enrolled key
    Show { key: String },
    /// List enrolled keys
    List,
    /// Add a security key. It takes two touches
    Add {
        /// Prove ownership with the recovery code if the enrolled keys are lost
        #[arg(long)]
        recovery: bool,
        /// Name for the key. Defaults to what the key calls itself
        #[arg(long, conflicts_with = "name", hide = true)]
        label: Option<String>,
        name: Option<String>,
    },
    /// Touch a key to check that it is one of the store's
    Test,
    /// Remove a key
    #[command(name = "delete", alias = "rm")]
    Rm {
        /// Prove ownership with the recovery code if the enrolled keys are lost
        #[arg(long)]
        recovery: bool,
        /// Key id or label
        key: String,
    },
    /// Show or change the approval method
    #[command(name = "approval", alias = "consent")]
    Consent {
        /// Prove ownership with the recovery code if the enrolled keys are lost
        #[arg(long)]
        recovery: bool,
        #[arg(value_enum)]
        setting: Option<OnOff>,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub(super) enum OnOff {
    #[value(name = "touch", alias = "on")]
    On,
    #[value(name = "password", alias = "off")]
    Off,
}

impl KeyCommand {
    pub fn admin(&self) -> Option<String> {
        match self {
            Self::Add {
                name,
                label,
                recovery,
            } => Some(format!(
                "key add{}{}",
                name.as_ref()
                    .or(label.as_ref())
                    .map(|n| format!(" {n}"))
                    .unwrap_or_default(),
                if *recovery { " --recovery" } else { "" }
            )),
            Self::Rm { key, recovery } => Some(format!(
                "key delete {key}{}",
                if *recovery { " --recovery" } else { "" }
            )),
            _ => None,
        }
    }
}

fn list(session: &mut Session) -> Result<vaultd_proto::KeysReply> {
    match session.request(|| Call::KeyList)? {
        Reply::Keys(keys) => Ok(keys),
        other => Err(unexpected(&other).into()),
    }
}

fn resolve<'a>(keys: &'a [vaultd_proto::KeyInfo], key: &str) -> Result<&'a vaultd_proto::KeyInfo> {
    let id = crate::resolve::named(
        key,
        keys.iter().map(|k| (k.id, k.label.as_str())),
        "security key",
    )?;
    keys.iter()
        .find(|k| k.id == id)
        .ok_or_else(|| Failure::new("unknown security key"))
}

pub(super) fn run(session: &mut Session, command: KeyCommand) -> Result<()> {
    if let KeyCommand::Consent { setting, recovery } = &command {
        let Reply::Status(status) = session.call(Call::Status)? else {
            return Err(Failure::new("status unavailable"));
        };
        let Some(setting) = setting else {
            if *recovery {
                return Err(Failure::new("--recovery requires a new setting"));
            }
            if status.state != vaultd_proto::StoreState::Unlocked {
                return Err(Failure::new("unlock the vault to see its approval setting"));
            }
            let mode = if status.touch {
                "security key"
            } else {
                "password"
            };
            if output::structured() {
                return output::json(&mode);
            }
            println!("{mode}");
            return Ok(());
        };
        let touch = matches!(setting, OnOff::On);
        if status.state == vaultd_proto::StoreState::Unlocked && status.touch == touch {
            return Ok(());
        }
        let method = if touch { "touch" } else { "password" };
        session.require_admin(
            &format!(
                "key approval {method}{}",
                if *recovery { " --recovery" } else { "" }
            ),
            !session.supplied() && !session.custom_target,
        )?;
        if status.keys == 0 && touch {
            return Err(Failure::new("enroll a security key first"));
        }
    }
    if matches!(
        &command,
        KeyCommand::Add { recovery: true, .. }
            | KeyCommand::Rm { recovery: true, .. }
            | KeyCommand::Consent { recovery: true, .. }
    ) {
        let code = session.password("Recovery code")?;
        session.unlock(Credential::Recovery(code))?;
    }
    match command {
        KeyCommand::List => {
            let keys = list(session)?.keys;
            if output::structured() {
                return output::json(&keys);
            }
            let ids = output::identifiers(keys.iter().map(|k| k.id));
            let rows = keys
                .into_iter()
                .map(|k| {
                    vec![
                        ids[&k.id].clone(),
                        k.label,
                        time(k.added)
                            .split_whitespace()
                            .next()
                            .unwrap_or("-")
                            .into(),
                        k.last_used.map(time).unwrap_or_else(|| "-".into()),
                    ]
                })
                .collect::<Vec<_>>();
            table(&["KEY", "NAME", "ADDED", "LAST USED"], &rows, "");
        }
        KeyCommand::Show { key } => {
            let keys = list(session)?;
            let k = resolve(&keys.keys, &key)?;
            if output::structured() {
                return output::json(k);
            }
            output::fields(&[
                ("Name", k.label.clone()),
                ("Key", k.id.to_string()),
                ("Model", k.product.clone()),
                ("AAGUID", k.aaguid.clone()),
                ("Added", time(k.added)),
                ("Last used", time(k.last_used.unwrap_or(0))),
            ])
        }
        KeyCommand::Test => {
            let k = session.touch_key()?;
            println!("{}  {}", short(k.id), output::plain(&k.label))
        }
        KeyCommand::Add { label, name, .. } => {
            let label = name.or(label).unwrap_or_default();
            session.elevate()?;
            session.with_key(
                "Touch the new key to register it, then again to verify it.",
                |pin| {
                    Call::KeyAdd(KeyAdd {
                        label: label.clone(),
                        pin,
                    })
                },
                |reply| matches!(reply, Reply::Key(_)).then_some(()),
            )?;
        }
        KeyCommand::Rm { key, .. } => {
            let keys = list(session)?;
            let selected = resolve(&keys.keys, &key)?;
            if !session.supplied() {
                crate::interaction::confirm(&format!(
                    "Remove {} ({})?",
                    output::plain(&selected.label),
                    short(selected.id)
                ))?
            }
            session.elevate()?;
            session.call_fresh(|| Call::KeyRemove(ById { id: selected.id }), None)?;
        }
        KeyCommand::Consent { setting, .. } => {
            session.elevate()?;
            let touch = matches!(setting, Some(OnOff::On));
            if touch && !session.supplied() {
                crate::interaction::prompt(
                    "Keep a spare key or your recovery code in case you lose this key.",
                )?;
                crate::interaction::confirm("Require a security key for approvals?")?;
            }
            session.call_fresh(|| Call::SetKeyConsent(SetKeyConsent { touch }), None)?;
        }
    }
    Ok(())
}
