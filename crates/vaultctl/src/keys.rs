//! Security key enrollment, removal and consent settings.

use crate::output;
use crate::output::{short, table, time};

use crate::session::{Failure, Result, Session};
use clap::Subcommand;
use vaultd_proto::client::unexpected;
use vaultd_proto::token::{DeviceInfo, KeyChoices};
use vaultd_proto::{ById, Call, Credential, KeyAdd, Reply, SetKeyConsent};

#[derive(Subcommand)]
pub(super) enum KeyCommand {
    /// Inspect an enrolled key
    Show { key: String },
    /// List enrolled keys
    List,
    /// List connected FIDO2 devices and their current paths
    Devices,
    /// Register and verify a credential on the same security key
    Add {
        /// New device (nod, yubikey, exact model, or a path from key devices)
        #[arg(long)]
        device: Option<String>,
        /// Enrolled device authorizing the change, independent of the new key
        #[arg(long, conflicts_with = "recovery")]
        approve_with: Option<String>,
        /// Prove ownership with the recovery code if the enrolled keys are lost
        #[arg(long)]
        recovery: bool,
        /// Name for the key. Defaults to what the key calls itself
        #[arg(long, conflicts_with = "name", hide = true)]
        label: Option<String>,
        name: Option<String>,
    },
    /// Check that a key is enrolled
    Test {
        /// Only ask this device
        #[arg(long)]
        device: Option<String>,
    },
    /// Check whether an enrolled security key is plugged in right now (for PAM)
    #[command(hide = true)]
    Probe,
    /// Verify a live security key touch and unlock the store in one step (for PAM)
    #[command(hide = true)]
    Auth {
        /// Relay security key choices to an interactive PAM conversation
        #[arg(long, conflicts_with = "polkit")]
        picker: bool,
        #[arg(long, hide = true)]
        polkit: bool,
    },
    /// Verify a key for PAM without opening the vault.
    #[command(hide = true)]
    Verify {
        #[arg(long, hide = true)]
        polkit: bool,
    },
    /// Remove a key
    #[command(name = "delete", alias = "rm")]
    Rm {
        /// Choose which enrolled key approves removal
        #[arg(long, conflicts_with = "recovery")]
        approve_with: Option<String>,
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
                device,
                approve_with,
            } => Some(format!(
                "key add{}{}{}{}",
                name.as_ref()
                    .or(label.as_ref())
                    .map(|n| format!(" {n}"))
                    .unwrap_or_default(),
                device
                    .as_ref()
                    .map(|d| format!(" --device {d}"))
                    .unwrap_or_default(),
                approve_with
                    .as_ref()
                    .map(|d| format!(" --approve-with {d}"))
                    .unwrap_or_default(),
                if *recovery { " --recovery" } else { "" }
            )),
            Self::Rm {
                key,
                recovery,
                approve_with,
            } => Some(format!(
                "key delete {key}{}{}",
                approve_with
                    .as_ref()
                    .map(|d| format!(" --approve-with {d}"))
                    .unwrap_or_default(),
                if *recovery { " --recovery" } else { "" }
            )),
            _ => None,
        }
    }
}

fn devices(session: &mut Session) -> Result<Vec<DeviceInfo>> {
    match session.call(Call::KeyDevices)? {
        Reply::KeyDevices(devices) => Ok(devices),
        other => Err(unexpected(&other).into()),
    }
}

fn choices(session: &mut Session) -> Result<KeyChoices> {
    match session.call(Call::KeyChoices)? {
        Reply::KeyChoices(choices) => Ok(choices),
        other => Err(unexpected(&other).into()),
    }
}

fn describe(d: &DeviceInfo) -> String {
    format!(
        "{} ({})",
        output::plain(d.kind.name(&d.product)),
        d.kind.label()
    )
}

fn choose(devices: &[DeviceInfo], enrolled: &[DeviceInfo]) -> Result<String> {
    use std::io::{BufRead, BufReader, Write};
    if crate::interaction::options().no_input {
        return Err(Failure::approval());
    }
    let mut tty = crate::interaction::terminal().map_err(|_| {
        Failure::new("several keys are connected. Run vaultctl key devices and specify --device")
    })?;
    writeln!(tty, "Choose a security key")?;
    for (index, d) in devices.iter().enumerate() {
        let known = if enrolled.iter().any(|e| e.path == d.path) {
            "  (enrolled model)"
        } else {
            ""
        };
        writeln!(
            tty,
            "  {}  {}  {}{}",
            index + 1,
            describe(d),
            output::plain(&d.path),
            known
        )?;
    }
    write!(tty, "Key [1–{}]  ", devices.len())?;
    tty.flush()?;
    let mut line = String::new();
    BufReader::new(tty).read_line(&mut line)?;
    line.trim()
        .parse::<usize>()
        .ok()
        .and_then(|n| n.checked_sub(1))
        .and_then(|n| devices.get(n))
        .map(|d| d.path.clone())
        .ok_or_else(|| Failure::new("cancelled"))
}

/// Explicit selectors always win. Otherwise use the daemon's preferred
/// endpoint. Keep a PIN retry on the same endpoint.
pub(super) fn approval_target(
    session: &mut Session,
    requested: Option<&str>,
) -> Result<(Option<String>, String)> {
    if crate::interaction::options().no_input {
        return Err(Failure::approval());
    }
    if let Some(id) = requested {
        let options = devices(session)?;
        let mut results = options.iter().filter(|d| d.matches(id));
        let current = results.next().ok_or_else(|| {
            Failure::new("requested key is unavailable. Run vaultctl key devices")
        })?;
        if results.next().is_some() {
            return Err(Failure::new(
                "multiple devices match. Choose a path from vaultctl key devices",
            ));
        }
        return Ok((Some(id.to_owned()), describe(current)));
    }
    let options = choices(session)?;
    let path = match options.selected.as_ref() {
        Some(path) => path.clone(),
        None if options.devices.is_empty() => return Ok((None, "an enrolled security key".into())),
        None => choose(&options.devices, &[])?,
    };
    let d = options
        .devices
        .iter()
        .find(|d| d.path == path)
        .ok_or_else(|| Failure::new("key disconnected"))?;
    Ok((Some(path), describe(d)))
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

pub(super) fn run(session: &mut Session, mut command: KeyCommand) -> Result<()> {
    let mut chosen = None;
    // Registration is an explicit choice, independent of the last successful approval.
    if let KeyCommand::Add { device, .. } = &mut command {
        let live = devices(session)?;
        if let Some(selector) = device.as_deref() {
            let mut matching = live.into_iter().filter(|d| d.matches(selector));
            chosen = Some(matching.next().ok_or_else(|| {
                Failure::new("requested key is unavailable. Run vaultctl key devices")
            })?);
            if matching.next().is_some() {
                return Err(Failure::new(
                    "multiple devices match. Use the current path from vaultctl key devices",
                ));
            }
        } else if live.len() > 1 {
            let path = choose(&live, &choices(session)?.devices)?;
            chosen = live.into_iter().find(|d| d.path == path);
            *device = Some(path);
        } else if let Some(only) = live.into_iter().next() {
            *device = Some(only.path.clone());
            chosen = Some(only);
        }
    }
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
        KeyCommand::Devices => {
            let devices = devices(session)?;
            if output::structured() {
                return output::json(&devices);
            }
            let rows = devices
                .into_iter()
                .map(|d| {
                    vec![
                        d.path,
                        d.kind.name(&d.product).to_string(),
                        d.kind.label().into(),
                    ]
                })
                .collect::<Vec<_>>();
            table(
                &["PATH", "DEVICE", "VERIFICATION"],
                &rows,
                "No FIDO2 devices connected.",
            );
        }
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
                        k.kind.name(&k.product).to_string(),
                        k.kind.label().into(),
                        time(k.added)
                            .split_whitespace()
                            .next()
                            .unwrap_or("-")
                            .into(),
                        k.last_used.map(time).unwrap_or_else(|| "-".into()),
                    ]
                })
                .collect::<Vec<_>>();
            table(
                &[
                    "KEY",
                    "NAME",
                    "DEVICE",
                    "VERIFICATION",
                    "ADDED",
                    "LAST USED",
                ],
                &rows,
                "",
            );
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
                ("Device", k.kind.name(&k.product).to_string()),
                ("Verification", k.kind.label().into()),
                ("Model", k.product.clone()),
                ("AAGUID", k.aaguid.clone()),
                ("Added", time(k.added)),
                ("Last used", time(k.last_used.unwrap_or(0))),
            ])
        }
        KeyCommand::Test { device } => {
            let k = session.verify_key(device.as_deref())?;
            println!("{}  {}", short(k.id), output::plain(&k.label))
        }
        KeyCommand::Probe => {
            session.call(Call::KeyPresent)?;
        }
        KeyCommand::Auth { picker: true, .. } => crate::pam_picker::authenticate(session)?,
        KeyCommand::Auth { polkit, .. } => session.pam_key_auth(false, polkit)?,
        KeyCommand::Verify { polkit } => session.pam_key_auth(true, polkit)?,
        KeyCommand::Add {
            label,
            name,
            device,
            approve_with,
            ..
        } => {
            let label = name.or(label).unwrap_or_default();
            session.approve_with(approve_with.as_deref())?;
            let target = chosen
                .as_ref()
                .map(describe)
                .or_else(|| device.as_deref().map(output::plain))
                .unwrap_or_else(|| "the new key".into());
            let prompt =
                if target.eq_ignore_ascii_case("nod") || chosen.is_some_and(|d| d.kind.is_nod()) {
                    "Open nod. Approve once to register, then again to verify.".into()
                } else {
                    format!("Use {target} to register, then verify on the same device.")
                };
            session
                .with_key(
                    &prompt,
                    |pin| {
                        let add = KeyAdd {
                            label: label.clone(),
                            pin,
                        };
                        match &device {
                            Some(device) => Call::KeyAddOn {
                                device: device.clone(),
                                add,
                            },
                            None => Call::KeyAdd(add),
                        }
                    },
                    |reply| match reply {
                        Reply::Key(key) => Some(key),
                        _ => None,
                    },
                )
                .map(|key| {
                    println!(
                        "Added {} ({}) on {}.",
                        output::plain(&key.label),
                        short(key.id),
                        output::plain(&key.product)
                    )
                })?;
        }
        KeyCommand::Rm {
            key,
            approve_with,
            recovery,
        } => {
            let keys = list(session)?;
            let selected = resolve(&keys.keys, &key)?;
            if !session.supplied() {
                crate::interaction::confirm(&format!(
                    "Remove {} on {} ({})?",
                    output::plain(&selected.label),
                    output::plain(selected.kind.name(&selected.product)),
                    short(selected.id)
                ))?
            }
            let mut approver = approve_with;
            if !recovery && approver.is_none() && keys.touch {
                let options = choices(session)?;
                if let Some(other) = options.devices.iter().find(|d| {
                    d.product != selected.product
                        && !(d.kind.is_nod() && selected.kind.is_nod())
                        && keys
                            .keys
                            .iter()
                            .any(|k| k.id != selected.id && k.product == d.product)
                }) {
                    approver = Some(other.path.clone());
                }
            }
            session.approve_with(approver.as_deref())?;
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
