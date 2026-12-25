//! Store initialization, authentication, lock and password recovery.

use crate::output;
use crate::output::{fields, word};
use crate::session::{Failure, Result, Session};
use clap::Subcommand;
use vaultd_proto::client::unexpected;
use vaultd_proto::{Call, Credential, Init, Reply, SetPassword, StoreState};

#[derive(Subcommand)]
pub(super) enum RecoveryCommand {
    /// Make a new recovery code and print it; the old one stops working
    Rotate,
}

pub(super) fn init(session: &mut Session) -> Result<()> {
    if session.hello.state != StoreState::Uninitialised {
        return Err(Failure::new("a store already exists"));
    }
    initialize(session, false)
}

pub fn initialize(session: &mut Session, present: bool) -> Result<()> {
    let sink = crate::interaction::Recovery::prepare(false)?;
    let password = session.new_password("New vault password")?;
    let copy = present.then(|| vaultd_proto::Secret::new(password.expose().to_vec()));
    match session.recovery_change(Call::Init(Init { password }))? {
        Reply::Init(init) => sink.deliver(init.recovery_code)?,
        other => return Err(unexpected(&other).into()),
    }
    if let Some(copy) = copy {
        session.present(copy)?;
    }
    Ok(())
}

pub(super) fn status(session: &mut Session) -> Result<()> {
    match session.call(Call::Status)? {
        Reply::Status(s) => {
            let approval = (s.state == StoreState::Unlocked).then_some(if s.touch {
                "security key"
            } else {
                "password"
            });
            if output::structured() {
                return output::json(
                    &serde_json::json!({"state":s.state,"mode":s.mode,"approval":approval,"items":s.items,"collections":s.collections,"keys":s.keys}),
                );
            }
            let mut rows = vec![("Vault", word(s.state)), ("Mode", word(s.mode))];
            if let Some(method) = approval {
                rows.extend([
                    ("Approval", method.into()),
                    ("Items", s.items.to_string()),
                    ("Collections", s.collections.to_string()),
                    ("Security keys", s.keys.to_string()),
                ]);
            }
            fields(&rows);
        }
        other => return Err(unexpected(&other).into()),
    }
    Ok(())
}

pub(super) fn whoami(session: &mut Session, verbose: bool) -> Result<()> {
    match session.call(Call::Whoami)? {
        Reply::Whoami(subject) => {
            if output::structured() {
                return output::json(&subject);
            }
            if verbose {
                output::subject(&subject)
            } else {
                let mut pairs = vec![
                    ("Program", output::program(&subject)),
                    ("Executable", subject.exe.clone()),
                ];
                if subject.class == vaultd_proto::Class::Interpreter {
                    pairs.extend([
                        ("Identity", "process only".into()),
                        ("Reason", "General-purpose client".into()),
                    ])
                } else {
                    pairs.push(("Identity", word(subject.class)))
                }
                fields(&pairs)
            }
        }
        other => return Err(unexpected(&other).into()),
    }
    Ok(())
}

#[derive(clap::Args)]
pub(super) struct Unlock {
    /// Use the recovery code instead of the password
    #[arg(long, conflicts_with = "key")]
    recovery: bool,
    /// Use a security key instead of the password
    #[arg(long)]
    key: bool,
    /// Use a specific security key
    #[arg(long, requires = "key")]
    device: Option<String>,
    /// Do nothing unless the store is locked (no password is read)
    #[arg(long)]
    if_locked: bool,
}

pub(super) fn unlock(session: &mut Session, options: Unlock) -> Result<()> {
    let Unlock {
        recovery,
        key,
        device,
        if_locked,
    } = options;
    if (if_locked && session.hello.state != StoreState::Locked)
        || (session.hello.state == StoreState::Unlocked && !key && !recovery && !session.supplied())
    {
        return Ok(());
    }
    if session.hello.state == StoreState::Uninitialised {
        return Err(Failure::new("vault is not initialized. Run vaultctl init"));
    }
    if key {
        return session.unlock_key(device.as_deref());
    }
    let credential = if recovery {
        Credential::Recovery(session.password("Recovery code")?)
    } else {
        Credential::Password(session.password("Vault password")?)
    };
    session.unlock(credential)?;
    Ok(())
}

pub(super) fn lock(session: &mut Session) -> Result<()> {
    session.call(Call::Lock)?;
    Ok(())
}

pub(super) fn passwd(session: &mut Session, recovery: bool) -> Result<()> {
    if recovery {
        let code = session.password("Recovery code")?;
        session.unlock(Credential::Recovery(code))?;
    } else {
        session.elevate()?;
    }
    let password = session.new_password("New vault password").map_err(|e| {
        if session.opened_here() {
            Failure::message(format!(
                "{}. Password unchanged. The vault is now unlocked.",
                e.message
            ))
        } else {
            e
        }
    })?;
    session.call(Call::SetPassword(SetPassword { password }))?;
    Ok(())
}

pub(super) fn rotate(session: &mut Session) -> Result<()> {
    let sink = crate::interaction::Recovery::prepare(true)?;
    session.elevate()?;
    match session.recovery_change(Call::NewRecoveryCode)? {
        Reply::RecoveryCode(code) => sink.deliver(code)?,
        other => return Err(unexpected(&other).into()),
    }
    Ok(())
}
