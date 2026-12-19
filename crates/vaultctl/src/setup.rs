//! `setup`: makes vaultd the session's keyring, and `setup --undo` puts
//! back what it changed.
//!
//! It does what docs/switching.md describes, as the user and in the same
//! order: start the core, create the store, import the keyring that holds
//! the Secret Service now, let vaultd's front end take the name, keep the
//! old keyring from starting again, and point the portal at vaultd. What
//! needs root, or a program's own settings, it says and leaves alone.
//!
//! Each change it makes is written to a journal before it is made, so
//! that `--undo` reverses exactly those changes and nothing a user did by
//! hand. The store and what was imported into it stay: the old keyring
//! still has everything it had.

mod apply;
mod files;
mod host;
mod journal;
mod plan;

use crate::output::{self, Paint};
use crate::session::{Failure, Result, Session};
use crate::{doctor, installation, keyring};
use apply::{apply_reviewed, describe_done, undo_reviewed};
use host::Host;
use journal::Journal;
use plan::{Facts, Keyring, Step, plan};
use std::path::Path;

use vaultd_proto::StoreState;

/// A path with the home directory written as `~`.
fn tilde(path: &Path) -> String {
    let home = installation::home();
    match path.strip_prefix(&home) {
        Ok(rest) if home != Path::new("/") => format!("~/{}", rest.display()),
        _ => path.display().to_string(),
    }
}

/// Asks before changing anything, unless told not to. Without a terminal
/// to ask on, it changes nothing.
fn agreed(assume_yes: bool) -> Result<bool> {
    if assume_yes {
        return Ok(true);
    }
    if crate::interaction::terminal().is_err() {
        return Err(Failure::new(
            "no terminal to ask on. Run it again with --yes to go ahead.",
        ));
    }
    output::confirm("Go ahead?").map_err(Failure::from)
}

pub struct Options {
    pub assume_yes: bool,
    pub dry_run: bool,
    pub skip_import: bool,
    pub allow_known: bool,
    pub password_fd: Option<i32>,
}

/// `setup`.
pub fn run(socket: &Path, options: Options) -> Result<()> {
    let mut host = Host::from_env();
    let bus = vault_session::bus::connect(None).map_err(|err| {
        Failure::message(format!(
            "cannot connect to the session bus: {err}. Run setup inside the desktop session."
        ))
    })?;
    let binding = vault_session::import::Binding::inspect(&bus).map_err(Failure::message)?;
    let holder = binding.provider();
    let keyring = Keyring::of(holder);
    let inspect = |host: &mut Host| -> Result<Vec<Step>> {
        let facts = Facts {
            keyring: keyring.clone(),
            store: Session::probe(socket, options.password_fd)?.map(|session| session.hello.state),
            system: vaultd_proto::kept_by_system(installation::uid()),
        };
        let mut steps = plan(host, &facts)?;
        if options.skip_import {
            steps.retain(|step| *step != Step::Import);
        }
        Ok(steps)
    };
    let steps = inspect(&mut host)?;
    if steps.is_empty() && !options.dry_run {
        return Ok(());
    }

    println!(
        "The Secret Service is provided by {}.",
        match &holder {
            Some(holder) => holder.name(),
            None => keyring.name(),
        }
    );
    let (manual, changes): (Vec<&Step>, Vec<&Step>) = steps
        .iter()
        .partition(|step| matches!(step, Step::Manual(_)));
    if !changes.is_empty() {
        println!("Setup will:");
        for step in &changes {
            println!("  - {}", step.describe());
        }
        println!(
            "`vaultctl setup --undo` reverses these changes. The store, and the old \
             keyring's own files, stay."
        );
    }
    for step in &manual {
        output::note(&step.describe().replacen("by hand: ", "", 1));
    }
    if options.dry_run || changes.is_empty() {
        return Ok(());
    }
    if changes.iter().any(|s| matches!(s, Step::Init)) {
        let interaction = crate::interaction::options();
        if interaction.recovery_fd.is_none() {
            crate::interaction::terminal().map_err(|_| {
                Failure::new("setup needs a terminal or --recovery-fd before creating the vault")
            })?;
        }
        if interaction.no_input && options.password_fd.is_none() {
            return Err(Failure::new(
                "setup needs --password-fd to initialize the vault without prompts",
            ));
        }
    }
    if !agreed(options.assume_yes)? {
        return Err(Failure::new("nothing was changed"));
    }

    let mut session: Option<Session> = None;
    let password_fd = options.password_fd;
    let allow_known = options.allow_known;
    let refresh = |host: &mut Host| {
        binding.verify().map_err(Failure::message)?;
        inspect(host)
    };
    let result = apply_reviewed(&mut host, &steps, refresh, &mut |step| {
        let session = match &mut session {
            Some(current) => current,
            None => session.insert(Session::connect(socket, password_fd)?),
        };
        match step {
            // A store that was there all along, behind a core that was
            // not running when setup looked.
            Step::Init if session.hello.state != StoreState::Uninitialised => Ok(()),
            Step::Init => crate::store::initialize(session, true),
            Step::Import => {
                keyring::import(session, keyring::From::Reviewed(&binding), allow_known)?;
                binding.verify().map_err(Failure::message)
            }
            _ => Ok(()),
        }
    });
    let later = match result {
        Ok(later) => later,
        Err(err) => {
            let mut err = err;
            err.notes.push(
                "Run vaultctl setup to continue or vaultctl setup --undo to reverse the changes."
                    .into(),
            );
            return Err(err);
        }
    };

    println!();
    if later {
        println!(
            "{}",
            output::paint(
                Paint::Bold,
                "Log out and back in: vault-session takes over the Secret Service at the next login."
            )
        );
    }
    println!(
        "To unlock the store at login, see \"Unlock at login\" in \
         /usr/share/doc/vaultd/guide.md. It takes root."
    );
    println!();
    // The final word on whether it all worked.
    doctor::run(socket, None, false)
}

/// `setup --undo`.
pub fn undo(assume_yes: bool) -> Result<()> {
    let mut host = Host::from_env();
    let journal = Journal::load(&host.journal())?;
    if journal.done.is_empty() {
        return Ok(());
    }
    println!("Undo will:");
    for done in journal.done.iter().rev() {
        println!("  - {}", describe_done(done));
    }
    println!(
        "The store stays in ~/.local/share/vaultd. Items stored since the switch are \
         only there: `vaultctl export --plain` and docs/backup.md take them back."
    );
    if !agreed(assume_yes)? {
        return Err(Failure::new("nothing was changed"));
    }
    undo_reviewed(&mut host, &journal)?;
    println!("Log out and back in, so the old keyring takes the Secret Service again.");
    Ok(())
}

#[cfg(test)]
mod tests;
