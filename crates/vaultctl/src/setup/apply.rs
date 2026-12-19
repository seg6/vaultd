//! Execute a plan in order and undo its recorded effects in reverse.

use super::files::{restore, write, writing};
use super::journal::{Done, Journal};
use super::{Host, Step, tilde};
use crate::installation::{FRONT, enabled};
use crate::session::{Failure, Result};

/// Reverses one change. A change is recorded before it is made, so what
/// is to be reversed may never have happened, and may have been reversed
/// by hand or by the package going away since: each of those is done.
pub(super) fn undo_one(host: &mut Host, done: &Done) -> Result<()> {
    match done {
        Done::Enabled { units } => {
            let mut args = vec!["disable", "--now"];
            args.extend(units.iter().map(String::as_str));
            let disabled = host.run(&args);
            // A unit whose file is gone cannot be disabled, and is not
            // enabled either.
            let names: Vec<&str> = units.iter().map(String::as_str).collect();
            match disabled {
                Err(_) if !host.unit_states(&names)?.iter().any(|state| enabled(state)) => Ok(()),
                other => other,
            }
        }
        Done::Masked { units } => {
            let mut args = vec!["unmask"];
            args.extend(units.iter().map(String::as_str));
            let unmasked = host.run(&args);
            let names: Vec<&str> = units.iter().map(String::as_str).collect();
            match unmasked {
                Err(_)
                    if !host
                        .unit_states(&names)?
                        .iter()
                        .any(|state| state == "masked") =>
                {
                    Ok(())
                }
                other => other,
            }
        }
        Done::Wrote {
            path,
            backup,
            written,
            original,
        } => restore(
            path,
            backup.as_deref(),
            original.as_deref(),
            written.as_deref(),
        ),
    }
}

/// Carries out the steps that change files and units, recording each in
/// the journal before the change. `store` does what involves the core:
/// creating the store and importing. Gives whether the front end waits
/// for the next login, because another keyring still holds the name.
pub(super) fn apply_reviewed(
    host: &mut Host,
    steps: &[Step],
    refresh: impl FnOnce(&mut Host) -> Result<Vec<Step>>,
    store: &mut dyn FnMut(&Step) -> Result<()>,
) -> Result<bool> {
    let journal_path = host.journal();
    let _guard = Journal::lock(&journal_path)?;
    let mut journal = Journal::load(&journal_path)?;
    // Do not hold the lock over a terminal prompt. Check the reviewed plan
    // again under the lock before writing the first intent.
    if refresh(host)? != steps {
        return Err(Failure::new(
            "setup changed during review. Run setup again.",
        ));
    }
    let mut later = steps
        .iter()
        .any(|step| matches!(step, Step::EnableLater(_)));
    for step in steps {
        // Import can take minutes. Rebase unrelated desktop preferences only.
        let current;
        let step = if let Step::Write {
            path,
            portal: Some(source),
            ..
        } = step
        {
            current = super::plan::portal(host)?;
            match &current {
                Some(
                    new @ Step::Write {
                        path: next,
                        portal: Some(now),
                        ..
                    },
                ) if next == path && now == source => new,
                _ => {
                    return Err(Failure::new(
                        "Secret portal selection changed during setup. Review setup again.",
                    ));
                }
            }
        } else {
            step
        };
        // The front end waits for the name it serves, so it is started
        // only once nobody else holds it.
        let front = matches!(step, Step::Enable(units) | Step::Start(units)
            if units.iter().any(|unit| unit == FRONT));
        let now = !front || (host.name_free)()?;
        later |= !now;
        // What the step changes is written down before it is changed. A
        // setup that is stopped half way, or a step that fails after it
        // did part of its work, then leaves nothing that undo does not
        // know of. Undo takes a change that never happened in its stride.
        let change = match step {
            Step::Enable(units) | Step::EnableLater(units) => Some(Done::Enabled {
                units: units.clone(),
            }),
            Step::Mask(units) => Some(Done::Masked {
                units: units.clone(),
            }),
            Step::Write {
                path,
                contents,
                original,
                ..
            } => {
                let change = writing(path, contents)?;
                if let Some(Done::Wrote { original: now, .. }) = &change
                    && now != original
                {
                    return Err(Failure::message(format!(
                        "{} changed during setup",
                        path.display()
                    )));
                }
                change
            }
            _ => None,
        };
        if let Some(change) = &change {
            journal.done.push(change.clone());
            journal.save(&journal_path)?;
        }
        match step {
            Step::Enable(units) | Step::EnableLater(units) => {
                let mut args = vec!["enable"];
                if matches!(step, Step::Enable(_)) && now {
                    args.push("--now");
                }
                args.extend(units.iter().map(String::as_str));
                host.run(&args)?;
            }
            Step::Start(units) => {
                if now {
                    let mut args = vec!["start"];
                    args.extend(units.iter().map(String::as_str));
                    host.run(&args)?;
                }
            }
            Step::Mask(units) => {
                let mut args = vec!["mask", "--now"];
                args.extend(units.iter().map(String::as_str));
                host.run(&args)?;
            }
            Step::Write { contents, .. } => {
                if let Some(Done::Wrote {
                    path,
                    backup,
                    original,
                    ..
                }) = &change
                {
                    write(path, backup.as_deref(), original.as_deref(), contents)?;
                }
            }
            Step::RestartPortal => {
                // Nothing to restart is no failure.
                let _ = (host.systemctl)(&["try-restart", "xdg-desktop-portal.service"]);
            }
            Step::Init | Step::Import => store(step)?,
            Step::Manual(_) => {}
        }
    }
    Ok(later)
}

/// Reverses everything the journal records, newest first, and gives what
/// was reversed. A change that cannot be reversed does not stop the ones
/// before it from being reversed: it stays in the journal, for the next
/// undo, and the error names it.
#[cfg(test)]
pub(super) fn undo_all(host: &mut Host) -> Result<Vec<Done>> {
    undo_reviewed(host, &Journal::load(&host.journal())?)
}

pub(super) fn undo_reviewed(host: &mut Host, reviewed: &Journal) -> Result<Vec<Done>> {
    let journal_path = host.journal();
    let _guard = Journal::lock(&journal_path)?;
    let mut journal = Journal::load(&journal_path)?;
    if &journal != reviewed {
        return Err(Failure::new(
            "setup changed while reviewing undo. Run setup --undo again.",
        ));
    }
    let mut undone = Vec::new();
    let mut left = Vec::new();
    let mut failures = Vec::new();
    while let Some(done) = journal.done.pop() {
        match undo_one(host, &done) {
            Ok(()) => undone.push(done),
            Err(err) => {
                failures.push(format!("cannot {}: {}", describe_done(&done), err.message));
                left.push(done);
            }
        }
        // What is still to do, oldest first, after every step: an undo
        // that is stopped starts again where it was.
        let mut rest = Journal {
            done: journal.done.clone(),
        };
        rest.done.extend(left.iter().rev().cloned());
        rest.save(&journal_path)?;
    }
    if failures.is_empty() {
        Ok(undone)
    } else {
        Err(Failure::message(format!(
            "{}. Everything else was undone; run `vaultctl setup --undo` again once that is \
             put right.",
            failures.join("; ")
        )))
    }
}

pub(super) fn describe_done(done: &Done) -> String {
    match done {
        Done::Enabled { units } => format!("disable and stop {}", units.join(" and ")),
        Done::Masked { units } => format!("unmask {}", units.join(", ")),
        Done::Wrote {
            path,
            backup: Some(_),
            ..
        } => format!("put back the earlier {}", tilde(path)),
        Done::Wrote {
            path, backup: None, ..
        } => format!("remove {}", tilde(path)),
    }
}
