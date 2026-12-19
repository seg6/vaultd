//! Inspect systemd unit ownership and activation.

use super::GUIDE;
use super::{Fix, Report};
use crate::installation::{CORE, FRONT, KEYRING_UNITS as THEIRS, uid};
use std::process::Command;
use vault_session::bus::NAME;

/// The unit root enables to have the system keep a user's store.
pub(super) fn system_unit(uid: u32) -> String {
    format!("vaultd@{uid}.socket")
}

/// Whose service manager a unit belongs to.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Manager {
    User,
    System,
}

/// What `systemctl is-enabled` says about each unit, or nothing where
/// there is no systemctl or no manager to ask.
pub(super) fn unit_states(manager: Manager, units: &[&str]) -> Option<Vec<String>> {
    crate::installation::unit_states(units, |args| {
        let mut command = Command::new("systemctl");
        if manager == Manager::User {
            command.arg("--user");
        }
        match command.args(args).output() {
            Ok(out) => (
                out.status.success(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
            ),
            Err(err) => (false, err.to_string()),
        }
    })
    .ok()
}

pub(super) fn units(report: &mut Report, system: bool) {
    // The user's own vaultd does not start in system mode, enabled or
    // not, so its unit is not looked at then.
    let ours: &[&str] = if system { &[FRONT] } else { &[CORE, FRONT] };
    let all: Vec<&str> = ours.iter().chain(&THEIRS).copied().collect();
    match unit_states(Manager::User, &all) {
        Some(states) => judge_units(report, Manager::User, ours, &all, &states),
        None => report.note(
            "no answer from the systemd user manager",
            "`systemctl --user is-enabled` gave no answer.",
        ),
    }
    if !system {
        return;
    }
    let unit = system_unit(uid());
    match unit_states(Manager::System, &[&unit]) {
        Some(states) => judge_units(report, Manager::System, &[&unit], &[&unit], &states),
        None => report.note(
            "no answer from systemd",
            "`systemctl is-enabled` gave no answer.",
        ),
    }
}

fn judge_units(
    report: &mut Report,
    manager: Manager,
    ours: &[&str],
    units: &[&str],
    states: &[String],
) {
    for (unit, state) in units.iter().zip(states) {
        let ours = ours.contains(unit);
        match (ours, state.as_str()) {
            (true, value) if crate::installation::enabled(value) => {
                report.ok(format!("{unit} is enabled"));
            }
            (true, "not-found" | "") => report.problem(
                format!("{unit} is not installed"),
                match manager {
                    Manager::User => {
                        "The user units belong in /usr/lib/systemd/user. dist/install.sh \
                         installs them."
                    }
                    Manager::System => {
                        "vaultd@.socket and vaultd@.service belong in \
                         /usr/lib/systemd/system. dist/install.sh installs them."
                    }
                },
            ),
            (true, state) => report.problem_fix(
                format!("{unit} is {state}"),
                "",
                match manager {
                    Manager::User => Fix::Run(format!("systemctl --user enable --now {unit}")),
                    Manager::System => Fix::AsRoot(format!("systemctl enable --now {unit}")),
                },
            ),
            (false, "not-found" | "") => {}
            (false, "masked" | "masked-runtime") => {
                report.ok(format!("{unit} is masked (another keyring)"));
            }
            (false, "enabled" | "enabled-runtime") => report.problem(
                format!("{unit} is enabled (another keyring)"),
                &format!(
                    "It starts another keyring, which can claim {NAME} before \
                     vault-session does. {GUIDE}"
                ),
            ),
            (false, state) => report.note(
                format!("{unit} is {state} (another keyring)"),
                &format!("It is not masked, so the desktop can still start it. {GUIDE}"),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Level;
    use super::*;
    #[test]
    fn units_are_judged_by_whose_they_are() {
        let units = [
            "vaultd.socket",
            "vault-session.service",
            "gnome-keyring-daemon.socket",
            "gnome-keyring-daemon.service",
            "oo7-daemon.service",
        ];
        let judge = |states: [&str; 5]| {
            let mut report = Report::default();
            judge_units(
                &mut report,
                Manager::User,
                &[CORE, FRONT],
                &units,
                &states.map(str::to_owned),
            );
            report
                .findings
                .iter()
                .map(|finding| (finding.level, finding.text.clone()))
                .collect::<Vec<_>>()
        };
        // As it should be, with no other keyring installed.
        let fine = judge(["enabled", "enabled", "not-found", "not-found", "not-found"]);
        assert_eq!(fine.len(), 2);
        assert!(fine.iter().all(|(level, _)| *level == Level::Ok));

        // Ours off and another keyring's on are problems; one that is
        // merely not masked is worth a word.
        let mixed = judge(["disabled", "not-found", "enabled", "masked", "disabled"]);
        let levels: Vec<Level> = mixed.iter().map(|(level, _)| *level).collect();
        assert_eq!(
            levels,
            [
                Level::Problem,
                Level::Problem,
                Level::Problem,
                Level::Ok,
                Level::Note
            ]
        );
        assert_eq!(mixed[0].1, "vaultd.socket is disabled");
        assert_eq!(mixed[1].1, "vault-session.service is not installed");
    }

    #[test]
    fn the_systems_unit_is_roots_to_enable() {
        let unit = system_unit(1000);
        assert_eq!(unit, "vaultd@1000.socket");
        let mut report = Report::default();
        let states = ["disabled".to_owned()];
        judge_units(&mut report, Manager::System, &[&unit], &[&unit], &states);
        let finding = &report.findings[0];
        assert_eq!(finding.level, Level::Problem);
        assert_eq!(
            finding.fix,
            Some(Fix::AsRoot(
                "systemctl enable --now vaultd@1000.socket".to_owned()
            ))
        );
    }
}
