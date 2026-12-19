//! Check live and configured Secret Service and KWallet providers.

use super::process::runs_older;
use super::units::{Manager, unit_states};
use super::{Fix, GUIDE, Report};
use crate::installation::{
    Activation, FRONT, activation, installed, is_vault_session, service_dirs,
};
use vault_session::bus::{KWALLET_NAMES, NAME};
use vault_session::import::Provider;

pub(super) fn bus(report: &mut Report, address: Option<&str>) {
    let bus = match vault_session::bus::connect(address) {
        Ok(bus) => bus,
        Err(err) => {
            report.problem(
                "cannot connect to the session bus",
                &format!(
                    "{err}. Apps find their keyring on the session bus. Run this \
                     command inside the desktop session."
                ),
            );
            return;
        }
    };
    match vault_session::bus::names_processes(&bus) {
        Ok(()) => report.ok("the session bus identifies the process behind each caller"),
        Err(why) => report.problem(
            "the session bus does not identify the process behind each caller",
            &format!("{why}. vault-session does not run on a bus like this."),
        ),
    }
    let provider = match vault_session::import::holder_of(&bus, NAME) {
        Ok(provider) => provider,
        Err(err) => return report.problem("cannot determine the Secret Service provider", &err),
    };
    match provider {
        Some(holder) if holder.ours() => {
            let replaced = holder
                .program
                .as_deref()
                .is_some_and(|program| program.ends_with(" (deleted)"));
            let older = holder.pid.is_some_and(|pid| {
                installed("vault-session").is_some_and(|file| runs_older(pid, &file))
            });
            if replaced || older {
                report.problem_fix(
                    format!(
                        "{NAME} is provided by a vault-session started before the \
                         installed one"
                    ),
                    "It keeps running the program it was started from, so an upgrade \
                     takes effect only once it is restarted.",
                    Fix::Run(format!("systemctl --user restart {FRONT}")),
                );
            } else {
                report.ok(format!("{NAME} is provided by {}", holder.name()));
            }
        }
        Some(holder) => report.problem(
            format!("{NAME} is provided by {}", holder.name()),
            &format!("Apps store their secrets there and not in vaultd. {GUIDE}"),
        ),
        None => report.problem_fix(
            format!("no program provides {NAME}"),
            "vault-session is not running. Apps that store passwords will fail or \
             start another keyring.",
            // Only the session's own manager is known to have the unit.
            Fix::Run(match unit_states(Manager::User, &[FRONT]).as_deref() {
                Some([state]) if state == "enabled" => format!("systemctl --user start {FRONT}"),
                _ => format!("systemctl --user enable --now {FRONT}"),
            }),
        ),
    }
    // What the bus would start is only known for the session's own bus:
    // another bus reads other files.
    let dirs = match address {
        Some(_) => Vec::new(),
        None => service_dirs(),
    };
    let mut names = Vec::new();
    for name in KWALLET_NAMES {
        match vault_session::import::holder_of(&bus, name) {
            Ok(holder) => names.push(KWalletName {
                name,
                holder,
                started: match activation(&dirs, name) {
                    Ok(found) => found,
                    Err(err) => {
                        return report
                            .problem("cannot inspect KWallet activation", &err.to_string());
                    }
                },
            }),
            Err(err) => return report.problem("cannot determine the KWallet provider", &err),
        }
    }
    kwallet(report, &names);
    if address.is_some() {
        return;
    }
    match activation(&service_dirs(), NAME) {
        Ok(Some(found)) if is_vault_session(&found.exec) => report.ok(format!(
            "the session bus starts vault-session on demand ({})",
            found.file.display()
        )),
        Ok(Some(found)) => report.problem_fix(
            format!(
                "the session bus starts `{}` on demand ({})",
                found.exec,
                found.file.display()
            ),
            &format!(
                "Whenever vault-session is not running, the next app that asks for \
                 {NAME} starts that keyring instead. A service file in the home \
                 directory takes priority over this one."
            ),
            Fix::Run(
                "install -Dm644 /usr/share/vaultd/org.freedesktop.secrets.service \
                 -t ~/.local/share/dbus-1/services"
                    .to_owned(),
            ),
        ),
        Err(err) => report.problem("cannot inspect Secret Service activation", &err.to_string()),
        Ok(None) => report.ok("the session bus starts no other keyring on demand"),
    }
}

/// One of the names KWallet's daemon goes by: who has it, and whom the
/// bus would start for it.
struct KWalletName {
    name: &'static str,
    holder: Option<Provider>,
    started: Option<Activation>,
}

const KWALLET_HINT: &str = "KWallet API from vaultd: \
                            /usr/share/vaultd/vault-session-kwallet.conf";

/// Who serves apps that use the KWallet API and not the Secret Service.
/// Nobody has to: this reports where such an app's secrets go.
fn kwallet(report: &mut Report, names: &[KWalletName]) {
    let listed = |names: &[&KWalletName]| {
        let names: Vec<&str> = names.iter().map(|name| name.name).collect();
        names.join(" and ")
    };
    let are = |names: &[&KWalletName]| match names.len() {
        1 => "is",
        _ => "are",
    };
    let (held, free): (Vec<&KWalletName>, Vec<&KWalletName>) =
        names.iter().partition(|name| name.holder.is_some());
    let theirs: Vec<&KWalletName> = held
        .iter()
        .copied()
        .filter(|name| name.holder.as_ref().is_some_and(|holder| !holder.ours()))
        .collect();
    if let Some(first) = theirs.first() {
        let holder = first
            .holder
            .as_ref()
            .map(Provider::name)
            .unwrap_or_default();
        report.note(
            format!("{} {} provided by {holder}", listed(&theirs), are(&theirs)),
            "Apps that use the KWallet API store their secrets there. From KDE \
             Frameworks 6.14, KWallet keeps them in the Secret Service, which is \
             vaultd when vault-session provides org.freedesktop.secrets.",
        );
        return;
    }
    if let Some(first) = held.first() {
        let holder = first
            .holder
            .as_ref()
            .map(Provider::name)
            .unwrap_or_default();
        report.ok(format!(
            "{} {} provided by {holder}, so vaultd serves apps that use the KWallet API",
            listed(&held),
            are(&held)
        ));
        return;
    }
    // No program provides them now. What matters is what the bus would
    // start.
    let other = free.iter().find_map(|name| {
        let started = name.started.as_ref()?;
        (!is_vault_session(&started.exec)).then_some((name.name, started))
    });
    let known = free.iter().any(|name| name.started.is_some());
    match other {
        Some((name, started)) => report.note(
            format!(
                "the session bus starts `{}` on demand for {name} ({})",
                started.exec,
                started.file.display()
            ),
            &format!("No program provides the name right now. {KWALLET_HINT}"),
        ),
        None if known => report.note_fix(
            "vault-session is running without KWallet support",
            &format!(
                "The bus would start vault-session for {}, but the running service \
                 was started without --kwallet. Put vault-session-kwallet.conf in \
                 place, then restart it.",
                listed(&free)
            ),
            Fix::Run(format!(
                "systemctl --user daemon-reload && systemctl --user restart {FRONT}"
            )),
        ),
        None => report.note(
            "no program provides the KWallet API",
            &format!(
                "Nobody owns {}, so apps that only support KWallet have nowhere to \
                 store secrets. {KWALLET_HINT}",
                listed(&free)
            ),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Level, fixtures::Dir};
    use super::*;
    use std::path::PathBuf;
    #[test]
    fn the_bus_goes_by_the_first_directory_that_has_a_file_for_the_name() {
        let dir = Dir::new("bus");
        let ours = "[D-BUS Service]\nName=org.freedesktop.secrets\n\
                    Exec=/usr/bin/vault-session\nSystemdService=vault-session.service\n";
        let theirs = "[D-BUS Service]\nName=org.freedesktop.secrets\n\
                      Exec=/usr/bin/gnome-keyring-daemon --start --foreground --components=secrets\n";
        let system = dir.file("system/org.freedesktop.secrets.service", theirs);
        dir.file(
            "system/org.gnome.keyring.service",
            &theirs.replace("freedesktop.secrets", "gnome.keyring"),
        );
        let dirs = [dir.0.join("user"), dir.0.join("system")];

        // Only the system's: that is who would be started.
        let found = activation(&dirs, NAME).unwrap().unwrap();
        assert_eq!(found.file, system);
        assert!(found.exec.starts_with("/usr/bin/gnome-keyring-daemon "));
        assert!(!is_vault_session(&found.exec));

        // The user's is used instead, whatever its file is called.
        let user = dir.file("user/vaultd.service", ours);
        let found = activation(&dirs, NAME).unwrap().unwrap();
        assert_eq!(found.file, user);
        assert!(is_vault_session(&found.exec));

        let preferred = dir.file(
            "user/org.freedesktop.secrets.service",
            "[D-BUS Service]\nName=org.freedesktop.secrets\n",
        );
        assert!(activation(&dirs, NAME).is_err());
        std::fs::write(&preferred, [0xff]).unwrap();
        assert!(activation(&dirs, NAME).is_err());

        // A file for another name is not one for this.
        assert_eq!(activation(&dirs[1..], "org.kde.kwalletd6").unwrap(), None);
        assert_eq!(activation(&[dir.0.join("nowhere")], NAME).unwrap(), None);
    }

    #[test]
    fn kwallets_names_are_judged_by_who_has_them_and_who_would_be_started() {
        let program = |path: &str| {
            Some(Provider {
                pid: Some(7),
                program: Some(path.to_owned()),
            })
        };
        let started = |exec: &str| {
            Some(Activation {
                file: PathBuf::from("/usr/share/dbus-1/services/org.kde.kwalletd6.service"),
                exec: exec.to_owned(),
            })
        };
        let judge = |holders: [Option<Provider>; 2], starts: [Option<Activation>; 2]| {
            let names: Vec<KWalletName> = KWALLET_NAMES
                .into_iter()
                .zip(holders.into_iter().zip(starts))
                .map(|(name, (holder, started))| KWalletName {
                    name,
                    holder,
                    started,
                })
                .collect();
            let mut report = Report::default();
            kwallet(&mut report, &names);
            assert_eq!(report.findings.len(), 1, "one line for the two names");
            let finding = report.findings.remove(0);
            (finding.level, finding.text)
        };
        let ours = || program("/usr/bin/vault-session");
        let kde = || program("/usr/bin/kwalletd6");

        // The front end has both: said, and nothing to do.
        let (level, text) = judge([ours(), ours()], [None, None]);
        assert_eq!(level, Level::Ok);
        assert_eq!(
            text,
            "org.kde.kwalletd6 and org.kde.kwalletd5 are provided by vault-session \
             (pid 7), so vaultd serves apps that use the KWallet API"
        );

        // KDE's own daemon has them, which is how its desktop is meant
        // to be: worth knowing, and no problem.
        let (level, text) = judge([kde(), kde()], [started("/usr/bin/kwalletd6"), None]);
        assert_eq!(level, Level::Note);
        assert!(
            text.starts_with(
                "org.kde.kwalletd6 and org.kde.kwalletd5 are provided by kwalletd6 (pid 7)"
            ),
            "{text}"
        );
        // One name each: the one that is not served from here is named.
        let (level, text) = judge([kde(), ours()], [None, None]);
        assert_eq!(level, Level::Note);
        assert!(
            text.starts_with("org.kde.kwalletd6 is provided by kwalletd6"),
            "{text}"
        );

        // Nobody has them: who the bus would start is what counts.
        let (level, text) = judge([None, None], [started("/usr/bin/kwalletd6"), None]);
        assert_eq!(level, Level::Note);
        assert!(
            text.starts_with(
                "the session bus starts `/usr/bin/kwalletd6` on demand for org.kde.kwalletd6"
            ),
            "{text}"
        );
        let ours_file = || started("/usr/bin/vault-session --kwallet");
        let (level, text) = judge([None, None], [ours_file(), ours_file()]);
        assert_eq!(level, Level::Note);
        assert!(text.contains("without KWallet support"), "{text}");
        let (level, text) = judge([None, None], [None, None]);
        assert_eq!(level, Level::Note);
        assert!(
            text.starts_with("no program provides the KWallet API"),
            "{text}"
        );
        assert_eq!(Report::default().problems(), 0);
    }
}
