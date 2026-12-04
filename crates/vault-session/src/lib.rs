//! The Secret Service front end of vaultd.
//!
//! Programs that keep passwords in the desktop keyring speak the
//! `org.freedesktop.secrets` D-Bus interface. This service answers it and
//! passes each request on to the core, together with the caller's process
//! as the bus identified it, so the core decides for the program that asked
//! and not for this service. When asked to, it answers KWallet's own
//! interface the same way, for programs that never learned the other.

pub mod bus;
pub mod dh;
pub mod fault;
pub mod import;
mod introspect;
pub mod link;
pub mod logind;
pub mod paths;
pub mod service;
pub mod sessions;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;

use zbus::blocking::MessageIterator;

use crate::link::Link;
use crate::service::{Ended, Input, Service};

pub struct Options {
    /// The core's socket.
    pub socket: PathBuf,
    /// Address of the bus to serve on. The session bus when `None`.
    pub bus: Option<String>,
    /// Take the name from a service that allows it.
    pub replace: bool,
    /// What logind is watched for to lock the store, if anything.
    pub watch: Option<logind::Watch>,
    /// The prompt to start for a core that cannot start one. The
    /// `vault-prompt` installed beside this program when `None`.
    pub prompt: Option<PathBuf>,
    /// Answer KWallet's own interface as well, under the names of its
    /// daemon where nobody else has them.
    pub kwallet: bool,
}

/// The prompt that was installed with this program: the file next to it,
/// as the core finds its own. Not one found through `PATH`.
fn installed_prompt() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .map(|exe| exe.with_file_name("vault-prompt"))
        .filter(|program| program.is_file())
}

/// The variables that say where a session shows its windows. They change
/// from one session to the next.
const WHERE: [&str; 5] = [
    "WAYLAND_DISPLAY",
    "DISPLAY",
    "XAUTHORITY",
    "XDG_SESSION_TYPE",
    "XDG_CURRENT_DESKTOP",
];

/// The variables that say in which language. They are the user's and stay
/// as this service was given them.
const LANGUAGE: [&str; 4] = ["LANG", "LC_ALL", "LC_MESSAGES", "LC_CTYPE"];

/// Where the session showed windows when this service started, and in
/// which language.
fn display() -> BTreeMap<String, String> {
    WHERE
        .into_iter()
        .chain(LANGUAGE)
        .filter_map(|name| Some((name.to_owned(), std::env::var(name).ok()?)))
        .collect()
}

/// Brings where windows are shown up to date from an environment given as
/// `NAME=value` lines. A name the lines do not mention keeps what it had.
pub(crate) fn refresh(display: &mut BTreeMap<String, String>, environment: &[String]) {
    for line in environment {
        if let Some((name, value)) = line.split_once('=')
            && WHERE.contains(&name)
        {
            display.insert(name.to_owned(), value.to_owned());
        }
    }
}

/// Serves the Secret Service until the bus or the name is gone. `ready` is
/// called once the name is owned.
pub fn run(options: &Options, ready: impl FnOnce()) -> Result<Ended, String> {
    let bus = bus::connect(options.bus.as_deref())
        .map_err(|err| format!("cannot connect to the message bus: {err}"))?;
    // Reading starts before the name is asked for, so no call is missed.
    let messages = MessageIterator::from(&bus);
    bus::watch_departures(&bus)
        .map_err(|err| format!("cannot subscribe to NameOwnerChanged signals: {err}"))?;

    let (tx, rx) = mpsc::channel();
    let (notices_tx, notices_rx) = mpsc::channel();
    let link = Link::new(&options.socket, notices_tx);
    let backlog = bus::Backlog::default();

    let forward = tx.clone();
    thread::Builder::new()
        .name("core-notices".into())
        .spawn(move || {
            for notice in notices_rx {
                if forward.send(Input::Core(notice)).is_err() {
                    return;
                }
            }
        })
        .map_err(|err| err.to_string())?;
    let reader = (bus.clone(), backlog.clone());
    thread::Builder::new()
        .name("bus-reader".into())
        .spawn(move || bus::read(messages, reader.0, tx, reader.1))
        .map_err(|err| err.to_string())?;

    bus::names_processes(&bus)?;
    bus::own_name(&bus, options.replace)?;
    if let Err(err) = bus::own_portal_name(&bus, options.replace) {
        eprintln!(
            "vault-session: {err}. Sandboxed programs will not get their keyring keys from vaultd."
        );
    }
    // The objects answer whether or not a name was to be had: a program
    // that finds this service by a name it does have may still ask them.
    if options.kwallet {
        bus::own_kwallet_names(&bus);
    }
    if let Some(watch) = &options.watch {
        logind::spawn(options.socket.clone(), watch.clone());
    }
    ready();
    // After saying it serves: a core that is not there is said next.
    link.reach();
    let prompt = options.prompt.clone().or_else(installed_prompt);
    let mut service = Service::new(bus, link, display(), prompt);
    if options.kwallet {
        service = service.with_kwallet();
    }
    Ok(service.run(rx, || backlog.handled()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_display_follows_the_session_and_nothing_else_does() {
        let mut display = BTreeMap::from([
            ("WAYLAND_DISPLAY".to_owned(), "wayland-1".to_owned()),
            ("LANG".to_owned(), "de_DE.UTF-8".to_owned()),
        ]);
        let environment = [
            "WAYLAND_DISPLAY=wayland-0".to_owned(),
            "DISPLAY=:0".to_owned(),
            "LANG=C".to_owned(),
            "LD_PRELOAD=/tmp/evil.so".to_owned(),
            "PATH=/tmp".to_owned(),
            "nonsense".to_owned(),
        ];
        refresh(&mut display, &environment);
        assert_eq!(
            display,
            BTreeMap::from([
                ("DISPLAY".to_owned(), ":0".to_owned()),
                ("LANG".to_owned(), "de_DE.UTF-8".to_owned()),
                ("WAYLAND_DISPLAY".to_owned(), "wayland-0".to_owned()),
            ])
        );
    }
}
