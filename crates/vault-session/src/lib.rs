//! The Secret Service front end of vaultd.
//!
//! Programs that keep passwords in the desktop keyring speak the
//! `org.freedesktop.secrets` D-Bus interface. This service answers it and
//! passes each request on to the core, together with the caller's process
//! as the bus identified it, so the core decides for the program that asked
//! and not for this service.

pub mod bus;
pub mod dh;
pub mod fault;
mod introspect;
pub mod link;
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
}

/// Where this session shows windows, to pass on with consent requests: a
/// core started before the session has no display of its own.
fn display() -> BTreeMap<String, String> {
    [
        "WAYLAND_DISPLAY",
        "DISPLAY",
        "XAUTHORITY",
        "XDG_SESSION_TYPE",
        "XDG_CURRENT_DESKTOP",
        "LANG",
        "LC_ALL",
        "LC_MESSAGES",
        "LC_CTYPE",
    ]
    .into_iter()
    .filter_map(|name| Some((name.to_owned(), std::env::var(name).ok()?)))
    .collect()
}

/// Serves the Secret Service until the bus or the name is gone. `ready` is
/// called once the name is owned.
pub fn run(options: &Options, ready: impl FnOnce()) -> Result<Ended, String> {
    let bus = bus::connect(options.bus.as_deref())
        .map_err(|err| format!("cannot connect to the message bus: {err}"))?;
    // Reading starts before the name is asked for, so no call is missed.
    let messages = MessageIterator::from(&bus);
    bus::watch_departures(&bus).map_err(|err| format!("cannot watch the bus: {err}"))?;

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

    bus::own_name(&bus, options.replace)?;
    if let Err(err) = bus::own_portal_name(&bus, options.replace) {
        eprintln!("vault-session: {err}; sandboxed programs will not get their keys from here");
    }
    ready();
    let service = Service::new(bus, link, display());
    Ok(service.run(rx, || backlog.handled()))
}
