//! Lock-only notifications. No bus message can unlock or extend a session.

use super::Socket;
use eframe::egui;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use vaultd_proto::DesktopSettings;
use zbus::blocking::{Connection, MessageIterator, fdo::DBusProxy};
use zbus::zvariant::{OwnedObjectPath, Value};
use zbus::{MatchRule, Message, message};

const LOGIN: &str = "org.freedesktop.login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const ROOT: &str = "/org/freedesktop/login1";
const SESSION: &str = "org.freedesktop.login1.Session";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const HOOK: &str = "org.vaultd.Desktop";
const PATH: &str = "/org/vaultd/Desktop";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Reason {
    Screen,
    Suspend,
}

#[derive(Default)]
struct State {
    settings: DesktopSettings,
    socket: Weak<Socket>,
    pending: Option<Reason>,
}

#[derive(Clone, Default)]
pub(super) struct Monitor(Arc<Mutex<State>>);

impl Monitor {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn attach(&self, socket: &Arc<Socket>) {
        self.state().socket = Arc::downgrade(socket);
    }

    pub(super) fn configure(&self, settings: DesktopSettings) {
        self.state().settings = settings;
    }

    pub(super) fn take(&self) -> Option<Reason> {
        self.state().pending.take()
    }

    pub(super) fn notify(&self, reason: Reason, ctx: &egui::Context) {
        let mut state = self.state();
        let enabled = match reason {
            Reason::Screen => state.settings.screen_lock,
            Reason::Suspend => state.settings.suspend,
        };
        if !enabled {
            return;
        }
        state.pending = Some(reason);
        let socket = state.socket.upgrade();
        drop(state);
        // The compositor may have stopped rendering this window.
        if let Some(socket) = socket {
            socket.cancel();
        }
        ctx.request_repaint();
    }

    pub(super) fn start(&self, ctx: &egui::Context) {
        for system in [true, false] {
            let monitor = self.clone();
            let ctx = ctx.clone();
            let name = if system { "logind" } else { "screensaver" };
            let started = std::thread::Builder::new()
                .name(format!("vault-{name}"))
                .spawn(move || {
                    let mut warned = false;
                    loop {
                        let bus = if system {
                            Connection::system()
                        } else {
                            Connection::session()
                        };
                        let result = bus.and_then(|bus| {
                            watch(&bus, system, |reason| monitor.notify(reason, &ctx))
                        });
                        if let Err(error) = result
                            && !warned
                        {
                            eprintln!("vault-desktop: cannot monitor {name}: {error}");
                            warned = true;
                        }
                        std::thread::sleep(Duration::from_secs(5));
                    }
                });
            if let Err(error) = started {
                eprintln!("vault-desktop: cannot start {name} monitor: {error}");
            }
        }
    }
}

fn watch(bus: &Connection, system: bool, notify: impl Fn(Reason)) -> zbus::Result<()> {
    let events = MessageIterator::from(bus);
    let proxy = DBusProxy::new(bus)?;
    let rule = || MatchRule::builder().msg_type(message::Type::Signal);
    let session = if system {
        proxy.add_match_rule(
            rule()
                .sender(LOGIN)?
                .path(ROOT)?
                .interface(MANAGER)?
                .member("PrepareForSleep")?
                .build(),
        )?;
        let id = std::env::var("XDG_SESSION_ID").unwrap_or_else(|_| "auto".into());
        let path = bus
            .call_method(Some(LOGIN), ROOT, Some(MANAGER), "GetSession", &id)
            .and_then(|reply| reply.body().deserialize::<OwnedObjectPath>());
        match path {
            Ok(path) => {
                proxy.add_match_rule(rule().sender(LOGIN)?.path(path.clone())?.build())?;
                if let Ok(reply) = bus.call_method(
                    Some(LOGIN),
                    path.as_str(),
                    Some(PROPERTIES),
                    "Get",
                    &(SESSION, "LockedHint"),
                ) && matches!(
                    reply.body().deserialize::<Value<'_>>(),
                    Ok(Value::Bool(true))
                ) {
                    notify(Reason::Screen);
                }
                Some(path)
            }
            Err(error) => {
                eprintln!("vault-desktop: cannot identify logind session: {error}");
                None
            }
        }
    } else {
        for interface in ["org.freedesktop.ScreenSaver", "org.gnome.ScreenSaver"] {
            proxy.add_match_rule(
                rule()
                    .interface(interface)?
                    .member("ActiveChanged")?
                    .build(),
            )?;
        }
        proxy.add_match_rule(
            rule()
                .interface(HOOK)?
                .path(PATH)?
                .member("ScreenLocked")?
                .build(),
        )?;
        None
    };
    for event in events {
        if let Some(reason) = classify(&event?, system, session.as_deref().map(|p| p.as_str())) {
            notify(reason);
        }
    }
    Ok(())
}

fn classify(event: &Message, system: bool, session: Option<&str>) -> Option<Reason> {
    let header = event.header();
    if header.message_type() != message::Type::Signal {
        return None;
    }
    let path = header.path()?.as_str();
    let interface = header.interface()?.as_str();
    let member = header.member()?.as_str();
    let body = event.body();
    let active = || body.deserialize::<bool>().unwrap_or(false);
    match (system, interface, member) {
        (true, MANAGER, "PrepareForSleep") if path == ROOT && active() => Some(Reason::Suspend),
        (true, SESSION, "Lock") if Some(path) == session => Some(Reason::Screen),
        (true, PROPERTIES, "PropertiesChanged") if Some(path) == session => {
            let (iface, values, _): (&str, HashMap<&str, Value<'_>>, Vec<&str>) =
                body.deserialize().ok()?;
            (iface == SESSION && matches!(values.get("LockedHint"), Some(Value::Bool(true))))
                .then_some(Reason::Screen)
        }
        (false, HOOK, "ScreenLocked") if path == PATH => Some(Reason::Screen),
        (false, "org.freedesktop.ScreenSaver" | "org.gnome.ScreenSaver", "ActiveChanged")
            if active() =>
        {
            Some(Reason::Screen)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_our_session_lock_and_positive_hints_trigger() {
        let path = "/org/freedesktop/login1/session/c1";
        let locked = Message::signal(path, SESSION, "Lock")
            .unwrap()
            .build(&())
            .unwrap();
        assert_eq!(classify(&locked, true, Some(path)), Some(Reason::Screen));
        assert_eq!(classify(&locked, true, Some("/other")), None);
        assert_eq!(classify(&locked, false, Some(path)), None);
        for active in [true, false] {
            let properties = HashMap::from([("LockedHint", Value::Bool(active))]);
            let changed = Message::signal(path, PROPERTIES, "PropertiesChanged")
                .unwrap()
                .build(&(SESSION, properties, Vec::<String>::new()))
                .unwrap();
            assert_eq!(
                classify(&changed, true, Some(path)),
                active.then_some(Reason::Screen)
            );
            let sleep = Message::signal(ROOT, MANAGER, "PrepareForSleep")
                .unwrap()
                .build(&active)
                .unwrap();
            assert_eq!(
                classify(&sleep, true, Some(path)),
                active.then_some(Reason::Suspend)
            );
            let saver = Message::signal(
                "/org/freedesktop/ScreenSaver",
                "org.freedesktop.ScreenSaver",
                "ActiveChanged",
            )
            .unwrap()
            .build(&active)
            .unwrap();
            assert_eq!(
                classify(&saver, false, None),
                active.then_some(Reason::Screen)
            );
        }
    }

    #[test]
    fn folio_hook_closes_only_the_desktop_and_respects_the_switch() {
        let signal = Message::signal(PATH, HOOK, "ScreenLocked")
            .unwrap()
            .build(&())
            .unwrap();
        let reason = classify(&signal, false, None).unwrap();
        let monitor = Monitor::default();
        let ctx = egui::Context::default();
        monitor.notify(reason, &ctx);
        assert_eq!(monitor.take(), Some(Reason::Screen));
        assert_eq!(monitor.take(), None);
        monitor.configure(DesktopSettings {
            screen_lock: false,
            ..Default::default()
        });
        monitor.notify(reason, &ctx);
        assert_eq!(monitor.take(), None);
        monitor.notify(Reason::Suspend, &ctx);
        assert_eq!(monitor.take(), Some(Reason::Suspend));
    }

    #[test]
    #[ignore = "run on the private bus with tests/try-desktop.py --check"]
    fn folio_signal_on_a_private_bus() {
        let root = std::env::var("VAULTD_DEMO_DIR").unwrap();
        let address = std::env::var("DBUS_SESSION_BUS_ADDRESS").unwrap();
        assert!(address.starts_with(&format!("unix:path={root}/")));
        let bus = Connection::session().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = watch(&bus, false, |reason| {
                let _ = tx.send(reason);
            });
        });
        // Wait for the worker to finish installing its signal matches.
        for _ in 0..50 {
            let sent = std::process::Command::new("dbus-send")
                .args([
                    "--session",
                    "--type=signal",
                    "/org/vaultd/Desktop",
                    "org.vaultd.Desktop.ScreenLocked",
                ])
                .status()
                .unwrap();
            assert!(sent.success());
            if let Ok(reason) = rx.recv_timeout(Duration::from_millis(50)) {
                assert_eq!(reason, Reason::Screen);
                return;
            }
        }
        panic!("Folio lock signal did not reach the desktop");
    }
}
