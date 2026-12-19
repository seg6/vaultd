//! The session bus: owning the name, reading what arrives, and asking the
//! bus which process a caller is.

use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::Sender;

use zbus::blocking::{Connection, MessageIterator, connection};
use zbus::fdo::{ConnectionCredentials, RequestNameFlags, RequestNameReply};
use zbus::message::{Message, Type};

use crate::fault::Fault;
use crate::service::Input;

pub const NAME: &str = "org.freedesktop.secrets";
/// The name the desktop portal finds this service's backend under.
pub const PORTAL_NAME: &str = "org.freedesktop.impl.portal.desktop.vaultd";
/// The names programs find KWallet's daemon under: the current one and the
/// one before it.
pub const KWALLET_NAMES: [&str; 2] = ["org.kde.kwalletd6", "org.kde.kwalletd5"];

const BUS: &str = "org.freedesktop.DBus";
const BUS_PATH: &str = "/org/freedesktop/DBus";

/// Method calls that may wait to be handled. Past this, callers are told
/// to slow down instead of being queued without bound.
const MAX_BACKLOG: usize = 512;

/// Connects to the session bus, or to the bus at `address`.
pub fn connect(address: Option<&str>) -> zbus::Result<Connection> {
    match address {
        Some(address) => connection::Builder::address(address)?.build(),
        None => Connection::session(),
    }
}

/// Takes the Secret Service name. With `replace`, from a service that
/// allows being replaced.
pub fn own_name(bus: &Connection, replace: bool) -> Result<(), String> {
    let mut flags = RequestNameFlags::DoNotQueue.into();
    if replace {
        flags |= RequestNameFlags::ReplaceExisting;
    }
    match bus.request_name_with_flags(NAME, flags) {
        Ok(RequestNameReply::PrimaryOwner | RequestNameReply::AlreadyOwner) => Ok(()),
        Ok(_) | Err(zbus::Error::NameTaken) => Err(format!(
            "{}. Stop it and run this again.",
            provided(bus, NAME)
        )),
        Err(err) => Err(format!("cannot acquire the D-Bus name {NAME}: {err}")),
    }
}

/// Takes the name the desktop portal calls. Not having it only costs
/// sandboxed programs their keys, so the caller may carry on without.
pub fn own_portal_name(bus: &Connection, replace: bool) -> Result<(), String> {
    let mut flags = RequestNameFlags::DoNotQueue.into();
    if replace {
        flags |= RequestNameFlags::ReplaceExisting;
    }
    match bus.request_name_with_flags(PORTAL_NAME, flags) {
        Ok(RequestNameReply::PrimaryOwner | RequestNameReply::AlreadyOwner) => Ok(()),
        Ok(_) | Err(zbus::Error::NameTaken) => {
            Err(format!("another program provides {PORTAL_NAME}"))
        }
        Err(err) => Err(format!(
            "cannot acquire the D-Bus name {PORTAL_NAME}: {err}"
        )),
    }
}

/// Takes KWallet's names where nobody has them, and returns those that
/// were taken. A name with an owner is left to it: a desktop that runs
/// KWallet's own daemon keeps it until the user says otherwise, whatever
/// this service was told about replacing a keyring.
pub fn own_kwallet_names(bus: &Connection) -> Vec<&'static str> {
    let mut owned = Vec::new();
    for name in KWALLET_NAMES {
        match bus.request_name_with_flags(name, RequestNameFlags::DoNotQueue.into()) {
            Ok(RequestNameReply::PrimaryOwner | RequestNameReply::AlreadyOwner) => owned.push(name),
            Ok(_) | Err(zbus::Error::NameTaken) => eprintln!(
                "vault-session: {}, KWallet clients of that name stay with it",
                provided(bus, name)
            ),
            Err(err) => eprintln!("vault-session: cannot acquire the D-Bus name {name}: {err}"),
        }
    }
    owned
}

/// Says who has a name: "X is provided by kwalletd6 (pid 1402)".
fn provided(bus: &Connection, name: &str) -> String {
    match owner(bus, name) {
        Some(who) => format!("{name} is provided by {who}"),
        None => format!("another program provides {name}"),
    }
}

/// Describes the current owner of a name by the file name of its
/// executable, for an error message.
fn owner(bus: &Connection, name: &str) -> Option<String> {
    let unique = unique_owner(bus, name)?;
    let reply = bus
        .call_method(
            Some(BUS),
            BUS_PATH,
            Some(BUS),
            "GetConnectionUnixProcessID",
            &(unique.as_str(),),
        )
        .ok()?;
    let pid: u32 = reply.body().deserialize().ok()?;
    Some(match std::fs::read_link(format!("/proc/{pid}/exe")) {
        Ok(exe) => match exe.file_name() {
            Some(file) => format!("{} (pid {pid})", file.to_string_lossy()),
            None => format!("pid {pid}"),
        },
        Err(_) => format!("pid {pid}"),
    })
}

/// Asks to hear when clients leave the bus.
pub fn watch_departures(bus: &Connection) -> zbus::Result<()> {
    // The third argument is the new owner: empty when a name is given up.
    let rule = format!(
        "type='signal',sender='{BUS}',path='{BUS_PATH}',interface='{BUS}',\
         member='NameOwnerChanged',arg2=''"
    );
    bus.call_method(Some(BUS), BUS_PATH, Some(BUS), "AddMatch", &(rule,))?;
    Ok(())
}

/// The process behind a unique bus name, as a pidfd the bus took from the
/// client's socket. A bus that cannot say is not guessed around: a PID
/// could have been reused by the time anyone looks at it.
pub fn process_of(bus: &Connection, sender: &str) -> Result<OwnedFd, Fault> {
    let refuse = |why: &str| Fault::AccessDenied(format!("cannot identify the caller: {why}"));
    let reply = bus
        .call_method(
            Some(BUS),
            BUS_PATH,
            Some(BUS),
            "GetConnectionCredentials",
            &(sender,),
        )
        .map_err(|err| refuse(&err.to_string()))?;
    let credentials: ConnectionCredentials = reply
        .body()
        .deserialize()
        .map_err(|err| refuse(&err.to_string()))?;
    let fd = credentials
        .process_fd()
        .ok_or_else(|| refuse("the message bus does not report a pidfd for its clients"))?;
    fd.as_fd()
        .try_clone_to_owned()
        .map_err(|err| refuse(&err.to_string()))
}

/// Whether this bus says which process a caller is, tried on this
/// service's own connection. Without that every call would have to be
/// refused, so the name is better left to a keyring that can serve it.
pub fn names_processes(bus: &Connection) -> Result<(), String> {
    let me = bus
        .unique_name()
        .ok_or("the message bus assigned no unique name to this connection")?;
    process_of(bus, me.as_str()).map(drop).map_err(|fault| {
        let why = match fault {
            Fault::AccessDenied(why) => why,
            _ => "cannot identify the caller".to_owned(),
        };
        format!(
            "{why}. This requires dbus 1.15.8 or dbus-broker 34, or later. \
             Not providing {NAME} on this bus."
        )
    })
}

/// The environment of the user's service manager, which a session keeps
/// up to date with where it shows windows. `None` where there is no such
/// manager on this bus.
pub fn session_environment(bus: &Connection) -> Option<Vec<String>> {
    let reply = bus
        .call_method(
            Some("org.freedesktop.systemd1"),
            "/org/freedesktop/systemd1",
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &("org.freedesktop.systemd1.Manager", "Environment"),
        )
        .ok()?;
    let body = reply.body();
    let value: zbus::zvariant::Value<'_> = body.deserialize().ok()?;
    Vec::<String>::try_from(value).ok()
}

/// Counts method calls that have been read and not handled yet.
#[derive(Clone, Default)]
pub struct Backlog(Arc<AtomicUsize>);

impl Backlog {
    pub fn handled(&self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Passes on what arrives from the bus until the connection ends.
///
/// This thread never waits on the service: the bus library hands every
/// message to every reader, so a reader that stalls would also hold up the
/// replies the service's own thread is waiting for.
pub fn read(messages: MessageIterator, bus: Connection, out: Sender<Input>, backlog: Backlog) {
    for msg in messages {
        let Ok(msg) = msg else { break };
        let input = match msg.message_type() {
            Type::MethodCall => {
                if backlog.0.fetch_add(1, Ordering::Relaxed) >= MAX_BACKLOG {
                    backlog.handled();
                    let _ = bus.reply_error(
                        &msg.header(),
                        "org.freedesktop.DBus.Error.LimitsExceeded",
                        &("too many calls are pending",),
                    );
                    continue;
                }
                Input::Call(msg)
            }
            Type::Signal => match from_the_bus(&msg) {
                Some(input) => input,
                None => continue,
            },
            _ => continue,
        };
        if out.send(input).is_err() {
            return;
        }
    }
    let _ = out.send(Input::Closed);
}

/// What a signal from the bus itself means to the service.
fn from_the_bus(msg: &Message) -> Option<Input> {
    let header = msg.header();
    if header.sender()?.as_str() != BUS || header.interface()?.as_str() != BUS {
        return None;
    }
    let body = msg.body();
    match header.member()?.as_str() {
        "NameOwnerChanged" => {
            let (name, _, new): (String, String, String) = body.deserialize().ok()?;
            (new.is_empty() && name.starts_with(':')).then_some(Input::Gone(name))
        }
        "NameLost" => {
            let name: String = body.deserialize().ok()?;
            (name == NAME).then_some(Input::NameLost)
        }
        _ => None,
    }
}

pub(crate) fn unique_owner(bus: &Connection, name: &str) -> Option<String> {
    bus.call_method(Some(BUS), BUS_PATH, Some(BUS), "GetNameOwner", &(name,))
        .ok()?
        .body()
        .deserialize()
        .ok()
}
