//! The Secret Service objects, served from one thread.
//!
//! There is no object tree in memory. A call names a path, the path says
//! what it is about, and the answer is put together from what the core says
//! at that moment, for the process that sent the call. So two clients can
//! be told different things about the same item, and nothing here can go
//! stale.

use crate::fault::Fault;
use crate::link::{Link, LinkError, Notice};
use crate::paths;
use crate::paths::{Folder, Target};
use crate::sessions::Session;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Instant;
use vaultd_proto::{
    ConsentWhat, CreateCollection, CreateItem, ErrorCode, Id, ItemRef, Reply, UpdateItem,
};
use zbus::blocking::Connection;
use zbus::message::{Flags, Message};
use zbus::zvariant::{DynamicType, ObjectPath, Type};

mod events;
mod kwallet;
mod methods;
mod objects;
mod peers;
mod portal;
mod prompts;
mod properties;

pub const SERVICE: &str = "org.freedesktop.Secret.Service";
pub const COLLECTION: &str = "org.freedesktop.Secret.Collection";
pub const ITEM: &str = "org.freedesktop.Secret.Item";
pub const SESSION: &str = "org.freedesktop.Secret.Session";
pub const PROMPT: &str = "org.freedesktop.Secret.Prompt";
pub const PORTAL_SECRET: &str = "org.freedesktop.impl.portal.Secret";
const PORTAL_REQUEST: &str = "org.freedesktop.impl.portal.Request";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const INTROSPECTABLE: &str = "org.freedesktop.DBus.Introspectable";
const PEER: &str = "org.freedesktop.DBus.Peer";

/// The attribute libsecret keeps an item's schema in, which is also what
/// the `Type` property shows.
const SCHEMA_ATTR: &str = "xdg:schema";
const GENERIC_TYPE: &str = "org.freedesktop.Secret.Generic";

/// Items one `Unlock` or `GetSecrets` may name, as the core limits them.
const MAX_BATCH: usize = 256;

/// Something for the service's thread to act on.
pub enum Input {
    Call(Message),
    /// A client left the bus.
    Gone(String),
    Core(Notice),
    /// Another service took the name.
    NameLost,
    /// The bus connection ended.
    Closed,
}

/// Why [`Service::run`] returned.
#[derive(Debug, PartialEq, Eq)]
pub enum Ended {
    NameLost,
    BusClosed,
}

struct Peer {
    /// The process that opened the client's bus connection, as the bus
    /// reported it.
    pidfd: OwnedFd,
    /// Who it is, for the log.
    program: String,
    sessions: HashMap<String, Session>,
    /// Items this client was last told are unlocked, so it can be told when
    /// that stops being true.
    unlocked: HashSet<Id>,
}

/// A change to an item whose reply may have to wait for the user.
#[derive(Clone)]
enum Write {
    Create(CreateItem),
    Update(UpdateItem),
    Conditional(UpdateItem, u64),
}

/// A sandboxed program's key the portal is waiting for.
struct Retrieval {
    msg: Message,
    /// The path the portal gave the request, to cancel it by.
    handle: String,
    app: String,
    /// Where the key is to be written.
    out: OwnedFd,
}

enum Job {
    /// `Service.Unlock`: the objects that were not open at the time.
    Unlock(Vec<String>),
    DeleteItem(Id),
    CreateCollection(CreateCollection),
    /// A write that was refused for lack of consent. The call it came in
    /// has not been answered yet.
    Held(Message, Write),
    /// Portal requests that arrived while the store was locked. None has
    /// been answered yet, and one question to the user covers them all.
    Portal(Vec<Retrieval>),
    /// A call on KWallet's interface that has not been answered yet.
    KWallet(kwallet::Waiting),
}

impl Job {
    /// Whether the client was given a prompt object for this.
    fn has_prompt(&self) -> bool {
        !matches!(self, Job::Held(..) | Job::Portal(_) | Job::KWallet(_))
    }
}

/// One thing the user has to agree to before a job can run.
struct Asking {
    owner: String,
    what: ConsentWhat,
    job: Job,
    /// The core's request, once the user is being asked.
    consent: Option<Id>,
    made: Instant,
}

pub struct Service {
    bus: Connection,
    link: Link,
    peers: HashMap<String, Peer>,
    asking: HashMap<String, Asking>,
    /// Where the session showed windows when this service started. A core
    /// started before the session has no display of its own.
    display: BTreeMap<String, String>,
    /// The prompt to start when the core asks for one, and how many of
    /// those are running.
    prompt: Option<PathBuf>,
    prompts: Arc<AtomicUsize>,
    serial: u64,
    /// What KWallet's interface keeps, where it is served.
    kwallet: Option<kwallet::State>,
}

/// One method call and the parts of its header every handler needs.
struct Request<'a> {
    msg: &'a Message,
    sender: &'a str,
    path: &'a str,
}

fn op(path: impl Into<String>) -> ObjectPath<'static> {
    ObjectPath::try_from(path.into()).expect("paths made here are valid")
}

fn none() -> ObjectPath<'static> {
    op(paths::NONE)
}

fn args<T>(msg: &Message) -> Result<T, Fault>
where
    T: for<'d> serde::Deserialize<'d> + Type,
{
    msg.body().deserialize().map_err(|_| {
        Fault::InvalidArgs("the arguments do not match this method's signature".into())
    })
}

fn unexpected(reply: Reply) -> Fault {
    eprintln!("vault-session: unexpected reply from vaultd ({reply:?})");
    Fault::Failed("unexpected reply from vaultd".into())
}

/// The same for a caller that passes the core's errors on.
fn odd(reply: Reply) -> LinkError {
    unexpected(reply);
    LinkError::Refused(vaultd_proto::ErrorBody::new(
        ErrorCode::Internal,
        "unexpected reply from vaultd".to_owned(),
    ))
}

/// The last part of a path.
fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn item_path(item: &ItemRef) -> ObjectPath<'static> {
    op(paths::item(&item.collection, &item.id))
}

fn consent_refused(err: &LinkError) -> Option<Id> {
    match err {
        LinkError::Refused(body) if body.code == ErrorCode::NeedsConsent => body.item,
        _ => None,
    }
}

impl Service {
    /// `prompt` is the program started when the core says it wants a
    /// prompt and cannot show one itself.
    pub fn new(
        bus: Connection,
        link: Link,
        display: BTreeMap<String, String>,
        prompt: Option<PathBuf>,
    ) -> Service {
        Service {
            bus,
            link,
            peers: HashMap::new(),
            asking: HashMap::new(),
            display,
            prompt,
            prompts: Arc::new(AtomicUsize::new(0)),
            serial: 0,
            kwallet: None,
        }
    }

    /// Serves until the bus connection or the name is gone. `handled` is
    /// called after each method call has been dealt with.
    pub fn run(
        mut self,
        inputs: impl IntoIterator<Item = Input>,
        mut handled: impl FnMut(),
    ) -> Ended {
        for input in inputs {
            match input {
                Input::Call(msg) => {
                    self.call(&msg);
                    handled();
                }
                Input::Gone(name) => self.forget(&name),
                Input::Core(Notice::Event(event)) => self.event(event),
                Input::Core(Notice::Lost) => self.core_lost(),
                Input::NameLost => return Ended::NameLost,
                Input::Closed => return Ended::BusClosed,
            }
        }
        Ended::BusClosed
    }

    fn fresh(&mut self, prefix: &str) -> String {
        self.serial += 1;
        format!("{prefix}{}", self.serial)
    }

    fn reply<B>(&self, msg: &Message, body: &B)
    where
        B: serde::Serialize + DynamicType,
    {
        if msg
            .primary_header()
            .flags()
            .contains(Flags::NoReplyExpected)
        {
            return;
        }
        if let Err(err) = self.bus.reply(&msg.header(), body) {
            eprintln!("vault-session: cannot send a reply: {err}");
        }
    }

    fn fail(&self, msg: &Message, fault: &Fault) {
        if msg
            .primary_header()
            .flags()
            .contains(Flags::NoReplyExpected)
        {
            return;
        }
        if let Err(err) = self
            .bus
            .reply_error(&msg.header(), fault.name(), &(fault.message(),))
        {
            eprintln!("vault-session: cannot send an error: {err}");
        }
    }

    fn signal<B>(&self, to: Option<&str>, path: &str, interface: &str, name: &str, body: &B)
    where
        B: serde::Serialize + DynamicType,
    {
        if let Err(err) = self.bus.emit_signal(to, path, interface, name, body) {
            eprintln!("vault-session: cannot send the {name} signal: {err}");
        }
    }

    fn call(&mut self, msg: &Message) {
        let header = msg.header();
        let (Some(sender), Some(path), Some(member)) =
            (header.sender(), header.path(), header.member())
        else {
            return;
        };
        let request = Request {
            msg,
            sender: sender.as_str(),
            path: path.as_str(),
        };
        let interface = header.interface().map(|name| name.as_str());
        if let Err(fault) = self.dispatch(&request, interface, member.as_str()) {
            self.fail(msg, &fault);
        }
    }

    fn dispatch(
        &mut self,
        rq: &Request<'_>,
        interface: Option<&str>,
        member: &str,
    ) -> Result<(), Fault> {
        let target = paths::parse(rq.path).ok_or(Fault::NoSuchObject)?;
        if matches!(target, Target::KWallet | Target::Folder(Folder::Modules))
            && self.kwallet.is_none()
        {
            return Err(Fault::NoSuchObject);
        }
        match (interface, member) {
            (Some(PEER), "Ping") => {
                self.reply(rq.msg, &());
                return Ok(());
            }
            (Some(PEER), "GetMachineId") => {
                let id = std::fs::read_to_string("/etc/machine-id")
                    .map_err(|_| Fault::Failed("cannot read /etc/machine-id".into()))?;
                self.reply(rq.msg, &(id.trim(),));
                return Ok(());
            }
            (Some(PEER), _) => return Err(Fault::UnknownMethod),
            (Some(INTROSPECTABLE) | None, "Introspect") => {
                let xml = self.introspect(rq, &target)?;
                self.reply(rq.msg, &(xml,));
                return Ok(());
            }
            _ => {}
        }

        // Everything from here on is done for a process, and the bus has to
        // say which.
        self.know(rq.sender)?;
        if interface == Some(PROPERTIES) {
            return self.properties(rq, &target, member);
        }
        let on = |own: &str| interface.is_none_or(|given| given == own);
        match &target {
            Target::Service if on(SERVICE) => self.service(rq, member),
            Target::Collection(named) if on(COLLECTION) => self.on_collection(rq, named, member),
            Target::Item(named, id) if on(ITEM) => self.on_item(rq, named, id, member),
            Target::Session(name) if on(SESSION) => self.on_session(rq, name, member),
            Target::Prompt(name) if on(PROMPT) => self.on_prompt(rq, name, member),
            Target::Portal if on(PORTAL_SECRET) => self.on_portal(rq, member),
            Target::PortalRequest(handle) if on(PORTAL_REQUEST) => {
                self.on_portal_request(rq, handle, member)
            }
            Target::KWallet if on(kwallet::INTERFACE) => self.on_kwallet(rq, member),
            Target::Folder(_) => Err(Fault::UnknownMethod),
            _ => Err(Fault::UnknownInterface),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::file_name;

    #[test]
    fn programs_go_by_file_name() {
        assert_eq!(file_name("/usr/bin/secret-tool"), "secret-tool");
        assert_eq!(file_name("helium"), "helium");
    }
}
