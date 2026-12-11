//! The Secret Service objects, served from one thread.
//!
//! There is no object tree in memory. A call names a path, the path says
//! what it is about, and the answer is put together from what the core says
//! at that moment, for the process that sent the call. So two clients can
//! be told different things about the same item, and nothing here can go
//! stale.

mod kwallet;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write as _;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use vaultd_proto::{
    Access, Attrs, ById, Call, CollectionInfo, CollectionRef, ConsentInfo, ConsentState,
    ConsentWhat, CreateCollection, CreateItem, ErrorCode, Event, Id, ItemRef, Lifetime, ListItems,
    MetadataMode, Ops, Reply, RequestAccess, Search, Secret, StartConsent, UpdateItem,
};
use zbus::blocking::Connection;
use zbus::message::{Flags, Message};
use zbus::zvariant::{DynamicType, ObjectPath, OwnedObjectPath, OwnedValue, Type, Value};

use crate::dh;
use crate::fault::{self, Fault};
use crate::introspect;
use crate::link::{Link, LinkError, Notice};
use crate::paths::{self, Folder, Named, Target};
use crate::sessions::{self, Session, Wire};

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

const MAX_SESSIONS: usize = 32;
/// Bus connections known at once.
const MAX_PEERS: usize = 512;
/// Requests one client may have waiting for the user or for `Prompt`.
const MAX_ASKING: usize = 8;
/// How long a prompt nobody started is kept.
const UNSTARTED: Duration = Duration::from_secs(300);
/// Items one `Unlock` or `GetSecrets` may name, as the core limits them.
const MAX_BATCH: usize = 256;
/// Sandboxed programs that may wait for the store to open at one time.
const MAX_WAITING_APPS: usize = 64;

/// What marks the item holding a sandboxed program's key, as GNOME's
/// keyring marks it.
const APP_SCHEMA: &str = "org.freedesktop.portal.Secret";
const APP_ATTR: &str = "app_id";
/// Bytes in a new key for a sandboxed program.
const APP_KEY_BYTES: usize = 64;

/// How a portal request ended, in the portal's numbers.
const PORTAL_DONE: u32 = 0;
const PORTAL_CANCELLED: u32 = 1;
const PORTAL_FAILED: u32 = 2;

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
    sessions: usize,
    /// Items this client was last told are unlocked, so it can be told when
    /// that stops being true.
    unlocked: HashSet<Id>,
}

/// A change to an item whose reply may have to wait for the user.
#[derive(Clone)]
enum Write {
    Create(CreateItem),
    Update(UpdateItem),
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
    sessions: HashMap<String, Session>,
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

/// Prompts this service has running at once, at most. The core asks for
/// one at a time; this is for a core that does not.
const MAX_PROMPTS: usize = 4;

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

/// The program behind a pidfd, as the log names it: the file name of its
/// executable. The pidfd is only read here, to say who, never to decide.
fn program(pidfd: &OwnedFd) -> String {
    let fdinfo = format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd());
    let pid = std::fs::read_to_string(fdinfo).ok().and_then(|info| {
        info.lines()
            .find_map(|line| line.strip_prefix("Pid:"))
            .and_then(|pid| pid.trim().parse::<i32>().ok())
            .filter(|pid| *pid > 0)
    });
    let Some(pid) = pid else {
        return "exited process".to_owned();
    };
    match std::fs::read_link(format!("/proc/{pid}/exe")) {
        Ok(exe) => file_name(&exe.to_string_lossy()).to_owned(),
        Err(_) => format!("pid {pid}"),
    }
}

/// The last part of a path.
fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// The first 12 hex digits of an id, as people are shown it.
fn short(id: &Id) -> String {
    id.to_string().chars().take(12).collect()
}

/// What a request is for, as the log says it: "read npm (fcffa38467e7)",
/// "unlock the store".
fn wanted(what: &ConsentWhat, names: &[String]) -> String {
    let ConsentWhat::Access(access) = what else {
        return "unlock the store".to_owned();
    };
    let mut verbs = Vec::new();
    if access.ops.read {
        verbs.push("read");
    }
    if access.ops.write {
        verbs.push("change");
    }
    if access.ops.delete {
        verbs.push("delete");
    }
    let objects = match names {
        [one] => one.clone(),
        _ => format!("{} items", access.items.len()),
    };
    format!("{} {objects}", verbs.join(" and "))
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

/// The label, attributes and type from the properties given to `CreateItem`.
fn item_properties(mut given: HashMap<String, OwnedValue>) -> Result<(String, Attrs), Fault> {
    let bad = |what: &str| Fault::InvalidArgs(format!("the item's {what} has the wrong type"));
    let label = match given.remove("org.freedesktop.Secret.Item.Label") {
        Some(value) => String::try_from(value).map_err(|_| bad("label"))?,
        None => String::new(),
    };
    let mut attrs: Attrs = match given.remove("org.freedesktop.Secret.Item.Attributes") {
        Some(value) => HashMap::<String, String>::try_from(value)
            .map_err(|_| bad("attributes"))?
            .into_iter()
            .collect(),
        None => Attrs::new(),
    };
    if let Some(value) = given.remove("org.freedesktop.Secret.Item.Type") {
        let kind = String::try_from(value).map_err(|_| bad("type"))?;
        if !kind.is_empty() && kind != GENERIC_TYPE && !attrs.contains_key(SCHEMA_ATTR) {
            attrs.insert(SCHEMA_ATTR.to_owned(), kind);
        }
    }
    Ok((label, attrs))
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
            sessions: HashMap::new(),
            asking: HashMap::new(),
            display,
            prompt,
            prompts: Arc::new(AtomicUsize::new(0)),
            serial: 0,
            kwallet: None,
        }
    }

    /// Where the session shows its windows now. This service can outlive
    /// the session it started in, and the next session may show them
    /// somewhere else.
    fn display_now(&self) -> BTreeMap<String, String> {
        let mut display = self.display.clone();
        if let Some(now) = crate::bus::session_environment(&self.bus) {
            crate::refresh(&mut display, &now);
        }
        display
    }

    /// Starts the prompt for a core that cannot: one that runs as a user
    /// of its own has no way to the display. The prompt connects to the
    /// core by itself and is told what to ask; the password goes from it
    /// to the core and not through here.
    fn show_prompt(&self) {
        let Some(program) = &self.prompt else {
            eprintln!(
                "vault-session: vaultd needs a prompt shown, but vault-prompt is not installed \
                 next to vault-session. Run `vaultctl consent` to answer from a terminal."
            );
            return;
        };
        if self.prompts.load(Ordering::Relaxed) >= MAX_PROMPTS {
            return;
        }
        let started = Command::new(program)
            .arg("--attach")
            .arg(self.link.path())
            .envs(self.display_now())
            .stdin(Stdio::null())
            .spawn();
        let mut prompt = match started {
            Ok(prompt) => prompt,
            Err(err) => {
                eprintln!("vault-session: cannot start {}: {err}", program.display());
                return;
            }
        };
        let running = Arc::clone(&self.prompts);
        running.fetch_add(1, Ordering::Relaxed);
        let waiter = thread::Builder::new().name("prompt".into()).spawn(move || {
            let _ = prompt.wait();
            running.fetch_sub(1, Ordering::Relaxed);
        });
        if waiter.is_err() {
            // The prompt runs all the same; it is only not waited for.
            self.prompts.fetch_sub(1, Ordering::Relaxed);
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

    // --- plumbing ----------------------------------------------------------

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

    /// Tells one client, or everyone, that an object's lock state changed.
    fn locked_changed(&self, to: Option<&str>, path: &str, interface: &str, locked: bool) {
        let changed = HashMap::from([("Locked", Value::from(locked))]);
        self.signal(
            to,
            path,
            PROPERTIES,
            "PropertiesChanged",
            &(interface, changed, Vec::<&str>::new()),
        );
    }

    /// Makes sure the bus has said which process `sender` is.
    fn know(&mut self, sender: &str) -> Result<(), Fault> {
        if self.peers.contains_key(sender) {
            return Ok(());
        }
        // Each one holds a descriptor. A bus lets one user have a few
        // hundred connections, so this is not reached by programs that
        // mean well.
        if self.peers.len() >= MAX_PEERS {
            return Err(Fault::LimitsExceeded(
                "too many programs are using the keyring at once".into(),
            ));
        }
        let pidfd = crate::bus::process_of(&self.bus, sender)?;
        self.peers.insert(
            sender.to_owned(),
            Peer {
                program: program(&pidfd),
                pidfd,
                sessions: 0,
                unlocked: HashSet::new(),
            },
        );
        Ok(())
    }

    /// A request to the core for the client that sent the call.
    fn ask(&mut self, sender: &str, call: Call) -> Result<Reply, LinkError> {
        self.ask_as(sender, None, call)
    }

    /// Like [`Service::ask`], for a request the portal `sender` makes for
    /// the Flatpak or snap app `app`. The core records it under the app id.
    fn ask_for_portal_app(
        &mut self,
        sender: &str,
        app: &str,
        call: Call,
    ) -> Result<Reply, LinkError> {
        self.ask_as(sender, Some(app), call)
    }

    fn ask_as(&mut self, sender: &str, app: Option<&str>, call: Call) -> Result<Reply, LinkError> {
        if let Err(fault) = self.know(sender) {
            return Err(LinkError::Refused(vaultd_proto::ErrorBody::new(
                ErrorCode::Denied,
                fault.message(),
            )));
        }
        let pidfd = self.peers[sender].pidfd.as_fd();
        match app {
            Some(app) => self.link.call_for_portal_app(call, pidfd, app),
            None => self.link.call(call, Some(pidfd)),
        }
    }

    /// Remembers what a client was told about an item's lock state.
    fn told(&mut self, sender: &str, item: &ItemRef) {
        if let Some(peer) = self.peers.get_mut(sender) {
            if item.access == Access::Granted {
                peer.unlocked.insert(item.id);
            } else {
                peer.unlocked.remove(&item.id);
            }
        }
    }

    fn collections(&self) -> Result<Vec<CollectionInfo>, Fault> {
        match self.link.call(Call::ListCollections, None) {
            Ok(Reply::Collections(all)) => Ok(all),
            Ok(other) => Err(unexpected(other)),
            // A store that has not been set up yet has no collections.
            Err(LinkError::Refused(body)) if body.code == ErrorCode::Invalid => Ok(Vec::new()),
            Err(err) => Err(err.into()),
        }
    }

    fn collection(&self, named: &Named) -> Result<CollectionInfo, Fault> {
        let all = self.collections()?;
        let has = |info: &CollectionInfo, alias: &str| info.aliases.iter().any(|a| a == alias);
        let found = match named {
            Named::Id(id) => all.iter().find(|info| info.id == *id),
            Named::Alias(name) => all.iter().find(|info| has(info, name)).or_else(|| {
                // Clients that hard-code the path of GNOME's login keyring
                // mean the default collection.
                (name == "login")
                    .then(|| all.iter().find(|info| has(info, "default")))
                    .flatten()
            }),
        };
        found.cloned().ok_or(Fault::NoSuchObject)
    }

    /// An item as the calling client may see it.
    fn item(&mut self, sender: &str, named: &Named, id: &Id) -> Result<ItemRef, Fault> {
        let item = match self.ask(sender, Call::GetItem(ById { id: *id }))? {
            Reply::Item(item) => item,
            other => return Err(unexpected(other)),
        };
        let collection = match named {
            Named::Id(collection) => *collection,
            Named::Alias(_) => self.collection(named)?.id,
        };
        if collection != item.collection {
            return Err(Fault::NoSuchObject);
        }
        self.told(sender, &item);
        Ok(item)
    }

    fn search(
        &mut self,
        sender: &str,
        attrs: Attrs,
        collection: Option<Id>,
    ) -> Result<Vec<ItemRef>, Fault> {
        let search = Search {
            attrs,
            collection: collection.map(CollectionRef::Id),
        };
        match self.ask(sender, Call::Search(search))? {
            Reply::Items(items) => {
                for item in &items {
                    self.told(sender, item);
                }
                Ok(items)
            }
            other => Err(unexpected(other)),
        }
    }

    /// The session a call names, if the caller opened it.
    fn session(&self, sender: &str, path: &ObjectPath<'_>) -> Result<&Session, Fault> {
        match paths::parse(path.as_str()) {
            Some(Target::Session(name)) => self
                .sessions
                .get(&name)
                .filter(|session| session.owner == sender)
                .ok_or(Fault::NoSession),
            _ => Err(Fault::NoSession),
        }
    }

    fn decode(&self, sender: &str, wire: Wire) -> Result<(Secret, String), Fault> {
        let (session, parameters, value, content_type) = wire;
        let secret = self
            .session(sender, &session)?
            .open(&parameters, value)
            .ok_or_else(|| Fault::InvalidArgs("cannot decrypt the secret".into()))?;
        Ok((secret, content_type))
    }

    // --- dispatch ----------------------------------------------------------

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

    fn introspect(&mut self, rq: &Request<'_>, target: &Target) -> Result<String, Fault> {
        let own = |names: &HashMap<String, String>| -> Vec<String> {
            let mut names: Vec<String> = names
                .iter()
                .filter(|(_, owner)| owner.as_str() == rq.sender)
                .map(|(name, _)| name.clone())
                .collect();
            names.sort();
            names
        };
        let (interface, properties, children) = match target {
            Target::Folder(Folder::Above) => {
                let next: &[&str] = match rq.path {
                    "/" if self.kwallet.is_some() => &["modules", "org"],
                    "/" => &["org"],
                    "/org" => &["freedesktop"],
                    _ => &["portal", "secrets"],
                };
                (None, false, next.iter().map(|s| s.to_string()).collect())
            }
            Target::Folder(Folder::Portal) => (None, false, vec!["desktop".to_owned()]),
            Target::Folder(Folder::Modules) => (
                None,
                false,
                ["kwalletd5", "kwalletd6"].map(String::from).to_vec(),
            ),
            Target::KWallet => (Some(introspect::KWALLET), false, Vec::new()),
            Target::Portal => (Some(introspect::PORTAL_SECRET), true, Vec::new()),
            Target::PortalRequest(handle) => {
                self.retrieval(rq.sender, handle)
                    .ok_or(Fault::NoSuchObject)?;
                (Some(introspect::PORTAL_REQUEST), false, Vec::new())
            }
            Target::Service => (
                Some(introspect::SERVICE),
                true,
                ["collection", "aliases", "session", "prompt"]
                    .map(String::from)
                    .to_vec(),
            ),
            Target::Folder(Folder::Collections) => {
                let all = self.collections()?;
                (None, false, all.iter().map(|c| c.id.to_string()).collect())
            }
            Target::Folder(Folder::Aliases) => {
                let mut aliases: Vec<String> = self
                    .collections()?
                    .into_iter()
                    .flat_map(|info| info.aliases)
                    .filter(|alias| {
                        paths::parse(&format!("{}/aliases/{alias}", paths::ROOT)).is_some()
                    })
                    .collect();
                aliases.sort();
                (None, false, aliases)
            }
            Target::Folder(Folder::Sessions) => {
                let owners = self
                    .sessions
                    .iter()
                    .map(|(name, session)| (name.clone(), session.owner.clone()))
                    .collect();
                (None, false, own(&owners))
            }
            Target::Folder(Folder::Prompts) => {
                let owners = self
                    .asking
                    .iter()
                    .filter(|(_, asking)| asking.job.has_prompt())
                    .map(|(name, asking)| (name.clone(), asking.owner.clone()))
                    .collect();
                (None, false, own(&owners))
            }
            Target::Collection(named) => {
                let info = self.collection(named)?;
                let list = ListItems {
                    collection: CollectionRef::Id(info.id),
                };
                let items = match self.link.call(Call::ListItems(list), None)? {
                    Reply::Items(items) => items.iter().map(|item| item.id.to_string()).collect(),
                    other => return Err(unexpected(other)),
                };
                (Some(introspect::COLLECTION), true, items)
            }
            Target::Item(named, id) => {
                self.know(rq.sender)?;
                self.item(rq.sender, named, id)?;
                (Some(introspect::ITEM), true, Vec::new())
            }
            Target::Session(name) => {
                self.sessions.get(name).ok_or(Fault::NoSuchObject)?;
                (Some(introspect::SESSION), false, Vec::new())
            }
            Target::Prompt(name) => {
                self.asking.get(name).ok_or(Fault::NoSuchObject)?;
                (Some(introspect::PROMPT), false, Vec::new())
            }
        };
        Ok(introspect::document(interface, properties, &children))
    }

    // --- org.freedesktop.Secret.Service ------------------------------------

    fn service(&mut self, rq: &Request<'_>, member: &str) -> Result<(), Fault> {
        match member {
            "OpenSession" => self.open_session(rq),
            "CreateCollection" => self.create_collection(rq),
            "SearchItems" => {
                let attrs: Attrs = args(rq.msg)?;
                let (unlocked, locked): (Vec<_>, Vec<_>) = self
                    .search(rq.sender, attrs, None)?
                    .into_iter()
                    .partition(|item| item.access == Access::Granted);
                let paths = |items: Vec<ItemRef>| items.iter().map(item_path).collect::<Vec<_>>();
                self.reply(rq.msg, &(paths(unlocked), paths(locked)));
                Ok(())
            }
            "Unlock" => self.unlock(rq),
            "Lock" => self.lock(rq),
            "GetSecrets" => self.get_secrets(rq),
            "ReadAlias" => {
                let name: String = args(rq.msg)?;
                let path = match self.collection(&Named::Alias(name)) {
                    Ok(info) => op(paths::collection(&info.id)),
                    Err(Fault::NoSuchObject) => none(),
                    Err(fault) => return Err(fault),
                };
                self.reply(rq.msg, &(path,));
                Ok(())
            }
            "SetAlias" => {
                let (name, path): (String, OwnedObjectPath) = args(rq.msg)?;
                // Moving an alias changes where every other client's
                // secrets go. That is an administrative change, which the
                // vault takes with a password on a terminal.
                let current = self.collection(&Named::Alias(name.clone())).ok();
                let wanted = match paths::parse(path.as_str()) {
                    Some(Target::Collection(named)) => Some(self.collection(&named)?.id),
                    _ if path.as_str() == paths::NONE => None,
                    _ => return Err(Fault::NoSuchObject),
                };
                if current.map(|info| info.id) == wanted {
                    self.reply(rq.msg, &());
                    return Ok(());
                }
                Err(Fault::NotSupported(format!(
                    "not supported over D-Bus. Use `vaultctl collection alias {name}` to change an alias."
                )))
            }
            _ => Err(Fault::UnknownMethod),
        }
    }

    fn open_session(&mut self, rq: &Request<'_>) -> Result<(), Fault> {
        let (algorithm, input): (String, OwnedValue) = args(rq.msg)?;
        if self.peers[rq.sender].sessions >= MAX_SESSIONS {
            return Err(Fault::LimitsExceeded("too many open sessions".into()));
        }
        let (session, output) = match algorithm.as_str() {
            sessions::PLAIN => (Session::plain(rq.sender), Value::from("")),
            sessions::DH_AES => {
                let bad = || {
                    Fault::InvalidArgs(
                        "the input must be the client's public key as an array of bytes".into(),
                    )
                };
                let theirs = Vec::<u8>::try_from(input).map_err(|_| bad())?;
                let ours = dh::Keypair::generate();
                let public = ours.public().to_vec();
                let key = ours.agree(&theirs).ok_or_else(bad)?;
                (Session::encrypted(rq.sender, key), Value::from(public))
            }
            _ => {
                return Err(Fault::NotSupported(format!(
                    "unsupported algorithm (expected `{}` or `{}`)",
                    sessions::PLAIN,
                    sessions::DH_AES
                )));
            }
        };
        let name = self.fresh("s");
        self.sessions.insert(name.clone(), session);
        self.peers.get_mut(rq.sender).expect("known above").sessions += 1;
        self.reply(rq.msg, &(output, op(paths::session(&name))));
        Ok(())
    }

    fn create_collection(&mut self, rq: &Request<'_>) -> Result<(), Fault> {
        let (mut properties, alias): (HashMap<String, OwnedValue>, String) = args(rq.msg)?;
        let label = match properties.remove("org.freedesktop.Secret.Collection.Label") {
            Some(value) => String::try_from(value)
                .map_err(|_| Fault::InvalidArgs("the label has the wrong type".into()))?,
            None => String::new(),
        };
        let alias = match alias.as_str() {
            "" => None,
            "default" => Some(alias),
            _ => {
                return Err(Fault::NotSupported(
                    "the only alias a client can set is `default`".into(),
                ));
            }
        };
        // The specification: a collection that already has the alias is
        // returned instead of a new one being made.
        if let Some(alias) = &alias
            && let Ok(existing) = self.collection(&Named::Alias(alias.clone()))
        {
            self.reply(rq.msg, &(op(paths::collection(&existing.id)), none()));
            return Ok(());
        }
        let new = CreateCollection {
            label,
            metadata: MetadataMode::Private,
            alias,
        };
        match self.ask(rq.sender, Call::CreateCollection(clone_collection(&new))) {
            Ok(Reply::Collection(info)) => {
                self.reply(rq.msg, &(op(paths::collection(&info.id)), none()));
                Ok(())
            }
            Ok(other) => Err(unexpected(other)),
            Err(LinkError::Refused(body)) if body.code == ErrorCode::Locked => {
                let prompt =
                    self.prompt(rq.sender, ConsentWhat::Unlock, Job::CreateCollection(new))?;
                self.reply(rq.msg, &(none(), op(paths::prompt(&prompt))));
                Ok(())
            }
            Err(err) => Err(err.into()),
        }
    }

    fn unlock(&mut self, rq: &Request<'_>) -> Result<(), Fault> {
        let objects: Vec<OwnedObjectPath> = args(rq.msg)?;
        let mut unlocked = Vec::new();
        let mut waiting = Vec::new();
        let mut items = Vec::new();
        for object in &objects {
            match paths::parse(object.as_str()) {
                Some(Target::Collection(named)) => match self.collection(&named) {
                    Ok(info) if info.locked => waiting.push(object.to_string()),
                    Ok(_) => unlocked.push(object.clone()),
                    Err(Fault::NoSuchObject) => {}
                    Err(fault) => return Err(fault),
                },
                Some(Target::Item(named, id)) => match self.item(rq.sender, &named, &id) {
                    Ok(item) if item.access == Access::Granted => unlocked.push(object.clone()),
                    Ok(item) => {
                        if items.len() < MAX_BATCH && !items.contains(&item.id) {
                            items.push(item.id);
                            waiting.push(object.to_string());
                        }
                    }
                    Err(Fault::NoSuchObject) => {}
                    Err(fault) => return Err(fault),
                },
                _ => {}
            }
        }
        if waiting.is_empty() {
            self.reply(rq.msg, &(unlocked, none()));
            return Ok(());
        }
        // One request covers a locked store and the items: the password
        // that answers it opens the store as well.
        let what = if items.is_empty() {
            ConsentWhat::Unlock
        } else {
            ConsentWhat::Access(RequestAccess {
                items,
                ops: Ops::READ,
                lifetime: Lifetime::Persistent,
            })
        };
        let prompt = self.prompt(rq.sender, what, Job::Unlock(waiting))?;
        self.reply(rq.msg, &(unlocked, op(paths::prompt(&prompt))));
        Ok(())
    }

    fn lock(&mut self, rq: &Request<'_>) -> Result<(), Fault> {
        let objects: Vec<OwnedObjectPath> = args(rq.msg)?;
        // The store locks as a whole. Asking to lock one item changes
        // nothing, so it is not reported as locked.
        let mut collections = Vec::new();
        for object in &objects {
            if let Some(Target::Collection(named)) = paths::parse(object.as_str())
                && self.collection(&named).is_ok()
            {
                collections.push(object.clone());
            }
        }
        if !collections.is_empty() {
            self.ask(rq.sender, Call::Lock)?;
        }
        self.reply(rq.msg, &(collections, none()));
        Ok(())
    }

    fn get_secrets(&mut self, rq: &Request<'_>) -> Result<(), Fault> {
        let (items, session): (Vec<OwnedObjectPath>, OwnedObjectPath) = args(rq.msg)?;
        self.session(rq.sender, &session)?;
        let mut secrets: HashMap<OwnedObjectPath, Wire> = HashMap::new();
        for path in items.iter().take(MAX_BATCH) {
            let Some(Target::Item(named, id)) = paths::parse(path.as_str()) else {
                continue;
            };
            // Items that are locked or gone are left out, as the
            // specification has it.
            let Ok(item) = self.item(rq.sender, &named, &id) else {
                continue;
            };
            if item.access != Access::Granted {
                continue;
            }
            if let Ok(wire) = self.read(rq.sender, &id, session.clone()) {
                secrets.insert(path.clone(), wire);
            }
        }
        self.reply(rq.msg, &(secrets,));
        Ok(())
    }

    /// Reads one secret for a client and encodes it for its session.
    fn read(
        &mut self,
        sender: &str,
        id: &Id,
        session_path: OwnedObjectPath,
    ) -> Result<Wire, Fault> {
        let reply = match self.ask(sender, Call::GetSecret(ById { id: *id }))? {
            Reply::Secret(reply) => reply,
            other => return Err(unexpected(other)),
        };
        let wire = self.session(sender, &session_path)?.seal(
            session_path.clone(),
            &reply.secret,
            &reply.content_type,
        );
        self.after_read(sender, id);
        Ok(wire)
    }

    /// A grant for one read is used up by it. A client that was told the
    /// item is unlocked hears that it no longer is.
    fn after_read(&mut self, sender: &str, id: &Id) {
        if !self
            .peers
            .get(sender)
            .is_some_and(|peer| peer.unlocked.contains(id))
        {
            return;
        }
        if let Ok(Reply::Item(item)) = self.ask(sender, Call::GetItem(ById { id: *id }))
            && item.access != Access::Granted
        {
            self.told(sender, &item);
            self.locked_changed(Some(sender), item_path(&item).as_str(), ITEM, true);
        }
    }

    // --- org.freedesktop.Secret.Collection ---------------------------------

    fn on_collection(
        &mut self,
        rq: &Request<'_>,
        named: &Named,
        member: &str,
    ) -> Result<(), Fault> {
        let info = self.collection(named)?;
        match member {
            "Delete" => Err(Fault::NotSupported(
                "not supported over D-Bus. Use `vaultctl collection delete` to delete a collection.".into(),
            )),
            "SearchItems" => {
                let attrs: Attrs = args(rq.msg)?;
                let found = self.search(rq.sender, attrs, Some(info.id))?;
                let paths: Vec<_> = found.iter().map(item_path).collect();
                self.reply(rq.msg, &(paths,));
                Ok(())
            }
            "CreateItem" => {
                let (properties, secret, replace): (HashMap<String, OwnedValue>, Wire, bool) =
                    args(rq.msg)?;
                let (label, attrs) = item_properties(properties)?;
                let (secret, content_type) = self.decode(rq.sender, secret)?;
                let new = CreateItem {
                    collection: CollectionRef::Id(info.id),
                    label,
                    attrs,
                    secret,
                    content_type,
                    replace,
                };
                self.write(rq, Write::Create(new))
            }
            _ => Err(Fault::UnknownMethod),
        }
    }

    // --- org.freedesktop.Secret.Item ---------------------------------------

    fn on_item(
        &mut self,
        rq: &Request<'_>,
        named: &Named,
        id: &Id,
        member: &str,
    ) -> Result<(), Fault> {
        // Also checks that the item is in the collection the path names.
        self.item(rq.sender, named, id)?;
        match member {
            "GetSecret" => {
                let session: OwnedObjectPath = args(rq.msg)?;
                self.session(rq.sender, &session)?;
                let wire = self.read(rq.sender, id, session)?;
                self.reply(rq.msg, &(wire,));
                Ok(())
            }
            "SetSecret" => {
                let (secret,): (Wire,) = args(rq.msg)?;
                let (secret, content_type) = self.decode(rq.sender, secret)?;
                self.write(
                    rq,
                    Write::Update(UpdateItem {
                        id: *id,
                        label: None,
                        attrs: None,
                        secret: Some(secret),
                        content_type: Some(content_type),
                    }),
                )
            }
            "Delete" => match self.ask(rq.sender, Call::DeleteItem(ById { id: *id })) {
                Ok(_) => {
                    self.reply(rq.msg, &(none(),));
                    Ok(())
                }
                Err(err) if consent_refused(&err).is_some() => {
                    let what = ConsentWhat::Access(RequestAccess {
                        items: vec![*id],
                        ops: Ops {
                            read: false,
                            write: false,
                            delete: true,
                        },
                        lifetime: Lifetime::Once,
                    });
                    let prompt = self.prompt(rq.sender, what, Job::DeleteItem(*id))?;
                    self.reply(rq.msg, &(op(paths::prompt(&prompt)),));
                    Ok(())
                }
                Err(err) => Err(err.into()),
            },
            _ => Err(Fault::UnknownMethod),
        }
    }

    /// Makes a change to an item. Where the vault wants the user's consent
    /// first, the call is not answered until the user has decided: these
    /// calls have no way to hand back a prompt, or have one that some
    /// clients ignore, taking the change for done.
    fn write(&mut self, rq: &Request<'_>, write: Write) -> Result<(), Fault> {
        match self.perform(rq.sender, write.clone()) {
            Ok(item) => {
                self.written(rq.msg, &write, &item);
                Ok(())
            }
            Err(err) => match consent_refused(&err) {
                Some(item) => {
                    let what = ConsentWhat::Access(RequestAccess {
                        items: vec![item],
                        ops: Ops {
                            read: false,
                            write: true,
                            delete: false,
                        },
                        lifetime: Lifetime::Persistent,
                    });
                    let name =
                        self.enqueue("h", rq.sender, what, Job::Held(rq.msg.clone(), write))?;
                    self.start(&name);
                    Ok(())
                }
                None => Err(err.into()),
            },
        }
    }

    fn perform(&mut self, sender: &str, write: Write) -> Result<ItemRef, LinkError> {
        let call = match write {
            Write::Create(new) => Call::CreateItem(new),
            Write::Update(update) => Call::UpdateItem(update),
        };
        match self.ask(sender, call)? {
            Reply::Item(item) => {
                self.told(sender, &item);
                Ok(item)
            }
            other => Err(odd(other)),
        }
    }

    /// Answers the call a write came in.
    fn written(&self, msg: &Message, write: &Write, item: &ItemRef) {
        match write {
            Write::Create(_) => self.reply(msg, &(item_path(item), none())),
            Write::Update(_) => self.reply(msg, &()),
        }
    }

    // --- org.freedesktop.Secret.Session ------------------------------------

    fn on_session(&mut self, rq: &Request<'_>, name: &str, member: &str) -> Result<(), Fault> {
        if !self
            .sessions
            .get(name)
            .is_some_and(|session| session.owner == rq.sender)
        {
            return Err(Fault::NoSuchObject);
        }
        match member {
            "Close" => {
                self.sessions.remove(name);
                if let Some(peer) = self.peers.get_mut(rq.sender) {
                    peer.sessions = peer.sessions.saturating_sub(1);
                }
                self.reply(rq.msg, &());
                Ok(())
            }
            _ => Err(Fault::UnknownMethod),
        }
    }

    // --- org.freedesktop.Secret.Prompt -------------------------------------

    /// Queues something the user has to agree to.
    fn enqueue(
        &mut self,
        prefix: &str,
        owner: &str,
        what: ConsentWhat,
        job: Job,
    ) -> Result<String, Fault> {
        // Prompts a client asked for and never started.
        let stale: Vec<String> = self
            .asking
            .iter()
            .filter(|(_, asking)| asking.consent.is_none() && asking.made.elapsed() > UNSTARTED)
            .map(|(name, _)| name.clone())
            .collect();
        for name in stale {
            self.complete(&name, false);
        }
        let own = self.asking.values().filter(|a| a.owner == owner).count();
        if own >= MAX_ASKING {
            return Err(Fault::LimitsExceeded(
                "too many requests are pending".into(),
            ));
        }
        let name = self.fresh(prefix);
        self.asking.insert(
            name.clone(),
            Asking {
                owner: owner.to_owned(),
                what,
                job,
                consent: None,
                made: Instant::now(),
            },
        );
        Ok(name)
    }

    /// A prompt object for the client to start.
    fn prompt(&mut self, owner: &str, what: ConsentWhat, job: Job) -> Result<String, Fault> {
        self.enqueue("p", owner, what, job)
    }

    fn on_prompt(&mut self, rq: &Request<'_>, name: &str, member: &str) -> Result<(), Fault> {
        let Some(asking) = self
            .asking
            .get(name)
            .filter(|asking| asking.owner == rq.sender && asking.job.has_prompt())
        else {
            return Err(Fault::NoSuchObject);
        };
        match member {
            "Prompt" => {
                let _window: String = args(rq.msg)?;
                if asking.consent.is_some() {
                    self.reply(rq.msg, &());
                    return Ok(());
                }
                // A request the core refuses outright fails this call with
                // the core's reason. Otherwise the answer only says the
                // prompt is on its way, and the outcome is the Completed
                // signal that follows it.
                let info = self.consent(name)?;
                self.reply(rq.msg, &());
                self.asked(name, info);
                Ok(())
            }
            "Dismiss" => {
                self.reply(rq.msg, &());
                if let Some(consent) = asking.consent {
                    let _ = self.ask(rq.sender, Call::CancelConsent(ById { id: consent }));
                }
                self.complete(name, false);
                Ok(())
            }
            _ => Err(Fault::UnknownMethod),
        }
    }

    /// Has the core ask the user, for a request whose call waits for the
    /// outcome.
    fn start(&mut self, name: &str) {
        if let Ok(info) = self.consent(name) {
            self.asked(name, info);
        }
    }

    /// Puts a request to the core. A refusal is logged and ends the
    /// request: a call waiting on it fails with the core's reason, and for
    /// a prompt object the reason is returned, for its `Prompt` call to
    /// fail with.
    fn consent(&mut self, name: &str) -> Result<ConsentInfo, Fault> {
        let Some(asking) = self.asking.get(name) else {
            return Err(Fault::NoSuchObject);
        };
        let owner = asking.owner.clone();
        let start = StartConsent {
            what: asking.what.clone(),
            display: self.display_now(),
        };
        let fault = match self.ask(&owner, Call::StartConsent(start)) {
            Ok(Reply::Consent(info)) => return Ok(info),
            Ok(other) => unexpected(other),
            Err(err) => Fault::from(err),
        };
        let Some(asking) = self.asking.remove(name) else {
            return Err(fault);
        };
        self.say_refused(&asking, &fault.message());
        match asking.job {
            Job::Held(msg, _) => self.fail(&msg, &fault),
            Job::Portal(waiting) => {
                for retrieval in waiting {
                    self.portal_reply(&retrieval.msg, PORTAL_CANCELLED);
                }
            }
            Job::KWallet(waiting) => self.kwallet_decided(&asking.owner, waiting, false),
            Job::Unlock(_) | Job::DeleteItem(_) | Job::CreateCollection(_) => {}
        }
        Err(fault)
    }

    /// Acts on what the core made of a request.
    fn asked(&mut self, name: &str, info: ConsentInfo) {
        match info.state {
            ConsentState::Pending => {
                // A program that asks for the same thing again is given
                // the request that is already waiting, which was said.
                let again = self.asking.values().any(|a| a.consent == Some(info.id));
                if let Some(asking) = self.asking.get_mut(name) {
                    asking.consent = Some(info.id);
                }
                if !again {
                    self.say_waiting(name, &info);
                }
            }
            // Nothing needed asking.
            ConsentState::Granted => self.complete(name, true),
            // Policy has already said no.
            ConsentState::Denied | ConsentState::Dismissed => {
                if let Some(asking) = self.asking.get(name) {
                    self.say_refused(asking, "policy denies this request");
                }
                self.complete(name, false);
            }
        }
    }

    /// One line in the log for a request the core turned down before
    /// anyone was asked. The client may only see a dismissed prompt.
    fn say_refused(&self, asking: &Asking, why: &str) {
        let who = self
            .peers
            .get(&asking.owner)
            .map_or("exited process", |peer| peer.program.as_str());
        let what = wanted(&asking.what, &self.names(asking));
        eprintln!("vault-session: {who}: {what} refused: {why}");
    }

    /// One line in the log for a request that waits for an answer. Without
    /// a prompter nothing else shows that it does.
    fn say_waiting(&self, name: &str, info: &ConsentInfo) {
        let Some(asking) = self.asking.get(name) else {
            return;
        };
        let who = match &info.subject.app_id {
            Some(app_id) => app_id.as_str(),
            None => file_name(&info.subject.exe),
        };
        eprintln!(
            "vault-session: {who}: {} waits for consent, request {} (vaultctl consent)",
            wanted(&asking.what, &self.names(asking)),
            short(&info.id),
        );
    }

    /// The name of the item a request is about, when it is about one: its
    /// label where this service may see it, or else its id.
    fn names(&self, asking: &Asking) -> Vec<String> {
        let ConsentWhat::Access(access) = &asking.what else {
            return Vec::new();
        };
        let [id] = access.items.as_slice() else {
            return Vec::new();
        };
        let given = match &asking.job {
            Job::Held(_, Write::Create(new)) => Some(new.label.clone()),
            _ => match self.link.call(Call::GetItem(ById { id: *id }), None) {
                Ok(Reply::Item(item)) => item.meta.map(|meta| meta.label),
                _ => None,
            },
        };
        let short = short(id);
        vec![match given.filter(|label| !label.is_empty()) {
            Some(label) => format!("{label} ({short})"),
            None => short,
        }]
    }

    /// Ends a request: runs its job if the user agreed and tells the client.
    fn complete(&mut self, name: &str, granted: bool) {
        let Some(asking) = self.asking.remove(name) else {
            return;
        };
        let owner = asking.owner.as_str();
        let path = paths::prompt(name);
        let completed = |service: &Service, dismissed: bool, result: Value<'_>| {
            service.signal(
                Some(owner),
                &path,
                PROMPT,
                "Completed",
                &(dismissed, result),
            );
        };
        match asking.job {
            Job::Unlock(objects) => {
                let opened = if granted {
                    self.opened(owner, &objects)
                } else {
                    Vec::new()
                };
                completed(self, !granted, Value::from(opened.clone()));
                // Only now is the client told each item changed. Some
                // clients take the first signal that reaches them after
                // starting a prompt for its outcome, whatever it is.
                for path in &opened {
                    if matches!(paths::parse(path.as_str()), Some(Target::Item(..))) {
                        self.locked_changed(Some(owner), path.as_str(), ITEM, false);
                    }
                }
            }
            Job::DeleteItem(id) => {
                let done = granted
                    && match self.ask(owner, Call::DeleteItem(ById { id })) {
                        Ok(_) => true,
                        Err(err) => {
                            eprintln!(
                                "vault-session: cannot delete {} after it was allowed: {}",
                                short(&id),
                                Fault::from(err).message()
                            );
                            false
                        }
                    };
                completed(self, !done, Value::from(""));
            }
            Job::CreateCollection(new) => {
                let made = match granted.then(|| self.ask(owner, Call::CreateCollection(new))) {
                    Some(Ok(Reply::Collection(info))) => Some(op(paths::collection(&info.id))),
                    Some(Err(err)) => {
                        eprintln!(
                            "vault-session: cannot create a collection after the store was \
                             unlocked: {}",
                            Fault::from(err).message()
                        );
                        None
                    }
                    _ => None,
                };
                completed(self, made.is_none(), Value::from(made.unwrap_or_else(none)));
            }
            Job::Held(msg, write) => {
                if !granted {
                    self.fail(&msg, &Fault::NotAllowed(fault::NOT_ALLOWED_TO_CHANGE));
                    return;
                }
                match self.perform(owner, write.clone()) {
                    Ok(item) => self.written(&msg, &write, &item),
                    Err(err) => self.fail(&msg, &err.into()),
                }
            }
            Job::Portal(waiting) => {
                for retrieval in waiting {
                    let response = if granted {
                        self.hand_over(owner, &retrieval)
                    } else {
                        PORTAL_CANCELLED
                    };
                    self.portal_reply(&retrieval.msg, response);
                }
            }
            Job::KWallet(waiting) => self.kwallet_decided(owner, waiting, granted),
        }
    }

    /// Which of `objects` the client can use now.
    fn opened(&mut self, owner: &str, objects: &[String]) -> Vec<ObjectPath<'static>> {
        let mut opened = Vec::new();
        for object in objects {
            let usable = match paths::parse(object) {
                Some(Target::Collection(named)) => {
                    self.collection(&named).is_ok_and(|info| !info.locked)
                }
                Some(Target::Item(named, id)) => self
                    .item(owner, &named, &id)
                    .is_ok_and(|item| item.access == Access::Granted),
                _ => false,
            };
            if usable {
                opened.push(op(object.clone()));
            }
        }
        opened
    }

    // --- org.freedesktop.impl.portal.Secret --------------------------------

    fn portal_reply(&self, msg: &Message, response: u32) {
        self.reply(msg, &(response, HashMap::<&str, Value<'_>>::new()));
    }

    /// The desktop portal asking for the key a sandboxed program encrypts
    /// its own keyring file with. The key is an ordinary item that belongs
    /// to the caller, so the vault's rules decide who gets it: the portal
    /// made it and reads it back without a question, and any other program
    /// that asks here gets a key of its own and never that one.
    fn on_portal(&mut self, rq: &Request<'_>, member: &str) -> Result<(), Fault> {
        if member != "RetrieveSecret" {
            return Err(Fault::UnknownMethod);
        }
        type Args = (
            OwnedObjectPath,
            String,
            zbus::zvariant::OwnedFd,
            HashMap<String, OwnedValue>,
        );
        let (handle, app, out, _options): Args = args(rq.msg)?;
        let named = !app.is_empty()
            && app.len() <= 255
            && app
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if !named {
            // A program outside a sandbox has the Secret Service itself.
            return Err(Fault::InvalidArgs(
                "the portal only provides keys to Flatpak and snap apps, which have an app id"
                    .into(),
            ));
        }
        let retrieval = Retrieval {
            msg: rq.msg.clone(),
            handle: handle.to_string(),
            app,
            out: out.into(),
        };
        if !self.collections()?.iter().any(|info| info.locked) {
            let response = self.hand_over(rq.sender, &retrieval);
            self.portal_reply(rq.msg, response);
            return Ok(());
        }
        // Locked: the call waits for the user. Programs that start together
        // share one question.
        let queue = self
            .asking
            .values_mut()
            .find_map(|asking| match &mut asking.job {
                Job::Portal(waiting) if asking.owner == rq.sender => Some(waiting),
                _ => None,
            });
        match queue {
            Some(waiting) if waiting.len() >= MAX_WAITING_APPS => Err(Fault::LimitsExceeded(
                "too many programs are waiting for the store to be unlocked".into(),
            )),
            Some(waiting) => {
                waiting.push(retrieval);
                Ok(())
            }
            None => {
                let job = Job::Portal(vec![retrieval]);
                let name = self.enqueue("h", rq.sender, ConsentWhat::Unlock, job)?;
                self.start(&name);
                Ok(())
            }
        }
    }

    /// Finds or makes the key and writes it where the portal wants it.
    fn hand_over(&mut self, sender: &str, retrieval: &Retrieval) -> u32 {
        let key = match self.app_key(sender, &retrieval.app) {
            Ok(key) => key,
            Err(err) => {
                let why = match Fault::from(err) {
                    Fault::IsLocked => "the store is locked".to_owned(),
                    fault => fault.message(),
                };
                eprintln!(
                    "vault-session: cannot get the key of {}: {why}",
                    retrieval.app
                );
                return PORTAL_FAILED;
            }
        };
        match write_out(&retrieval.out, key.expose()) {
            Ok(()) => PORTAL_DONE,
            Err(err) => {
                eprintln!(
                    "vault-session: cannot pass the key to {}: {}",
                    retrieval.app,
                    io_text(&err)
                );
                PORTAL_FAILED
            }
        }
    }

    /// The key kept for a sandboxed program on behalf of `sender`.
    fn app_key(&mut self, sender: &str, app: &str) -> Result<Secret, LinkError> {
        let attrs: Attrs = [(SCHEMA_ATTR, APP_SCHEMA), (APP_ATTR, app)]
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect();
        let search = Search {
            attrs: attrs.clone(),
            collection: None,
        };
        let found = match self.ask_for_portal_app(sender, app, Call::Search(search))? {
            Reply::Items(items) => items,
            other => return Err(odd(other)),
        };
        // Only a key the caller may already read counts. An item somebody
        // else stored under the same name is not this program's key, and
        // asking the user to open it would hand the program a key that the
        // somebody else knows.
        let own = found
            .iter()
            .filter(|item| item.access == Access::Granted)
            .min_by_key(|item| item.meta.as_ref().map_or(i64::MAX, |meta| meta.created));
        if let Some(item) = own {
            return match self.ask_for_portal_app(
                sender,
                app,
                Call::GetSecret(ById { id: item.id }),
            )? {
                Reply::Secret(reply) => Ok(reply.secret),
                other => Err(odd(other)),
            };
        }
        let mut bytes = vec![0u8; APP_KEY_BYTES];
        vaultd_proto::random_bytes(&mut bytes);
        let key = Secret::new(bytes);
        let new = CreateItem {
            collection: CollectionRef::Alias("default".into()),
            label: app.to_owned(),
            attrs,
            secret: key.clone(),
            content_type: "application/octet-stream".into(),
            replace: false,
        };
        self.ask_for_portal_app(sender, app, Call::CreateItem(new))?;
        Ok(key)
    }

    /// A portal request the caller is still waiting on.
    fn retrieval(&self, sender: &str, handle: &str) -> Option<&str> {
        self.asking
            .iter()
            .find_map(|(name, asking)| match &asking.job {
                Job::Portal(waiting)
                    if asking.owner == sender && waiting.iter().any(|r| r.handle == handle) =>
                {
                    Some(name.as_str())
                }
                _ => None,
            })
    }

    // --- org.freedesktop.impl.portal.Request -------------------------------

    fn on_portal_request(
        &mut self,
        rq: &Request<'_>,
        handle: &str,
        member: &str,
    ) -> Result<(), Fault> {
        let name = self
            .retrieval(rq.sender, handle)
            .ok_or(Fault::NoSuchObject)?
            .to_owned();
        if member != "Close" {
            return Err(Fault::UnknownMethod);
        }
        let asking = self.asking.get_mut(&name).expect("found above");
        let Job::Portal(waiting) = &mut asking.job else {
            unreachable!("retrieval() only finds portal jobs");
        };
        let at = waiting
            .iter()
            .position(|r| r.handle == handle)
            .expect("found above");
        let closed = waiting.remove(at);
        let (empty, consent) = (waiting.is_empty(), asking.consent);
        self.portal_reply(&closed.msg, PORTAL_CANCELLED);
        if empty {
            // Nobody is waiting for the answer any more.
            self.asking.remove(&name);
            if let Some(id) = consent {
                let _ = self.ask(rq.sender, Call::CancelConsent(ById { id }));
            }
        }
        self.reply(rq.msg, &());
        Ok(())
    }

    // --- org.freedesktop.DBus.Properties -----------------------------------

    fn properties(&mut self, rq: &Request<'_>, target: &Target, member: &str) -> Result<(), Fault> {
        let own = match target {
            Target::Service => SERVICE,
            Target::Collection(_) => COLLECTION,
            Target::Item(..) => ITEM,
            Target::Portal => PORTAL_SECRET,
            _ => return Err(Fault::UnknownInterface),
        };
        let check = |interface: &str| {
            if interface.is_empty() || interface == own {
                Ok(())
            } else {
                Err(Fault::UnknownInterface)
            }
        };
        match member {
            "Get" => {
                let (interface, name): (String, String) = args(rq.msg)?;
                check(&interface)?;
                let value = self
                    .read_properties(rq, target, Some(&name))?
                    .remove(name.as_str())
                    .ok_or(Fault::UnknownProperty)?;
                self.reply(rq.msg, &(value,));
                Ok(())
            }
            "GetAll" => {
                let interface: String = args(rq.msg)?;
                check(&interface)?;
                let all = self.read_properties(rq, target, None)?;
                self.reply(rq.msg, &(all,));
                Ok(())
            }
            "Set" => {
                let (interface, name, value): (String, String, OwnedValue) = args(rq.msg)?;
                check(&interface)?;
                self.set_property(rq, target, &name, value)
            }
            _ => Err(Fault::UnknownMethod),
        }
    }

    /// The properties of an object, or just the one named.
    fn read_properties(
        &mut self,
        rq: &Request<'_>,
        target: &Target,
        only: Option<&str>,
    ) -> Result<HashMap<&'static str, Value<'static>>, Fault> {
        let wanted = |name: &str| only.is_none_or(|only| only == name);
        let mut all = HashMap::new();
        match target {
            Target::Service => {
                let paths: Vec<_> = self
                    .collections()?
                    .iter()
                    .map(|info| op(paths::collection(&info.id)))
                    .collect();
                all.insert("Collections", Value::from(paths));
            }
            Target::Collection(named) => {
                let info = self.collection(named)?;
                if wanted("Items") {
                    let list = ListItems {
                        collection: CollectionRef::Id(info.id),
                    };
                    let items: Vec<_> = match self.ask(rq.sender, Call::ListItems(list))? {
                        Reply::Items(items) => items.iter().map(item_path).collect(),
                        other => return Err(unexpected(other)),
                    };
                    all.insert("Items", Value::from(items));
                }
                all.insert("Label", Value::from(info.label.unwrap_or_default()));
                all.insert("Locked", Value::from(info.locked));
                all.insert("Created", Value::from(info.created.max(0) as u64));
                all.insert("Modified", Value::from(info.modified.max(0) as u64));
            }
            Target::Item(named, id) => {
                let item = self.item(rq.sender, named, id)?;
                all.insert("Locked", Value::from(item.access != Access::Granted));
                // What the caller may not see yet reads as empty.
                let meta = item.meta;
                let attrs: HashMap<String, String> = meta
                    .as_ref()
                    .map(|meta| meta.attrs.clone().into_iter().collect())
                    .unwrap_or_default();
                let kind = attrs
                    .get(SCHEMA_ATTR)
                    .cloned()
                    .unwrap_or_else(|| GENERIC_TYPE.to_owned());
                all.insert("Type", Value::from(kind));
                all.insert("Attributes", Value::from(attrs));
                let (label, created, modified) = meta
                    .map(|meta| (meta.label, meta.created, meta.modified))
                    .unwrap_or_default();
                all.insert("Label", Value::from(label));
                all.insert("Created", Value::from(created.max(0) as u64));
                all.insert("Modified", Value::from(modified.max(0) as u64));
            }
            Target::Portal => {
                all.insert("version", Value::from(1u32));
            }
            _ => return Err(Fault::UnknownInterface),
        }
        Ok(all)
    }

    fn set_property(
        &mut self,
        rq: &Request<'_>,
        target: &Target,
        name: &str,
        value: OwnedValue,
    ) -> Result<(), Fault> {
        let bad = || Fault::InvalidArgs(format!("{name} has the wrong type"));
        match (target, name) {
            (Target::Item(named, id), "Label" | "Attributes" | "Type") => {
                let item = self.item(rq.sender, named, id)?;
                let mut update = UpdateItem {
                    id: *id,
                    label: None,
                    attrs: None,
                    secret: None,
                    content_type: None,
                };
                match name {
                    "Label" => update.label = Some(String::try_from(value).map_err(|_| bad())?),
                    "Attributes" => {
                        let attrs =
                            HashMap::<String, String>::try_from(value).map_err(|_| bad())?;
                        update.attrs = Some(attrs.into_iter().collect());
                    }
                    _ => {
                        // The type lives among the attributes, which the
                        // caller has to be able to see to change one.
                        let kind = String::try_from(value).map_err(|_| bad())?;
                        let mut attrs = match item.meta {
                            Some(meta) => meta.attrs,
                            None if item.access == Access::Locked => return Err(Fault::IsLocked),
                            None => return Err(Fault::NotAllowed(fault::NOT_ALLOWED_TO_READ)),
                        };
                        attrs.insert(SCHEMA_ATTR.to_owned(), kind);
                        update.attrs = Some(attrs);
                    }
                }
                self.write(rq, Write::Update(update))
            }
            (Target::Item(..), "Locked" | "Created" | "Modified") => Err(Fault::ReadOnly),
            (Target::Collection(_), "Label") => {
                Err(Fault::NotSupported("a collection cannot be renamed".into()))
            }
            (Target::Collection(_), "Items" | "Locked" | "Created" | "Modified") => {
                Err(Fault::ReadOnly)
            }
            (Target::Service, "Collections") | (Target::Portal, "version") => Err(Fault::ReadOnly),
            _ => Err(Fault::UnknownProperty),
        }
    }

    // --- what happens without being asked ----------------------------------

    /// A client left the bus: everything it had open goes with it.
    fn forget(&mut self, name: &str) {
        self.sessions.retain(|_, session| session.owner != name);
        let own: Vec<(String, Option<Id>)> = self
            .asking
            .iter()
            .filter(|(_, asking)| asking.owner == name)
            .map(|(key, asking)| (key.clone(), asking.consent))
            .collect();
        for (key, consent) in own {
            if let Some(id) = consent {
                // Withdrawn in this service's own name: the core does not
                // act for a process that is gone.
                let _ = self.link.call(Call::CancelConsent(ById { id }), None);
            }
            self.asking.remove(&key);
        }
        self.kwallet_forget(name);
        self.peers.remove(name);
    }

    fn core_lost(&mut self) {
        // Requests the core was asking the user about went with it.
        let waiting: Vec<String> = self
            .asking
            .iter()
            .filter(|(_, asking)| asking.consent.is_some())
            .map(|(name, _)| name.clone())
            .collect();
        for name in waiting {
            self.complete(&name, false);
        }
        self.store_locked(true);
    }

    fn event(&mut self, event: Event) {
        let collection_signal = |service: &Service, name: &str, id: &Id| {
            let path = op(paths::collection(id));
            service.signal(None, paths::ROOT, SERVICE, name, &(path,));
        };
        let item_signal = |service: &Service, name: &str, event: &vaultd_proto::ItemEvent| {
            let path = op(paths::item(&event.collection, &event.id));
            let collection = paths::collection(&event.collection);
            service.signal(None, &collection, COLLECTION, name, &(path,));
        };
        match event {
            Event::ConsentCompleted(info) => {
                // The core gives one request to a program that asks for
                // the same thing twice, so more than one call can be
                // waiting on it.
                let names: Vec<String> = self
                    .asking
                    .iter()
                    .filter(|(_, asking)| asking.consent == Some(info.id))
                    .map(|(name, _)| name.clone())
                    .collect();
                for name in names {
                    self.complete(&name, info.state == ConsentState::Granted);
                }
            }
            Event::Locked => self.store_locked(true),
            Event::Unlocked => self.store_locked(false),
            Event::ItemCreated(event) => item_signal(self, "ItemCreated", &event),
            Event::ItemChanged(event) => item_signal(self, "ItemChanged", &event),
            Event::ItemDeleted(event) => {
                for peer in self.peers.values_mut() {
                    peer.unlocked.remove(&event.id);
                }
                item_signal(self, "ItemDeleted", &event);
            }
            Event::CollectionCreated(by) => {
                collection_signal(self, "CollectionCreated", &by.id);
                self.kwallet_collections(Some(&by.id));
            }
            Event::CollectionChanged(by) => collection_signal(self, "CollectionChanged", &by.id),
            Event::CollectionDeleted(by) => {
                collection_signal(self, "CollectionDeleted", &by.id);
                self.kwallet_collections(None);
            }
            Event::PromptWanted => self.show_prompt(),
            Event::Alert(alert) => crate::notify::show(&self.bus, &alert),
        }
    }

    /// The store locked or opened: every collection changes for everyone,
    /// and on locking each client's unlocked items change for that client.
    fn store_locked(&mut self, locked: bool) {
        if let Ok(collections) = self.collections() {
            for info in &collections {
                let path = paths::collection(&info.id);
                self.locked_changed(None, &path, COLLECTION, locked);
                self.signal(
                    None,
                    paths::ROOT,
                    SERVICE,
                    "CollectionChanged",
                    &(op(path),),
                );
            }
        }
        if !locked {
            return;
        }
        self.kwallet_locked();
        let told: Vec<(String, Vec<Id>)> = self
            .peers
            .iter_mut()
            .map(|(name, peer)| (name.clone(), peer.unlocked.drain().collect()))
            .collect();
        for (name, items) in told {
            for id in items {
                // The collection is not known here, and the path with it.
                // The core still knows the item while locked.
                if let Ok(Reply::Item(item)) = self.link.call(Call::GetItem(ById { id }), None) {
                    self.locked_changed(Some(&name), item_path(&item).as_str(), ITEM, true);
                }
            }
        }
    }
}

fn clone_collection(new: &CreateCollection) -> CreateCollection {
    CreateCollection {
        label: new.label.clone(),
        metadata: new.metadata,
        alias: new.alias.clone(),
    }
}

/// Writes a key to the descriptor a caller passed, without ever waiting on
/// it: a pipe nobody reads must not hold up every other client. Not
/// waiting is a property of the open file, which the caller shares; it
/// asked for the key to be written there and gets it written this way.
/// An I/O error as the log says it: the system's words in lower case,
/// without the error number.
fn io_text(err: &std::io::Error) -> String {
    let text = err.to_string();
    let text = match text.rfind(" (os error ") {
        Some(at) if text.ends_with(')') => &text[..at],
        _ => text.as_str(),
    };
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_lowercase().chain(chars).collect(),
        None => String::new(),
    }
}

fn write_out(out: &OwnedFd, bytes: &[u8]) -> std::io::Result<()> {
    // SAFETY: fcntl on a descriptor this process owns.
    let flags = unsafe { libc::fcntl(out.as_raw_fd(), libc::F_GETFL) };
    // SAFETY: as above.
    let set = flags >= 0
        && unsafe { libc::fcntl(out.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } == 0;
    if !set {
        return Err(std::io::Error::last_os_error());
    }
    let mut file = std::fs::File::from(out.try_clone()?);
    file.write_all(bytes)
}

#[cfg(test)]
mod tests {
    use super::{file_name, io_text};

    #[test]
    fn io_errors_are_said_without_the_number() {
        let err = std::io::Error::from_raw_os_error(libc::EPIPE);
        assert_eq!(io_text(&err), "broken pipe");
        let err = std::io::Error::other("Something else");
        assert_eq!(io_text(&err), "something else");
    }

    #[test]
    fn programs_go_by_file_name() {
        assert_eq!(file_name("/usr/bin/secret-tool"), "secret-tool");
        assert_eq!(file_name("helium"), "helium");
    }
}
