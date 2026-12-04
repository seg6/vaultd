//! A keyring that is not vaultd, for the tests that read one: a private
//! message bus and a Secret Service on it that holds what a test put there
//! and behaves the way the test said. It speaks as much of the interface
//! as a program reading a keyring uses.
//!
//! The tests of the command-line client use this file too.

#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

use zbus::blocking::{Connection, MessageIterator, connection};
use zbus::message::{self, Message};
use zbus::zvariant::{OwnedObjectPath, Value};

const NAME: &str = "org.freedesktop.secrets";
const ROOT: &str = "/org/freedesktop/secrets";
const COLLECTIONS: &str = "/org/freedesktop/secrets/collection";
const SERVICE: &str = "org.freedesktop.Secret.Service";
const COLLECTION: &str = "org.freedesktop.Secret.Collection";
const ITEM: &str = "org.freedesktop.Secret.Item";
const PROMPT: &str = "org.freedesktop.Secret.Prompt";
const SESSION: &str = "/org/freedesktop/secrets/session/s1";

const IS_LOCKED: &str = "org.freedesktop.Secret.Error.IsLocked";
const NO_SUCH_OBJECT: &str = "org.freedesktop.Secret.Error.NoSuchObject";
const NOT_SUPPORTED: &str = "org.freedesktop.DBus.Error.NotSupported";

/// A message bus of its own under `dir`, and its address.
pub fn private_bus(dir: &Path) -> (Child, String) {
    let config = dir.join("bus.conf");
    std::fs::write(
        &config,
        format!(
            r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:dir={}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
"#,
            dir.display()
        ),
    )
    .unwrap();
    let mut bus = Command::new("dbus-daemon")
        .arg(format!("--config-file={}", config.display()))
        .args(["--nofork", "--print-address"])
        .stdout(Stdio::piped())
        .spawn()
        .expect("these tests need dbus-daemon for a private bus");
    let mut address = String::new();
    BufReader::new(bus.stdout.take().unwrap())
        .read_line(&mut address)
        .unwrap();
    let address = address.trim().to_owned();
    assert!(!address.is_empty(), "dbus-daemon printed no address");
    (bus, address)
}

/// One item and how the keyring behaves about it.
#[derive(Clone)]
pub struct Entry {
    pub label: String,
    pub attrs: Vec<(String, String)>,
    pub secret: Vec<u8>,
    pub content_type: String,
    pub created: u64,
    pub modified: u64,
    /// Locked on its own, in a collection that is open.
    pub locked: bool,
    /// The error its secret is refused with, if it is.
    pub refuses: Option<&'static str>,
}

impl Entry {
    pub fn new(label: &str, attrs: &[(&str, &str)], secret: &[u8]) -> Entry {
        Entry {
            label: label.into(),
            attrs: attrs
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
            secret: secret.to_vec(),
            content_type: "text/plain".into(),
            created: 1_700_000_000,
            modified: 1_700_000_500,
            locked: false,
            refuses: None,
        }
    }
}

/// One collection, at `/org/freedesktop/secrets/collection/<name>`.
#[derive(Clone)]
pub struct Shelf {
    pub name: String,
    pub label: String,
    pub locked: bool,
    /// Whether the user unlocks what a prompt asks for. Otherwise the
    /// prompt is dismissed.
    pub opens: bool,
    pub created: u64,
    pub items: Vec<Entry>,
}

impl Shelf {
    pub fn new(name: &str, label: &str, items: Vec<Entry>) -> Shelf {
        Shelf {
            name: name.into(),
            label: label.into(),
            locked: false,
            opens: true,
            created: 1_600_000_000,
            items,
        }
    }
}

#[derive(Default)]
struct Held {
    shelves: Vec<Shelf>,
    /// The collection the `default` alias names.
    default: Option<String>,
    /// What each prompt that was handed out is to unlock.
    prompts: Vec<Vec<String>>,
    /// The algorithms sessions were asked for, in order.
    sessions: Vec<String>,
}

enum Object {
    Shelf(usize),
    Entry(usize, usize),
}

impl Held {
    fn find(&self, path: &str) -> Option<Object> {
        let rest = path.strip_prefix(COLLECTIONS)?.strip_prefix('/')?;
        let (name, item) = match rest.split_once('/') {
            Some((name, item)) => (name, Some(item)),
            None => (rest, None),
        };
        let shelf = self.shelves.iter().position(|shelf| shelf.name == name)?;
        match item {
            None => Some(Object::Shelf(shelf)),
            Some(item) => {
                let item: usize = item.parse().ok()?;
                (item < self.shelves[shelf].items.len()).then_some(Object::Entry(shelf, item))
            }
        }
    }

    fn locked(&self, object: &Object) -> bool {
        match *object {
            Object::Shelf(shelf) => self.shelves[shelf].locked,
            Object::Entry(shelf, item) => {
                self.shelves[shelf].locked || self.shelves[shelf].items[item].locked
            }
        }
    }
}

fn path(text: &str) -> OwnedObjectPath {
    OwnedObjectPath::try_from(text).unwrap()
}

fn shelf_path(shelf: &Shelf) -> OwnedObjectPath {
    path(&format!("{COLLECTIONS}/{}", shelf.name))
}

fn item_paths(shelf: &Shelf) -> Vec<OwnedObjectPath> {
    (0..shelf.items.len())
        .map(|item| path(&format!("{COLLECTIONS}/{}/{item}", shelf.name)))
        .collect()
}

pub struct Keyring {
    pub dir: PathBuf,
    pub address: String,
    bus: Child,
    held: Arc<Mutex<Held>>,
}

impl Keyring {
    /// Starts a bus and the keyring on it. `default` names the collection
    /// the `default` alias points at.
    pub fn start(name: &str, default: Option<&str>, shelves: Vec<Shelf>) -> Keyring {
        let dir = std::env::temp_dir().join(format!(
            "vaultd-keyring-{name}-{}",
            vaultd_proto::Id::random()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (bus, address) = private_bus(&dir);
        let held = Arc::new(Mutex::new(Held {
            shelves,
            default: default.map(str::to_owned),
            ..Held::default()
        }));

        let connection = connection::Builder::address(address.as_str())
            .unwrap()
            .build()
            .unwrap();
        let calls = MessageIterator::from(&connection);
        connection.request_name(NAME).unwrap();
        let serving = Arc::clone(&held);
        thread::spawn(move || {
            for msg in calls {
                let Ok(msg) = msg else { return };
                if msg.message_type() == message::Type::MethodCall {
                    answer(&connection, &serving, &msg);
                }
            }
        });
        Keyring {
            dir,
            address,
            bus,
            held,
        }
    }

    /// Changes what the keyring holds.
    pub fn change(&self, change: impl FnOnce(&mut Vec<Shelf>)) {
        change(&mut self.held.lock().unwrap().shelves);
    }

    /// The algorithms sessions were asked for so far.
    pub fn sessions(&self) -> Vec<String> {
        self.held.lock().unwrap().sessions.clone()
    }
}

impl Drop for Keyring {
    fn drop(&mut self) {
        let _ = self.bus.kill();
        let _ = self.bus.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn answer(bus: &Connection, held: &Mutex<Held>, msg: &Message) {
    let header = msg.header();
    let at = header
        .path()
        .map(|path| path.to_string())
        .unwrap_or_default();
    let interface = header.interface().map(|name| name.to_string());
    let member = header.member().map(|name| name.to_string());
    let fail = |name: &str, text: &str| {
        bus.reply_error(&header, name, &(text,)).unwrap();
    };
    let mut held = held.lock().unwrap();

    match (interface.as_deref(), member.as_deref().unwrap_or_default()) {
        (Some(SERVICE), "OpenSession") => {
            let (algorithm, _): (String, Value<'_>) = msg.body().deserialize().unwrap();
            held.sessions.push(algorithm.clone());
            if algorithm == "plain" {
                bus.reply(&header, &(Value::from(""), path(SESSION)))
                    .unwrap();
            } else {
                fail(NOT_SUPPORTED, "only plain sessions here");
            }
        }
        (Some(SERVICE), "ReadAlias") => {
            let (alias,): (String,) = msg.body().deserialize().unwrap();
            let named = match (&held.default, alias.as_str()) {
                (Some(name), "default") => path(&format!("{COLLECTIONS}/{name}")),
                _ => path("/"),
            };
            bus.reply(&header, &(named,)).unwrap();
        }
        (Some(SERVICE), "Unlock") => {
            let (objects,): (Vec<OwnedObjectPath>,) = msg.body().deserialize().unwrap();
            let (locked, open): (Vec<_>, Vec<_>) = objects.into_iter().partition(|object| {
                held.find(object.as_str())
                    .is_some_and(|found| held.locked(&found))
            });
            if locked.is_empty() {
                bus.reply(&header, &(open, path("/"))).unwrap();
            } else {
                held.prompts
                    .push(locked.iter().map(|object| object.to_string()).collect());
                let prompt = path(&format!("{ROOT}/prompt/p{}", held.prompts.len() - 1));
                bus.reply(&header, &(open, prompt)).unwrap();
            }
        }
        (Some(PROMPT), "Prompt") => {
            let Some(number) = at
                .rsplit_once("/p")
                .and_then(|(_, number)| number.parse::<usize>().ok())
                .filter(|number| *number < held.prompts.len())
            else {
                return fail(NO_SUCH_OBJECT, "no such prompt");
            };
            bus.reply(&header, &()).unwrap();
            let mut opened = Vec::new();
            for object in held.prompts[number].clone() {
                match held.find(&object) {
                    Some(Object::Shelf(shelf)) if held.shelves[shelf].opens => {
                        held.shelves[shelf].locked = false;
                        opened.push(path(&object));
                    }
                    Some(Object::Entry(shelf, item)) if held.shelves[shelf].opens => {
                        held.shelves[shelf].items[item].locked = false;
                        opened.push(path(&object));
                    }
                    _ => {}
                }
            }
            let dismissed = opened.is_empty();
            bus.emit_signal(
                None::<&str>,
                at.as_str(),
                PROMPT,
                "Completed",
                &(dismissed, Value::from(opened)),
            )
            .unwrap();
        }
        (Some("org.freedesktop.Secret.Session"), "Close") => bus.reply(&header, &()).unwrap(),
        (Some(ITEM), "GetSecret") => {
            let Some(Object::Entry(shelf, item)) = held.find(&at) else {
                return fail(NO_SUCH_OBJECT, "no such item");
            };
            let entry = &held.shelves[shelf].items[item];
            if let Some(error) = entry.refuses {
                return fail(error, "this one is not given out");
            }
            if held.locked(&Object::Entry(shelf, item)) {
                return fail(IS_LOCKED, "the item is locked");
            }
            let secret = (
                path(SESSION),
                Vec::<u8>::new(),
                entry.secret.clone(),
                entry.content_type.clone(),
            );
            bus.reply(&header, &(secret,)).unwrap();
        }
        (Some("org.freedesktop.DBus.Properties"), which @ ("Get" | "GetAll")) => {
            let mut all: HashMap<&str, Value<'_>> = HashMap::new();
            match held.find(&at) {
                None if at == ROOT => {
                    all.insert(
                        "Collections",
                        Value::from(held.shelves.iter().map(shelf_path).collect::<Vec<_>>()),
                    );
                }
                Some(Object::Shelf(shelf)) => {
                    let shelf = &held.shelves[shelf];
                    all.insert("Label", Value::from(shelf.label.clone()));
                    all.insert("Locked", Value::from(shelf.locked));
                    all.insert("Created", Value::from(shelf.created));
                    all.insert("Modified", Value::from(shelf.created));
                    // A locked collection still says what is in it, as
                    // gnome-keyring does.
                    all.insert("Items", Value::from(item_paths(shelf)));
                }
                Some(Object::Entry(shelf, item)) => {
                    let locked = held.locked(&Object::Entry(shelf, item));
                    let entry = &held.shelves[shelf].items[item];
                    all.insert("Label", Value::from(entry.label.clone()));
                    all.insert("Locked", Value::from(locked));
                    all.insert("Created", Value::from(entry.created));
                    all.insert("Modified", Value::from(entry.modified));
                    let attrs: HashMap<String, String> = entry.attrs.iter().cloned().collect();
                    all.insert("Attributes", Value::from(attrs));
                }
                None => return fail(NO_SUCH_OBJECT, "no such object"),
            }
            if which == "GetAll" {
                bus.reply(&header, &(all,)).unwrap();
            } else {
                let (_, name): (String, String) = msg.body().deserialize().unwrap();
                match all.remove(name.as_str()) {
                    Some(value) => bus.reply(&header, &(value,)).unwrap(),
                    None => fail(
                        "org.freedesktop.DBus.Error.UnknownProperty",
                        "no such property",
                    ),
                }
            }
        }
        _ => fail(
            "org.freedesktop.DBus.Error.UnknownMethod",
            "this keyring does not do that",
        ),
    }
}
