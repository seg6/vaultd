//! Reading another keyring and bringing what it holds into a store.
//!
//! The keyring that is read is, in turn, a second vaultd on a bus of its
//! own, which speaks the interface in full and encrypts its sessions, and a
//! stand-in that can be told to be locked, to refuse and to know plain
//! sessions only.

mod keyring;

use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use keyring::{Entry, Keyring, Shelf};
use vault_session::Options;
use vault_session::import::{self, Progress, Source};
use vaultd::consent::{Launch, Prompter, Running, Settings};
use vaultd::core::{Config, Core};
use vaultd::crypto::KdfParams;
use vaultd::server;
use vaultd_proto::prompt::{PromptAnswer, PromptRequest, PromptVerdict};
use vaultd_proto::{
    AddGrant, Attrs, Authenticate, ById, Call, Client, CollectionRef, CreateCollection, CreateItem,
    Id, Import, Imported, Init, ItemRef, Lifetime, MetadataMode, ObjectMatch, Ops, Reply, Search,
    Secret, frame,
};
use zbus::blocking::{Connection, connection};
use zbus::zvariant::{Fd, ObjectPath, OwnedObjectPath, OwnedValue, Value};

const NAME: &str = "org.freedesktop.secrets";
const ROOT: &str = "/org/freedesktop/secrets";
const DEFAULT: &str = "/org/freedesktop/secrets/aliases/default";
const SERVICE: &str = "org.freedesktop.Secret.Service";
const COLLECTION: &str = "org.freedesktop.Secret.Collection";
const ITEM: &str = "org.freedesktop.Secret.Item";
const SOON: Duration = Duration::from_secs(10);

type Wire = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

#[derive(Clone, Default)]
struct Agrees {
    asked: Arc<AtomicUsize>,
}

struct Played(thread::JoinHandle<()>);

impl Running for Played {
    fn finish(self: Box<Self>) -> Option<i32> {
        self.0.join().unwrap();
        Some(0)
    }
}

impl Launch for Agrees {
    fn launch(
        &self,
        sock: OwnedFd,
        _display: &BTreeMap<String, String>,
    ) -> std::io::Result<Box<dyn Running>> {
        let asked = Arc::clone(&self.asked);
        let sock = UnixStream::from(sock);
        Ok(Box::new(Played(thread::spawn(move || {
            let Ok(Some(message)) = frame::recv(sock.as_fd()) else {
                return;
            };
            let _: PromptRequest = frame::decode(&message.payload).unwrap();
            asked.fetch_add(1, Ordering::SeqCst);
            let answer = PromptAnswer::Password {
                password: Secret::from("pw"),
                lifetime: Lifetime::Once,
            };
            let _ = frame::send(sock.as_fd(), &frame::encode(&answer).unwrap(), None);
            while let Ok(Some(message)) = frame::recv(sock.as_fd()) {
                let verdict: PromptVerdict = frame::decode(&message.payload).unwrap();
                if matches!(verdict, PromptVerdict::Accepted | PromptVerdict::Closed) {
                    break;
                }
            }
        }))))
    }
}

struct Vaultd {
    dir: PathBuf,
    bus: Child,
    address: String,
    socket: PathBuf,
    user: Agrees,
    /// A direct connection that has presented the password.
    admin: Client,
    default: Id,
}

impl Vaultd {
    /// `front` is whether the service runs on a thread here. Without it a
    /// test starts the real program.
    fn start(name: &str, front: bool) -> Vaultd {
        let dir = std::env::temp_dir().join(format!("vaultd-import-{name}-{}", Id::random()));
        std::fs::create_dir_all(&dir).unwrap();
        let (bus, address) = keyring::private_bus(&dir);
        let user = Agrees::default();
        let socket = dir.join("core.sock");
        let core = Core::open(
            &dir.join("data"),
            Config {
                kdf: Some(KdfParams::TESTING),
                journal: None,
                relayers: vec![
                    std::env::current_exe().unwrap(),
                    env!("CARGO_BIN_EXE_vault-session").into(),
                ],
                audit_keep: None,
                consent: Settings {
                    prompter: Prompter::Custom(Arc::new(user.clone())),
                    cooldown: Duration::ZERO,
                    ..Settings::default()
                },
            },
        )
        .unwrap();
        let listener = server::listen(&socket).unwrap();
        thread::spawn(move || server::serve(listener, Arc::new(core)));
        let (mut admin, _) = Client::connect(&socket, "test").unwrap();
        let Reply::Init(init) = admin
            .call(Call::Init(Init {
                password: Secret::from("pw"),
            }))
            .unwrap()
        else {
            panic!("no store");
        };

        if front {
            let options = Options {
                socket: socket.clone(),
                bus: Some(address.clone()),
                replace: false,
                watch: None,
                prompt: None,
                kwallet: false,
            };
            let (ready_tx, ready_rx) = mpsc::channel();
            thread::spawn(move || {
                let ended = vault_session::run(&options, move || ready_tx.send(()).unwrap());
                assert!(ended.is_ok(), "{ended:?}");
            });
            ready_rx
                .recv_timeout(SOON)
                .expect("the service never took its name");
        }
        Vaultd {
            dir,
            bus,
            address,
            socket,
            user,
            admin,
            default: init.default_collection,
        }
    }

    fn connect(&self) -> Connection {
        connection::Builder::address(self.address.as_str())
            .unwrap()
            .build()
            .unwrap()
    }

    fn authenticate(&mut self) {
        self.admin
            .call(Call::Authenticate(Authenticate {
                password: Secret::from("pw"),
            }))
            .unwrap();
    }

    /// Everything in the store with the given attributes, as the password
    /// shows it.
    fn find(&mut self, attrs: &[(&str, &str)]) -> Vec<ItemRef> {
        self.authenticate();
        match self
            .admin
            .call(Call::Search(Search {
                attrs: attributes(attrs),
                collection: None,
            }))
            .unwrap()
        {
            Reply::Items(items) => items,
            other => panic!("unexpected reply: {other:?}"),
        }
    }

    fn secret(&mut self, id: Id) -> Vec<u8> {
        match self.admin.call(Call::GetSecret(ById { id })).unwrap() {
            Reply::Secret(reply) => reply.secret.expose().to_vec(),
            other => panic!("unexpected reply: {other:?}"),
        }
    }

    /// Takes in what was read from a keyring, the way the command-line
    /// client hands it over.
    fn take(&mut self, source: Source) -> Imported {
        let (backup, misfits) = source.into_backup(self.default, 1_800_000_000);
        assert!(misfits.is_empty(), "{misfits:?}");
        let path = self.dir.join("read");
        let mut file = std::fs::File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        file.write_all(&frame::encode(&backup).unwrap()).unwrap();
        self.authenticate();
        let call = Call::Import(Import {
            passphrase: None,
            grants: false,
        });
        match self.admin.call_with_fd(call, Some(file.as_fd())).unwrap() {
            Reply::Imported(done) => done,
            other => panic!("unexpected reply: {other:?}"),
        }
    }
}

impl Drop for Vaultd {
    fn drop(&mut self) {
        let _ = self.bus.kill();
        let _ = self.bus.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn attributes(pairs: &[(&str, &str)]) -> Attrs {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

/// Stores an item through the Secret Service, as a program does.
fn store(bus: &Connection, collection: &str, label: &str, attrs: &[(&str, &str)], secret: &[u8]) {
    let reply = bus
        .call_method(
            Some(NAME),
            ROOT,
            Some(SERVICE),
            "OpenSession",
            &("plain", Value::from("")),
        )
        .unwrap();
    let (_, session): (OwnedValue, OwnedObjectPath) = reply.body().deserialize().unwrap();
    let attrs: HashMap<String, String> = attributes(attrs).into_iter().collect();
    let properties = HashMap::from([
        ("org.freedesktop.Secret.Item.Label", Value::from(label)),
        ("org.freedesktop.Secret.Item.Attributes", Value::from(attrs)),
    ]);
    let wire: Wire = (
        session,
        Vec::new(),
        secret.to_vec(),
        "application/x-test".into(),
    );
    bus.call_method(
        Some(NAME),
        collection,
        Some(COLLECTION),
        "CreateItem",
        &(properties, wire, true),
    )
    .unwrap();
}

fn read(bus: &Connection) -> Source {
    import::read(bus, &mut |_| {}).unwrap()
}

/// Labels and secrets of a collection that was read, in the order of the
/// labels.
fn held(source: &Source, label: &str) -> Vec<(String, Vec<u8>)> {
    let collection = source
        .collections
        .iter()
        .find(|collection| collection.label == label)
        .unwrap_or_else(|| panic!("no collection {label:?} was read"));
    let mut items: Vec<_> = collection
        .items
        .iter()
        .map(|item| (item.label.clone(), item.secret.expose().to_vec()))
        .collect();
    items.sort();
    items
}

#[test]
fn a_keyring_is_brought_over_item_for_item_and_only_once() {
    let mut old = Vaultd::start("old", true);
    let Reply::Collection(work) = old
        .admin
        .call(Call::CreateCollection(CreateCollection {
            label: "Wörk".into(),
            metadata: MetadataMode::Private,
            alias: None,
        }))
        .unwrap()
    else {
        panic!("no collection");
    };
    // One item belongs to some other program: the keyring asks its user
    // before this one may read it.
    old.authenticate();
    old.admin
        .call(Call::CreateItem(CreateItem {
            collection: CollectionRef::Alias("default".into()),
            label: "Someone else's".into(),
            attrs: attributes(&[("owner", "other")]),
            secret: Secret::from("theirs"),
            content_type: "text/plain".into(),
            replace: false,
        }))
        .unwrap();
    let Reply::Grants(grants) = old.admin.call(Call::ListGrants).unwrap() else {
        panic!("no grants");
    };
    for grant in grants {
        old.admin
            .call(Call::RevokeGrant(ById { id: grant.id }))
            .unwrap();
    }

    let work_path = format!("{ROOT}/collection/{}", work.id);
    let bytes: Vec<u8> = (0..=255).collect();
    let bus = old.connect();
    store(
        &bus,
        DEFAULT,
        "Mail",
        &[("service", "mail"), ("user", "ada")],
        b"hunter2",
    );
    store(&bus, DEFAULT, "A key", &[("kind", "key")], &bytes);
    store(&bus, DEFAULT, "", &[("kind", "empty")], b"");
    store(
        &bus,
        &work_path,
        "Tøken ☂",
        &[("ключ", "значение")],
        "tøken".as_bytes(),
    );
    let source = read(&bus);
    let me = std::env::current_exe().unwrap();
    assert_eq!(source.provider.pid, Some(std::process::id()));
    assert_eq!(source.provider.program.as_deref(), me.to_str());
    assert!(source.unread.is_empty(), "{:?}", source.unread);
    assert_eq!(old.user.asked.load(Ordering::SeqCst), 1);
    assert_eq!(source.collections.len(), 2);
    assert_eq!(
        held(&source, "Default"),
        [
            (String::new(), Vec::new()),
            ("A key".into(), bytes.clone()),
            ("Mail".into(), b"hunter2".to_vec()),
            ("Someone else's".into(), b"theirs".to_vec()),
        ]
    );
    assert_eq!(
        held(&source, "Wörk"),
        [("Tøken ☂".to_owned(), "tøken".as_bytes().to_vec())]
    );
    let default = source
        .collections
        .iter()
        .find(|collection| collection.default)
        .unwrap();
    assert_eq!(default.label, "Default");
    let mail = default
        .items
        .iter()
        .find(|item| item.label == "Mail")
        .unwrap();
    assert_eq!(
        mail.attrs,
        attributes(&[("service", "mail"), ("user", "ada")])
    );
    assert_eq!(mail.content_type, "application/x-test");
    let mail_created = mail.created;
    assert_eq!(
        old.find(&[("service", "mail")])[0]
            .meta
            .as_ref()
            .unwrap()
            .created,
        mail_created
    );

    // Into a store that has something of its own already.
    let mut new = Vaultd::start("new", true);
    store(
        &new.connect(),
        DEFAULT,
        "Mine",
        &[("was", "here")],
        b"before",
    );
    let done = new.take(source);
    assert_eq!(
        (
            done.collections_added,
            done.collections_kept,
            done.items_added,
            done.items_kept
        ),
        (1, 1, 5, 0)
    );
    assert_eq!((done.grants_added, done.policy_restored), (0, false));

    // The default collection of the one is the default collection of the
    // other, and the times are those the old keyring kept.
    let found = new.find(&[("service", "mail")]);
    let [mail] = &found[..] else {
        panic!("Mail was found {} times", found.len());
    };
    assert_eq!(mail.collection, new.default);
    let about = mail.meta.as_ref().unwrap();
    assert_eq!(
        (about.label.as_str(), about.created),
        ("Mail", mail_created)
    );
    assert_eq!(about.content_type, "application/x-test");
    assert_eq!(new.secret(mail.id), b"hunter2");
    let key = new.find(&[("kind", "key")])[0].id;
    assert_eq!(new.secret(key), bytes);
    let empty = new.find(&[("kind", "empty")])[0].id;
    assert_eq!(new.secret(empty), b"");
    let token = &new.find(&[("ключ", "значение")])[0];
    assert_ne!(token.collection, new.default);
    assert_eq!(new.secret(token.id), "tøken".as_bytes());
    assert_eq!(new.find(&[("was", "here")]).len(), 1);
    let Reply::Collections(collections) = new.admin.call(Call::ListCollections).unwrap() else {
        panic!("no collections");
    };
    let labels: Vec<_> = collections
        .iter()
        .map(|collection| (collection.label.as_deref().unwrap_or(""), collection.items))
        .collect();
    assert!(labels.contains(&("Wörk", 1)), "{labels:?}");
    assert_eq!(collections.len(), 2);

    // Nobody was given anything: what came over belongs to no program, and
    // the first one to want an item asks for it.
    let Reply::Grants(grants) = new.admin.call(Call::ListGrants).unwrap() else {
        panic!("no grants");
    };
    assert!(
        grants.iter().all(
            |grant| grant.object != vaultd_proto::ObjectMatch::Item(mail.id)
                && grant.object != vaultd_proto::ObjectMatch::Collection(new.default)
        ),
        "{grants:?}"
    );
    let app = new.connect();
    let item =
        OwnedObjectPath::try_from(format!("{ROOT}/collection/{}/{}", mail.collection, mail.id))
            .unwrap();
    let locked: OwnedValue = app
        .call_method(
            Some(NAME),
            item.as_str(),
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &(ITEM, "Locked"),
        )
        .unwrap()
        .body()
        .deserialize()
        .unwrap();
    assert!(bool::try_from(locked).unwrap());

    // A second time adds nothing, whatever happened to the secrets in the
    // old keyring since. Only what is new there comes over.
    let done = new.take(read(&bus));
    assert_eq!(
        (done.collections_added, done.items_added, done.items_kept),
        (0, 0, 5)
    );
    store(
        &bus,
        DEFAULT,
        "Mail",
        &[("service", "mail"), ("user", "ada")],
        b"changed",
    );
    store(&bus, DEFAULT, "Late", &[("kind", "late")], b"new");
    let done = new.take(read(&bus));
    assert_eq!((done.items_added, done.items_kept), (1, 5));
    assert_eq!(new.secret(mail.id), b"hunter2");
    let late = new.find(&[("kind", "late")])[0].id;
    assert_eq!(new.secret(late), b"new");
}

#[test]
fn a_keyring_that_is_locked_or_refuses_is_read_as_far_as_it_goes() {
    let mut closed = Entry::new("Closed", &[("n", "3")], b"c");
    closed.locked = true;
    let mut refused = Entry::new("Refused", &[("n", "2")], b"b");
    refused.refuses = Some("org.freedesktop.Secret.Error.IsLocked");
    let mut bare = Entry::new("Bare", &[], b"\x00\xff");
    bare.content_type = String::new();
    bare.created = 0;
    bare.modified = 0;

    let mut login = Shelf::new(
        "login",
        "Login",
        vec![
            Entry::new("Open", &[("n", "1")], b"a"),
            refused,
            closed,
            bare,
        ],
    );
    login.locked = true;
    // Its user turns the prompt down.
    let mut vault = Shelf::new("vault", "Vault", vec![Entry::new("Kept", &[], b"k")]);
    vault.locked = true;
    vault.opens = false;
    // What a keyring keeps for one login only.
    let session = Shelf::new("session", "Session", vec![Entry::new("Passing", &[], b"p")]);
    let keyring = Keyring::start("stubborn", Some("login"), vec![session, login, vault]);

    let bus = connection::Builder::address(keyring.address.as_str())
        .unwrap()
        .build()
        .unwrap();
    let mut said = Vec::new();
    let source = import::read(&bus, &mut |progress| {
        said.push(match progress {
            Progress::Unlocking(label) => format!("unlocking {label}"),
            Progress::UnlockingItems(label, count) => format!("unlocking {count} in {label}"),
        });
    })
    .unwrap();

    // It was asked for an encrypted session first and gave a plain one.
    assert_eq!(
        keyring.sessions(),
        ["dh-ietf1024-sha256-aes128-cbc-pkcs7", "plain"]
    );
    assert_eq!(
        said,
        ["unlocking Login", "unlocking 1 in Login", "unlocking Vault"]
    );

    let [login] = &source.collections[..] else {
        panic!("{} collections were read", source.collections.len());
    };
    assert!(login.default);
    assert_eq!(
        (login.label.as_str(), login.created),
        ("Login", 1_600_000_000)
    );
    assert_eq!(
        held(&source, "Login"),
        [
            ("Bare".to_owned(), b"\x00\xff".to_vec()),
            ("Closed".into(), b"c".to_vec()),
            ("Open".into(), b"a".to_vec()),
        ]
    );
    let bare = login
        .items
        .iter()
        .find(|item| item.label == "Bare")
        .unwrap();
    assert_eq!(
        (bare.content_type.as_str(), bare.created),
        ("text/plain", 0)
    );
    let open = login
        .items
        .iter()
        .find(|item| item.label == "Open")
        .unwrap();
    assert_eq!(
        (open.created, open.modified),
        (1_700_000_000, 1_700_000_500)
    );

    let unread: Vec<_> = source
        .unread
        .iter()
        .map(|unread| {
            (
                unread.collection.as_str(),
                unread.what.as_str(),
                unread.why.as_str(),
            )
        })
        .collect();
    assert_eq!(
        unread,
        [
            (
                "Login",
                "Refused",
                "org.freedesktop.Secret.Error.IsLocked: this one is not given out"
            ),
            ("vault", "all items", "the unlock prompt was dismissed"),
        ]
    );

    // An item whose prompt is turned down stays out, and says why.
    keyring.change(|shelves| {
        let login = &mut shelves[1];
        login.opens = false;
        login.items[0].locked = true;
    });
    let source = read(&bus);
    let whys: Vec<_> = source
        .unread
        .iter()
        .map(|unread| (unread.what.as_str(), unread.why.as_str()))
        .collect();
    assert!(
        whys.contains(&(
            "Open",
            "org.freedesktop.Secret.Error.IsLocked: the item is locked"
        )),
        "{whys:?}"
    );
    assert_eq!(held(&source, "Login").len(), 2);
}

#[test]
fn there_has_to_be_another_keyring_to_read() {
    // A bus nobody answers the Secret Service on.
    let rig = Vaultd::start("nobody", false);
    let bus = rig.connect();
    let Err(why) = import::read(&bus, &mut |_| {}) else {
        panic!("something was read");
    };
    assert_eq!(
        why,
        "no keyring is running: no program on this bus provides org.freedesktop.secrets"
    );

    // And one on which vaultd's own service does: the store is not read
    // into itself.
    let mut child = Command::new(env!("CARGO_BIN_EXE_vault-session"))
        .arg("--socket")
        .arg(&rig.socket)
        .arg("--keep-open-on-sleep")
        .env("DBUS_SESSION_BUS_ADDRESS", &rig.address)
        .env("DBUS_SYSTEM_BUS_ADDRESS", &rig.address)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stderr.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert!(line.contains("serving"), "{line}");
    let Err(why) = import::read(&bus, &mut |_| {}) else {
        panic!("something was read");
    };
    assert_eq!(
        why,
        format!(
            "the keyring on this bus is vaultd itself (vault-session (pid {})), \
             there is nothing to import",
            child.id()
        )
    );
    child.kill().unwrap();
    child.wait().unwrap();
}

/// Asks for a sandboxed program's key the way the desktop portal does.
fn retrieve(bus: &Connection, app: &str) -> (u32, Vec<u8>) {
    let (mut reader, writer) = std::io::pipe().unwrap();
    let reply = bus
        .call_method(
            Some("org.freedesktop.impl.portal.desktop.vaultd"),
            "/org/freedesktop/portal/desktop",
            Some("org.freedesktop.impl.portal.Secret"),
            "RetrieveSecret",
            &(
                ObjectPath::try_from("/org/freedesktop/portal/desktop/request/1_7/r1").unwrap(),
                app,
                Fd::from(writer.as_fd()),
                HashMap::<&str, Value<'_>>::new(),
            ),
        )
        .unwrap();
    drop(writer);
    let (response, _): (u32, HashMap<String, OwnedValue>) = reply.body().deserialize().unwrap();
    let mut key = Vec::new();
    reader.read_to_end(&mut key).unwrap();
    (response, key)
}

#[test]
fn a_sandboxed_programs_key_survives_the_move_once_the_portal_is_let_in() {
    // The keys two sandboxed programs had in the old keyring, as they are
    // after an import: in the store, and nobody's.
    let mut rig = Vaultd::start("portal", true);
    let mut brought = |app: &str, key: &[u8]| -> Id {
        let Reply::Item(item) = rig
            .admin
            .call(Call::CreateItem(CreateItem {
                collection: CollectionRef::Alias("default".into()),
                label: format!("Key of {app}"),
                attrs: attributes(&[
                    ("xdg:schema", "org.freedesktop.portal.Secret"),
                    ("app_id", app),
                ]),
                secret: Secret::new(key.to_vec()),
                content_type: "application/octet-stream".into(),
                replace: false,
            }))
            .unwrap()
        else {
            panic!("no item");
        };
        item.id
    };
    let mail = brought("org.example.Mail", &[7u8; 64]);
    brought("org.example.Chat", &[9u8; 64]);
    let Reply::Grants(grants) = rig.admin.call(Call::ListGrants).unwrap() else {
        panic!("no grants");
    };
    for grant in grants {
        rig.admin
            .call(Call::RevokeGrant(ById { id: grant.id }))
            .unwrap();
    }

    // The portal, which this test stands in for, is let in for one of them.
    let me = std::env::current_exe().unwrap();
    rig.admin
        .call(Call::AddGrant(AddGrant {
            exe: me.to_str().unwrap().to_owned(),
            object: ObjectMatch::Item(mail),
            ops: Ops::ALL,
        }))
        .unwrap();
    let bus = rig.connect();
    assert_eq!(retrieve(&bus, "org.example.Mail"), (0, vec![7u8; 64]));

    // No permission for the portal's other key. Keep it intact and
    // refuse the request instead of issuing a replacement key.
    let (response, chat) = retrieve(&bus, "org.example.Chat");
    assert_ne!(response, 0);
    assert!(chat.is_empty());
    assert_eq!(rig.user.asked.load(Ordering::SeqCst), 0);
}

#[test]
fn import_stops_when_the_reviewed_bus_owner_changes() {
    let rig = Vaultd::start("provider-switch", false);
    let observer = rig.connect();
    let first = rig.connect();
    let second = rig.connect();
    let empty = import::Binding::inspect(&observer).unwrap();
    assert!(empty.provider().is_none());
    first.request_name(NAME).unwrap();
    assert!(empty.verify().is_err());
    let bound = import::Binding::inspect(&observer).unwrap();
    assert!(bound.provider().is_some());
    first.release_name(NAME).unwrap();
    second.request_name(NAME).unwrap();
    assert!(bound.verify().is_err());
    assert!(bound.read(&mut |_| {}).is_err());
}
