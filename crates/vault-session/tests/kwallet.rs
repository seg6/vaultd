//! KWallet's interface as its clients meet it: a private message bus, the
//! core served in-process with a prompter that follows a script, and this
//! service on a thread, asked to answer for KWallet too. The test binary
//! is the client, on the bus under one name or two.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use vault_session::Options;
use vaultd::consent::{Launch, Prompter, Running, Settings};
use vaultd::core::{Config, Core};
use vaultd::crypto::KdfParams;
use vaultd::server;
use vaultd_proto::prompt::{PromptAnswer, PromptRequest, PromptVerdict, PromptWhat};
use vaultd_proto::{
    ById, Call, CollectionRef, CreateItem, Credential, Id, Init, Lifetime, Reply, Secret,
    StoreState, Unlock, frame,
};
use zbus::blocking::{Connection, MessageIterator, connection};
use zbus::message::Message;
use zbus::zvariant::{DynamicType, OwnedObjectPath, OwnedValue, Value};
use zbus::{MatchRule, message};

const SECRETS: &str = "org.freedesktop.secrets";
const KWALLETD6: &str = "org.kde.kwalletd6";
const KWALLETD5: &str = "org.kde.kwalletd5";
const PATH6: &str = "/modules/kwalletd6";
const PATH5: &str = "/modules/kwalletd5";
const KWALLET: &str = "org.kde.KWallet";

const ROOT: &str = "/org/freedesktop/secrets";
const DEFAULT: &str = "/org/freedesktop/secrets/aliases/default";
const SERVICE: &str = "org.freedesktop.Secret.Service";
const COLLECTION: &str = "org.freedesktop.Secret.Collection";
const ITEM: &str = "org.freedesktop.Secret.Item";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";

const NO_SUCH_OBJECT: &str = "org.freedesktop.Secret.Error.NoSuchObject";

const SOON: Duration = Duration::from_secs(10);
const APP: &str = "test-app";

type Wire = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

#[derive(Clone)]
enum Answer {
    Allow(Lifetime),
    Deny,
    /// Hand the test control of when this prompt is approved.
    Deferred(mpsc::Sender<mpsc::Sender<Lifetime>>),
}

/// Answers each prompt with the next scripted answer and, out of script,
/// sits there like a prompt nobody touches.
#[derive(Clone, Default)]
struct Stub {
    answers: Arc<Mutex<VecDeque<Answer>>>,
    seen: Arc<Mutex<Vec<PromptRequest>>>,
}

impl Stub {
    fn seen(&self) -> Vec<PromptRequest> {
        self.seen.lock().unwrap().clone()
    }

    fn will(&self, answers: &[Answer]) {
        self.answers.lock().unwrap().extend(answers.iter().cloned());
    }
}

struct Played(thread::JoinHandle<()>);

impl Running for Played {
    fn finish(self: Box<Self>) -> Option<i32> {
        self.0.join().unwrap();
        Some(0)
    }
}

impl Launch for Stub {
    fn launch(
        &self,
        sock: OwnedFd,
        _display: &BTreeMap<String, String>,
    ) -> std::io::Result<Box<dyn Running>> {
        let answer = self.answers.lock().unwrap().pop_front();
        let seen = Arc::clone(&self.seen);
        let sock = UnixStream::from(sock);
        Ok(Box::new(Played(thread::spawn(move || {
            let Ok(Some(message)) = frame::recv(sock.as_fd()) else {
                return;
            };
            seen.lock()
                .unwrap()
                .push(frame::decode(&message.payload).unwrap());
            let answer = match answer {
                Some(Answer::Allow(lifetime)) => Some(PromptAnswer::Password {
                    password: Secret::from("pw"),
                    lifetime,
                }),
                Some(Answer::Deferred(ready)) => {
                    let (allow, decision) = mpsc::channel();
                    ready.send(allow).unwrap();
                    Some(PromptAnswer::Password {
                        password: Secret::from("pw"),
                        lifetime: decision.recv_timeout(SOON).unwrap(),
                    })
                }
                Some(Answer::Deny) => Some(PromptAnswer::Cancel),
                None => None,
            };
            if let Some(answer) = answer {
                let _ = frame::send(sock.as_fd(), &frame::encode(&answer).unwrap(), None);
            }
            // Until the core says the prompt is over.
            while let Ok(Some(message)) = frame::recv(sock.as_fd()) {
                let verdict: PromptVerdict = frame::decode(&message.payload).unwrap();
                if matches!(verdict, PromptVerdict::Accepted | PromptVerdict::Closed) {
                    break;
                }
            }
        }))))
    }
}

struct Rig {
    dir: PathBuf,
    bus: Child,
    address: String,
    stub: Stub,
    /// A direct connection that has presented the password.
    admin: vaultd_proto::Client,
}

impl Rig {
    /// A store with password "pw", unlocked, and the service answering
    /// for KWallet on a bus of its own.
    fn start(name: &str) -> Rig {
        Rig::build(name, true, |_| {})
    }

    /// The same with the choice of whether KWallet is answered for.
    /// `prepare` is given the bus's address before the service starts.
    fn build(name: &str, kwallet: bool, prepare: impl FnOnce(&str)) -> Rig {
        let dir = std::env::temp_dir().join(format!("vault-kwallet-{name}-{}", Id::random()));
        let services = dir.join("services");
        std::fs::create_dir_all(&services).unwrap();
        // What an installation has: files that tell the bus who would
        // answer to KWallet's names. Nothing is started from them here,
        // the names have an owner by the time anyone asks.
        for name in [KWALLETD6, KWALLETD5] {
            std::fs::write(
                services.join(format!("{name}.service")),
                format!("[D-BUS Service]\nName={name}\nExec=/bin/false\n"),
            )
            .unwrap();
        }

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
  <servicedir>{}</servicedir>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
"#,
                dir.display(),
                services.display()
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

        let stub = Stub::default();
        let socket = dir.join("core.sock");
        let core = Core::open(
            &dir.join("data"),
            Config {
                kdf: Some(KdfParams::TESTING),
                journal: None,
                relayers: vec![std::env::current_exe().unwrap()],
                audit_keep: None,
                consent: Settings {
                    prompter: Prompter::Custom(Arc::new(stub.clone())),
                    // No waiting between a refusal and the next request.
                    cooldown: Duration::ZERO,
                    ..Settings::default()
                },
            },
        )
        .unwrap();
        let listener = server::listen(&socket).unwrap();
        thread::spawn(move || server::serve(listener, Arc::new(core)));
        let (mut admin, _) = vaultd_proto::Client::connect(&socket, "test").unwrap();
        admin
            .call(Call::Init(Init {
                password: Secret::from("pw"),
            }))
            .unwrap();

        prepare(&address);
        let options = Options {
            socket,
            bus: Some(address.clone()),
            replace: false,
            watch: None,
            prompt: None,
            kwallet,
        };
        let (ready_tx, ready_rx) = mpsc::channel();
        thread::spawn(move || {
            let ended = vault_session::run(&options, move || ready_tx.send(()).unwrap());
            // Ends when the test's bus goes away.
            assert!(ended.is_ok(), "{ended:?}");
        });
        ready_rx
            .recv_timeout(SOON)
            .expect("the service never took its name");

        Rig {
            dir,
            bus,
            address,
            stub,
            admin,
        }
    }

    fn client(&self) -> Client {
        Client::connect(&self.address)
    }

    fn state(&mut self) -> StoreState {
        match self.admin.call(Call::Status).unwrap() {
            Reply::Status(status) => status.state,
            other => panic!("unexpected reply: {other:?}"),
        }
    }

    fn unlock(&mut self) {
        self.admin
            .call(Call::Unlock(Unlock {
                credential: Credential::Password(Secret::from("pw")),
            }))
            .unwrap();
    }

    /// An entry as KWallet's daemon stores one, which nobody holds a
    /// grant for, the test binary included: to this test, an entry some
    /// other program stored. Takes every other grant away as well.
    fn orphan(&mut self, folder: &str, key: &str, kind: &str, secret: &str) -> Id {
        // Counts as the password the administrative calls below ask for.
        self.unlock();
        let attrs = [
            ("server", folder),
            ("user", key),
            ("type", kind),
            ("xdg:schema", "org.qt.keychain"),
        ];
        let reply = self
            .admin
            .call(Call::CreateItem(CreateItem {
                collection: CollectionRef::Alias("default".into()),
                label: format!("{folder}/{key}"),
                attrs: attrs
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect(),
                secret: Secret::from(secret),
                content_type: "text/plain".into(),
                replace: false,
            }))
            .unwrap();
        let Reply::Item(item) = reply else {
            panic!("unexpected reply: {reply:?}");
        };
        let Reply::Grants(grants) = self.admin.call(Call::ListGrants).unwrap() else {
            panic!("not grants");
        };
        for grant in grants {
            self.admin
                .call(Call::RevokeGrant(ById { id: grant.id }))
                .unwrap();
        }
        item.id
    }

    /// What the store holds for an item, whoever may read it.
    fn admin_secret(&mut self, id: Id) -> Option<String> {
        self.unlock();
        match self.admin.call(Call::GetSecret(ById { id })) {
            Ok(Reply::Secret(reply)) => {
                Some(String::from_utf8(reply.secret.expose().to_vec()).unwrap())
            }
            Ok(other) => panic!("unexpected reply: {other:?}"),
            Err(_) => None,
        }
    }

    /// Runs a client program on this rig's bus.
    fn run(&self, program: &mut Command) -> Output {
        program
            .env("DBUS_SESSION_BUS_ADDRESS", &self.address)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = self.bus.kill();
        let _ = self.bus.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn error_name(err: zbus::Error) -> String {
    match err {
        zbus::Error::MethodError(name, _, _) => name.to_string(),
        other => panic!("not an error reply: {other}"),
    }
}

fn dict(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

/// What an iterator yields next, without waiting forever.
fn next_signal(signals: &mut MessageIterator) -> Message {
    thread::scope(|scope| {
        let (tx, rx) = mpsc::channel();
        scope.spawn(move || {
            let _ = tx.send(signals.next());
        });
        rx.recv_timeout(SOON)
            .expect("the signal never came")
            .expect("the bus went away")
            .unwrap()
    })
}

/// A `QMap<QString, QString>` as Qt writes it to a `QDataStream`: how a
/// program hands a map to KWallet and gets one back.
fn qmap(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut sorted = pairs.to_vec();
    sorted.sort();
    let mut out = (sorted.len() as u32).to_be_bytes().to_vec();
    for (key, value) in sorted {
        for text in [key, value] {
            let units: Vec<u16> = text.encode_utf16().collect();
            out.extend(((units.len() * 2) as u32).to_be_bytes());
            out.extend(units.iter().flat_map(|unit| unit.to_be_bytes()));
        }
    }
    out
}

struct Client {
    bus: Connection,
    /// A plain Secret Service session, to look at items from that side.
    session: OwnedObjectPath,
}

impl Client {
    fn connect(address: &str) -> Client {
        let bus = connection::Builder::address(address)
            .unwrap()
            .build()
            .unwrap();
        let reply = bus
            .call_method(
                Some(SECRETS),
                ROOT,
                Some(SERVICE),
                "OpenSession",
                &("plain", Value::from("")),
            )
            .unwrap();
        let (_, session): (OwnedValue, OwnedObjectPath) = reply.body().deserialize().unwrap();
        Client { bus, session }
    }

    /// A call on KWallet's interface, and what it returned.
    fn kw<B, T>(&self, method: &str, body: &B) -> T
    where
        B: serde::Serialize + DynamicType,
        T: for<'d> serde::Deserialize<'d> + zbus::zvariant::Type,
    {
        self.bus
            .call_method(Some(KWALLETD6), PATH6, Some(KWALLET), method, body)
            .unwrap_or_else(|err| panic!("{method}: {err}"))
            .body()
            .deserialize()
            .unwrap_or_else(|err| panic!("{method} returned something else: {err}"))
    }

    fn open(&self, wallet: &str) -> i32 {
        self.kw("open", &(wallet, 0i64, APP))
    }

    fn write_password(&self, handle: i32, folder: &str, key: &str, value: &str) -> i32 {
        self.kw("writePassword", &(handle, folder, key, value, APP))
    }

    fn read_password(&self, handle: i32, folder: &str, key: &str) -> String {
        self.kw("readPassword", &(handle, folder, key, APP))
    }

    fn read_entry(&self, handle: i32, folder: &str, key: &str) -> Vec<u8> {
        self.kw("readEntry", &(handle, folder, key, APP))
    }

    fn read_map(&self, handle: i32, folder: &str, key: &str) -> Vec<u8> {
        self.kw("readMap", &(handle, folder, key, APP))
    }

    fn has_entry(&self, handle: i32, folder: &str, key: &str) -> bool {
        self.kw("hasEntry", &(handle, folder, key, APP))
    }

    fn entry_type(&self, handle: i32, folder: &str, key: &str) -> i32 {
        self.kw("entryType", &(handle, folder, key, APP))
    }

    fn folders(&self, handle: i32) -> Vec<String> {
        self.kw("folderList", &(handle, APP))
    }

    fn entries(&self, handle: i32, folder: &str) -> Vec<String> {
        self.kw("entryList", &(handle, folder, APP))
    }

    fn signals(&self, member: &str) -> MessageIterator {
        let rule = MatchRule::builder()
            .msg_type(message::Type::Signal)
            .interface(KWALLET)
            .unwrap()
            .member(member)
            .unwrap()
            .path(PATH6)
            .unwrap()
            .build();
        MessageIterator::for_match_rule(rule, &self.bus, Some(64)).unwrap()
    }

    // The Secret Service side.

    fn secrets<B>(&self, path: &str, interface: &str, method: &str, body: &B) -> Message
    where
        B: serde::Serialize + DynamicType,
    {
        self.bus
            .call_method(Some(SECRETS), path, Some(interface), method, body)
            .unwrap_or_else(|err| panic!("{method}: {err}"))
    }

    /// The items with these attributes that the caller may read.
    fn search(&self, attrs: &[(&str, &str)]) -> Vec<String> {
        let reply = self.secrets(ROOT, SERVICE, "SearchItems", &(dict(attrs),));
        let (unlocked, _): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) =
            reply.body().deserialize().unwrap();
        unlocked.into_iter().map(|path| path.to_string()).collect()
    }

    fn property<T>(&self, path: &str, interface: &str, name: &str) -> T
    where
        T: TryFrom<OwnedValue>,
        T::Error: std::fmt::Debug,
    {
        let reply = self.secrets(path, PROPERTIES, "Get", &(interface, name));
        let value: OwnedValue = reply.body().deserialize().unwrap();
        T::try_from(value).unwrap()
    }

    /// An item's secret and what kind of content it says it is.
    fn secret(&self, item: &str) -> (Vec<u8>, String) {
        let reply = self.secrets(item, ITEM, "GetSecret", &(self.session.clone(),));
        let ((_, _, value, content_type),): (Wire,) = reply.body().deserialize().unwrap();
        (value, content_type)
    }

    /// Stores an item the way a Secret Service client does.
    fn create(&self, label: &str, attrs: &[(&str, &str)], secret: &[u8]) -> String {
        let properties = HashMap::from([
            ("org.freedesktop.Secret.Item.Label", Value::from(label)),
            (
                "org.freedesktop.Secret.Item.Attributes",
                Value::from(dict(attrs)),
            ),
        ]);
        let wire: Wire = (
            self.session.clone(),
            Vec::new(),
            secret.to_vec(),
            "text/plain".into(),
        );
        let reply = self.secrets(DEFAULT, COLLECTION, "CreateItem", &(properties, wire, true));
        let (item, _): (OwnedObjectPath, OwnedObjectPath) = reply.body().deserialize().unwrap();
        item.to_string()
    }
}

/// The owner of a name on a bus, if it has one.
fn owner(bus: &Connection, name: &str) -> Option<String> {
    bus.call_method(
        Some("org.freedesktop.DBus"),
        "/org/freedesktop/DBus",
        Some("org.freedesktop.DBus"),
        "GetNameOwner",
        &(name,),
    )
    .ok()
    .map(|reply| reply.body().deserialize::<String>().unwrap())
}

#[test]
fn a_wallet_opens_under_both_names_and_a_handle_is_its_clients_alone() {
    let rig = Rig::start("open");
    let app = rig.client();
    let service = owner(&app.bus, SECRETS).unwrap();
    assert_eq!(owner(&app.bus, KWALLETD6), Some(service.clone()));
    assert_eq!(owner(&app.bus, KWALLETD5), Some(service));

    assert!(app.kw::<_, bool>("isEnabled", &()));
    assert_eq!(app.kw::<_, String>("networkWallet", &()), "kdewallet");
    assert_eq!(app.kw::<_, String>("localWallet", &()), "kdewallet");
    assert_eq!(app.kw::<_, Vec<String>>("wallets", &()), ["kdewallet"]);
    assert!(!app.kw::<_, bool>("isOpen", &("kdewallet",)));

    let mut opened = app.signals("walletOpened");
    let handle = app.open("kdewallet");
    assert!(handle >= 0);
    let wallet: String = next_signal(&mut opened).body().deserialize().unwrap();
    assert_eq!(wallet, "kdewallet");
    assert!(app.kw::<_, bool>("isOpen", &(handle,)));
    assert!(app.kw::<_, bool>("isOpen", &("kdewallet",)));
    assert_eq!(app.kw::<_, Vec<String>>("users", &("kdewallet",)), [APP]);
    assert_eq!(app.write_password(handle, "mail", "ada", "hunter2"), 0);

    // The older name and path are the same daemon.
    let reply = app
        .bus
        .call_method(
            Some(KWALLETD5),
            PATH5,
            Some(KWALLET),
            "readPassword",
            &(handle, "mail", "ada", APP),
        )
        .unwrap();
    assert_eq!(reply.body().deserialize::<String>().unwrap(), "hunter2");

    // To another connection the handle is a number and nothing more,
    // though to the vault it is the very same program.
    let other = rig.client();
    assert!(!other.kw::<_, bool>("isOpen", &(handle,)));
    assert_eq!(other.read_password(handle, "mail", "ada"), "");
    assert!(other.read_entry(handle, "mail", "ada").is_empty());
    assert!(!other.has_entry(handle, "mail", "ada"));
    assert_eq!(other.write_password(handle, "mail", "ada", "theirs"), -1);
    assert_eq!(
        other.kw::<_, i32>("removeEntry", &(handle, "mail", "ada", APP)),
        -1
    );
    assert!(other.folders(handle).is_empty());
    assert!(!other.kw::<_, bool>("createFolder", &(handle, "theirs", APP)));
    assert_eq!(other.kw::<_, i32>("close", &(handle, true, APP)), -1);
    assert_eq!(app.read_password(handle, "mail", "ada"), "hunter2");

    // Closing: the client hears of its handle, everyone of the wallet.
    let mut closed = other.signals("walletClosed");
    let mut closed_id = app.signals("walletClosedId");
    let mut all_closed = other.signals("allWalletsClosed");
    let mut disconnected = other.signals("applicationDisconnected");
    assert_eq!(app.kw::<_, i32>("close", &(handle, false, APP)), 0);
    let id: i32 = next_signal(&mut closed_id).body().deserialize().unwrap();
    assert_eq!(id, handle);
    let wallet: String = next_signal(&mut closed).body().deserialize().unwrap();
    assert_eq!(wallet, "kdewallet");
    let (wallet, who): (String, String) =
        next_signal(&mut disconnected).body().deserialize().unwrap();
    assert_eq!((wallet.as_str(), who.as_str()), ("kdewallet", APP));
    next_signal(&mut all_closed);
    assert!(!app.kw::<_, bool>("isOpen", &(handle,)));
    assert!(!app.kw::<_, bool>("isOpen", &("kdewallet",)));
    assert_eq!(app.read_password(handle, "mail", "ada"), "");
    assert_eq!(app.kw::<_, i32>("close", &(handle, false, APP)), -1);

    // A client that leaves the bus takes its handles with it.
    let leaving = rig.client();
    assert!(leaving.open("kdewallet") >= 0);
    assert!(app.kw::<_, bool>("isOpen", &("kdewallet",)));
    drop(leaving);
    let deadline = Instant::now() + SOON;
    while app.kw::<_, bool>("isOpen", &("kdewallet",)) {
        assert!(Instant::now() < deadline, "the wallet stayed open");
        thread::sleep(Duration::from_millis(5));
    }
    assert!(rig.stub.seen().is_empty(), "nothing here should have asked");
}

#[test]
fn folders_hold_passwords_maps_and_binary_entries() {
    let rig = Rig::start("entries");
    let app = rig.client();
    let handle = app.open("kdewallet");

    assert!(app.folders(handle).is_empty());
    assert!(app.kw::<_, bool>("folderDoesNotExist", &("kdewallet", "mail")));
    assert!(!app.kw::<_, bool>("hasFolder", &(handle, "mail", APP)));

    // A folder exists once made, though it holds nothing.
    let mut folders_changed = app.signals("folderListUpdated");
    assert!(app.kw::<_, bool>("createFolder", &(handle, "empty", APP)));
    let wallet: String = next_signal(&mut folders_changed)
        .body()
        .deserialize()
        .unwrap();
    assert_eq!(wallet, "kdewallet");
    assert!(app.kw::<_, bool>("hasFolder", &(handle, "empty", APP)));
    assert_eq!(app.folders(handle), ["empty"]);
    assert!(app.entries(handle, "empty").is_empty());

    // The three kinds, each by its own call.
    let mut folder_changed = app.signals("folderUpdated");
    assert_eq!(app.write_password(handle, "mail", "ada", "hunter2"), 0);
    let wallet: String = next_signal(&mut folders_changed)
        .body()
        .deserialize()
        .unwrap();
    assert_eq!(wallet, "kdewallet");
    let (wallet, folder): (String, String) = next_signal(&mut folder_changed)
        .body()
        .deserialize()
        .unwrap();
    assert_eq!((wallet.as_str(), folder.as_str()), ("kdewallet", "mail"));

    let blob = [0u8, 1, 2, 255, 254, 0];
    let stored: i32 = app.kw("writeEntry", &(handle, "mail", "blob", &blob[..], APP));
    assert_eq!(stored, 0);
    let map = qmap(&[("login", "ada"), ("note", "say \"hi\" to Zoë")]);
    let stored: i32 = app.kw("writeMap", &(handle, "mail", "form", &map[..], APP));
    assert_eq!(stored, 0);

    assert_eq!(app.read_password(handle, "mail", "ada"), "hunter2");
    assert_eq!(app.read_entry(handle, "mail", "ada"), b"hunter2");
    assert_eq!(app.read_entry(handle, "mail", "blob"), blob);
    assert_eq!(app.read_map(handle, "mail", "form"), map);
    assert_eq!(app.read_entry(handle, "mail", "form"), map);
    // A call for one kind gets nothing of another.
    assert_eq!(app.read_password(handle, "mail", "blob"), "");
    assert!(app.read_map(handle, "mail", "ada").is_empty());
    assert_eq!(app.read_password(handle, "mail", "nobody"), "");

    assert_eq!(app.entry_type(handle, "mail", "ada"), 1);
    assert_eq!(app.entry_type(handle, "mail", "blob"), 2);
    assert_eq!(app.entry_type(handle, "mail", "form"), 3);
    assert_eq!(app.entry_type(handle, "mail", "nobody"), 0);

    assert_eq!(app.folders(handle), ["empty", "mail"]);
    assert_eq!(app.entries(handle, "mail"), ["ada", "blob", "form"]);
    assert!(app.has_entry(handle, "mail", "ada"));
    assert!(!app.has_entry(handle, "mail", "nobody"));
    assert!(!app.has_entry(handle, "other", "ada"));
    assert!(!app.kw::<_, bool>("keyDoesNotExist", &("kdewallet", "mail", "ada")));
    assert!(app.kw::<_, bool>("keyDoesNotExist", &("kdewallet", "mail", "nobody")));
    assert!(app.kw::<_, bool>("keyDoesNotExist", &("no-such-wallet", "mail", "ada")));
    assert!(!app.kw::<_, bool>("folderDoesNotExist", &("kdewallet", "mail")));

    // The entry type given in so many words, and one there is not.
    let typed = |key: &str, value: &[u8], kind: i32| -> i32 {
        app.kw("writeEntry", &(handle, "typed", key, value, kind, APP))
    };
    assert_eq!(typed("password", b"pw", 1), 0);
    assert_eq!(typed("stream", &blob, 2), 0);
    assert_eq!(typed("map", &map, 3), 0);
    assert_eq!(typed("unknown", b"x", 0), -1);
    assert_eq!(typed("not-a-map", b"x", 3), -1);
    assert_eq!(app.entry_type(handle, "typed", "password"), 1);
    assert_eq!(app.entry_type(handle, "typed", "stream"), 2);
    assert_eq!(app.entry_type(handle, "typed", "map"), 3);
    assert_eq!(app.entries(handle, "typed"), ["map", "password", "stream"]);

    // A folder at a time.
    let passwords: HashMap<String, OwnedValue> = app.kw("passwordList", &(handle, "mail", APP));
    assert_eq!(passwords.len(), 1);
    assert_eq!(
        String::try_from(passwords["ada"].try_clone().unwrap()).unwrap(),
        "hunter2"
    );
    let maps: HashMap<String, OwnedValue> = app.kw("mapList", &(handle, "mail", APP));
    assert_eq!(maps.len(), 1);
    assert_eq!(
        Vec::<u8>::try_from(maps["form"].try_clone().unwrap()).unwrap(),
        map
    );
    let all: HashMap<String, OwnedValue> = app.kw("entriesList", &(handle, "mail", APP));
    assert_eq!(all.len(), 3);
    assert_eq!(
        Vec::<u8>::try_from(all["blob"].try_clone().unwrap()).unwrap(),
        blob
    );
    // The older call, which takes a pattern for the key.
    let some: HashMap<String, OwnedValue> =
        app.kw("readPasswordList", &(handle, "mail", "a*", APP));
    assert_eq!(some.keys().collect::<Vec<_>>(), ["ada"]);
    let none: HashMap<String, OwnedValue> =
        app.kw("readPasswordList", &(handle, "mail", "*@*", APP));
    assert!(none.is_empty());

    // Writing again changes the entry, also into another kind.
    assert_eq!(app.write_password(handle, "mail", "ada", "hunter3"), 0);
    assert_eq!(app.read_password(handle, "mail", "ada"), "hunter3");
    assert_eq!(app.write_password(handle, "mail", "blob", "now text"), 0);
    assert_eq!(app.entry_type(handle, "mail", "blob"), 1);
    assert_eq!(app.read_password(handle, "mail", "blob"), "now text");
    assert_eq!(app.entries(handle, "mail"), ["ada", "blob", "form"]);

    // Renaming keeps the value and does not write over another entry.
    let rename =
        |old: &str, new: &str| -> i32 { app.kw("renameEntry", &(handle, "mail", old, new, APP)) };
    assert_eq!(rename("ada", "blob"), -1);
    assert_eq!(rename("nobody", "somebody"), -1);
    assert_eq!(rename("ada", "grace"), 0);
    assert_eq!(app.entries(handle, "mail"), ["blob", "form", "grace"]);
    assert_eq!(app.read_password(handle, "mail", "grace"), "hunter3");
    assert_eq!(app.read_password(handle, "mail", "ada"), "");

    // Removing an entry, and a folder with what is in it.
    let remove =
        |folder: &str, key: &str| -> i32 { app.kw("removeEntry", &(handle, folder, key, APP)) };
    assert_eq!(remove("mail", "grace"), 0);
    assert_eq!(remove("mail", "grace"), -1);
    assert!(!app.has_entry(handle, "mail", "grace"));
    assert!(app.kw::<_, bool>("removeFolder", &(handle, "mail", APP)));
    assert!(!app.kw::<_, bool>("removeFolder", &(handle, "mail", APP)));
    assert!(app.kw::<_, bool>("removeFolder", &(handle, "empty", APP)));
    assert_eq!(app.folders(handle), ["typed"]);
    assert!(app.kw::<_, bool>("folderDoesNotExist", &("kdewallet", "mail")));

    // Names longer than the vault keeps are no entry, and break nothing.
    let long = "x".repeat(5000);
    assert_eq!(app.write_password(handle, &long, "ada", "pw"), -1);
    assert_eq!(app.write_password(handle, "mail", &long, "pw"), -1);
    assert_eq!(app.read_password(handle, &long, "ada"), "");
    assert!(!app.has_entry(handle, "typed", &long));
    assert!(!app.kw::<_, bool>("createFolder", &(handle, &long, APP)));
    assert_eq!(app.read_password(handle, "typed", "password"), "pw");
    assert!(rig.stub.seen().is_empty(), "nothing here should have asked");
}

#[test]
fn an_entry_is_the_item_kwallets_own_daemon_stores() {
    let rig = Rig::start("bridge");
    let app = rig.client();
    let handle = app.open("kdewallet");

    // Written here, found by the Secret Service the way that daemon
    // finds its entries, with what it would have written.
    let blob = [0u8, 255, 16];
    let map = qmap(&[("b", "2"), ("a", "1")]);
    assert_eq!(app.write_password(handle, "mail", "ada", "hunter2"), 0);
    let stored: i32 = app.kw("writeEntry", &(handle, "mail", "blob", &blob[..], APP));
    assert_eq!(stored, 0);
    let stored: i32 = app.kw("writeMap", &(handle, "mail", "form", &map[..], APP));
    assert_eq!(stored, 0);
    for (key, kind, secret) in [
        ("ada", "plaintext", &b"hunter2"[..]),
        ("blob", "base64", b"AP8Q"),
        ("form", "map", br#"{"a":"1","b":"2"}"#),
    ] {
        let found = app.search(&[("server", "mail"), ("user", key)]);
        assert_eq!(found.len(), 1, "{key}");
        let attrs: HashMap<String, String> = app.property(&found[0], ITEM, "Attributes");
        assert_eq!(
            attrs,
            dict(&[
                ("server", "mail"),
                ("user", key),
                ("type", kind),
                ("xdg:schema", "org.qt.keychain"),
            ])
        );
        assert_eq!(
            app.property::<String>(&found[0], ITEM, "Label"),
            format!("mail/{key}")
        );
        assert_eq!(
            app.property::<String>(&found[0], ITEM, "Type"),
            "org.qt.keychain"
        );
        assert_eq!(
            app.secret(&found[0]),
            (secret.to_vec(), "text/plain".into())
        );
    }

    // Written by that daemon, or by anything that writes as it does,
    // and read here.
    let schema = ("xdg:schema", "org.qt.keychain");
    let entry = |key: &'static str, kind: &'static str| {
        [("server", "web"), ("user", key), ("type", kind), schema]
    };
    app.create("web/ada", &entry("ada", "plaintext"), b"s3cret");
    app.create("web/blob", &entry("blob", "base64"), b"AP8Q");
    app.create("web/old", &entry("old", "binary"), &blob);
    app.create("web/form", &entry("form", "map"), br#"{"b":"2","a":"1"}"#);
    // Stored by a program that knows nothing of kinds: a password.
    app.create(
        "web/plain",
        &[("server", "web"), ("user", "plain")],
        b"text",
    );

    assert_eq!(app.folders(handle), ["mail", "web"]);
    assert_eq!(
        app.entries(handle, "web"),
        ["ada", "blob", "form", "old", "plain"]
    );
    assert_eq!(app.read_password(handle, "web", "ada"), "s3cret");
    assert_eq!(app.entry_type(handle, "web", "ada"), 1);
    assert_eq!(app.read_entry(handle, "web", "blob"), blob);
    assert_eq!(app.entry_type(handle, "web", "blob"), 2);
    assert_eq!(app.read_entry(handle, "web", "old"), blob);
    assert_eq!(app.entry_type(handle, "web", "old"), 2);
    assert_eq!(app.read_map(handle, "web", "form"), map);
    assert_eq!(app.entry_type(handle, "web", "form"), 3);
    assert_eq!(app.read_password(handle, "web", "plain"), "text");
    assert_eq!(app.entry_type(handle, "web", "plain"), 1);

    // Writing over one of those changes that item and makes no second.
    assert_eq!(app.write_password(handle, "web", "ada", "changed"), 0);
    assert_eq!(app.write_password(handle, "web", "plain", "changed"), 0);
    for key in ["ada", "plain"] {
        let found = app.search(&[("server", "web"), ("user", key)]);
        assert_eq!(found.len(), 1, "{key}");
        assert_eq!(app.secret(&found[0]).0, b"changed");
    }
    assert!(rig.stub.seen().is_empty(), "nothing here should have asked");
}

#[test]
fn another_programs_entry_waits_for_the_user() {
    let mut rig = Rig::start("consent");
    let item = rig.orphan("mail", "ada", "plaintext", "theirs");
    let form = rig.orphan("mail", "form", "map", r#"{"a":"1"}"#);
    let app = rig.client();
    let handle = app.open("kdewallet");

    // It is there for a program that names it, and its name is in no
    // list: the collection keeps names to those who may read.
    assert!(app.has_entry(handle, "mail", "ada"));
    assert!(app.kw::<_, bool>("hasFolder", &(handle, "mail", APP)));
    assert!(!app.kw::<_, bool>("keyDoesNotExist", &("kdewallet", "mail", "ada")));
    assert_eq!(app.entry_type(handle, "mail", "ada"), 1);
    assert_eq!(app.entry_type(handle, "mail", "form"), 3);
    assert!(app.entries(handle, "mail").is_empty());
    assert!(app.folders(handle).is_empty());
    let all: HashMap<String, OwnedValue> = app.kw("passwordList", &(handle, "mail", APP));
    assert!(all.is_empty());
    assert!(rig.stub.seen().is_empty(), "looking asks nobody");

    // Turned down, the call says what it says for no entry.
    rig.stub.will(&[Answer::Deny]);
    assert_eq!(app.read_password(handle, "mail", "ada"), "");
    let seen = rig.stub.seen();
    assert_eq!(seen.len(), 1);
    let PromptWhat::Access(access) = &seen[0].what else {
        panic!("not an access prompt");
    };
    assert!(access.ops.read && !access.ops.write);
    assert_eq!(access.labels, ["mail/ada"]);

    // Allowed for one request, the call that waited carries the value,
    // and a read that follows at once is part of the same request.
    rig.stub.will(&[Answer::Allow(Lifetime::Once)]);
    assert_eq!(app.read_password(handle, "mail", "ada"), "theirs");
    assert_eq!(app.read_password(handle, "mail", "ada"), "theirs");
    assert_eq!(rig.stub.seen().len(), 2);

    rig.stub.will(&[Answer::Allow(Lifetime::Once)]);
    assert_eq!(app.read_map(handle, "mail", "form"), qmap(&[("a", "1")]));
    assert_eq!(rig.stub.seen().len(), 3);

    // Writing over it is asked about as well.
    rig.stub.will(&[Answer::Deny]);
    assert_eq!(app.write_password(handle, "mail", "ada", "mine"), -1);
    assert_eq!(rig.admin_secret(item).as_deref(), Some("theirs"));
    rig.stub.will(&[Answer::Allow(Lifetime::Process)]);
    assert_eq!(app.write_password(handle, "mail", "ada", "mine"), 0);
    assert_eq!(rig.admin_secret(item).as_deref(), Some("mine"));
    let seen = rig.stub.seen();
    assert_eq!(seen.len(), 5);
    let PromptWhat::Access(access) = &seen[4].what else {
        panic!("not an access prompt");
    };
    assert!(access.ops.write);

    // And so is removing it.
    let remove = || -> i32 { app.kw("removeEntry", &(handle, "mail", "form", APP)) };
    rig.stub.will(&[Answer::Deny]);
    assert_eq!(remove(), -1);
    assert!(rig.admin_secret(form).is_some());
    rig.stub.will(&[Answer::Allow(Lifetime::Once)]);
    assert_eq!(remove(), 0);
    assert!(rig.admin_secret(form).is_none());
    assert_eq!(rig.stub.seen().len(), 7);

    // A folder goes with the entries that are the caller's to remove
    // and with no others: nobody is asked once for each.
    let kept = rig.orphan("mixed", "theirs", "plaintext", "kept");
    assert_eq!(app.write_password(handle, "mixed", "mine", "gone"), 0);
    assert!(!app.kw::<_, bool>("removeFolder", &(handle, "mixed", APP)));
    assert!(!app.has_entry(handle, "mixed", "mine"));
    assert_eq!(rig.admin_secret(kept).as_deref(), Some("kept"));
    assert_eq!(rig.stub.seen().len(), 7);
}

#[test]
fn closing_a_handle_while_consent_is_pending_cancels_the_write() {
    let mut rig = Rig::start("closed-during-consent");
    let item = rig.orphan("mail", "ada", "plaintext", "original");
    let app = rig.client();
    let handle = app.open("kdewallet");
    let (ready, pending) = mpsc::channel();
    rig.stub.will(&[Answer::Deferred(ready)]);
    thread::scope(|scope| {
        let write = scope.spawn(|| app.write_password(handle, "mail", "ada", "replacement"));
        let allow = pending.recv_timeout(SOON).unwrap();
        assert_eq!(app.kw::<_, i32>("close", &(handle, false, APP)), 0);
        allow.send(Lifetime::Once).unwrap();
        assert_eq!(write.join().unwrap(), -1);
    });
    assert_eq!(rig.admin_secret(item).as_deref(), Some("original"));
}

#[test]
fn opening_a_wallet_on_a_locked_store_asks_to_open_the_store() {
    let mut rig = Rig::start("locked");
    let app = rig.client();
    let handle = app.open("kdewallet");
    assert_eq!(app.write_password(handle, "mail", "ada", "hunter2"), 0);

    // The store locking closes every wallet.
    let mut closed = app.signals("walletClosed");
    let mut closed_id = app.signals("walletClosedId");
    rig.admin.call(Call::Lock).unwrap();
    let id: i32 = next_signal(&mut closed_id).body().deserialize().unwrap();
    assert_eq!(id, handle);
    // Two signals of this name: the handle for its client, then the
    // wallet for everyone.
    let first = next_signal(&mut closed);
    assert_eq!(first.body().deserialize::<i32>().unwrap(), handle);
    let second = next_signal(&mut closed);
    assert_eq!(second.body().deserialize::<String>().unwrap(), "kdewallet");
    assert!(!app.kw::<_, bool>("isOpen", &(handle,)));
    assert_eq!(app.read_password(handle, "mail", "ada"), "");
    assert_eq!(app.kw::<_, Vec<String>>("wallets", &()), ["kdewallet"]);
    assert!(!app.kw::<_, bool>("keyDoesNotExist", &("kdewallet", "mail", "ada")));

    // Turned down, there is no wallet.
    rig.stub.will(&[Answer::Deny]);
    assert_eq!(app.open("kdewallet"), -1);
    assert_eq!(rig.state(), StoreState::Locked);
    assert_eq!(rig.stub.seen()[0].what, PromptWhat::Unlock);

    // The call waits for the password and comes back with the wallet.
    rig.stub.will(&[Answer::Allow(Lifetime::Once)]);
    let handle = app.open("kdewallet");
    assert!(handle >= 0);
    assert_eq!(rig.state(), StoreState::Unlocked);
    assert_eq!(app.read_password(handle, "mail", "ada"), "hunter2");
    assert_eq!(rig.stub.seen().len(), 2);

    // The same without waiting in the call: a number at once, and the
    // outcome in a signal that carries it.
    rig.admin.call(Call::Lock).unwrap();
    let mut opened = app.signals("walletAsyncOpened");
    rig.stub
        .will(&[Answer::Deny, Answer::Allow(Lifetime::Once)]);
    let refused: i32 = app.kw("openAsync", &("kdewallet", 0i64, APP, false));
    let outcome: (i32, i32) = next_signal(&mut opened).body().deserialize().unwrap();
    assert_eq!(outcome, (refused, -1));
    let allowed: i32 = app.kw("openAsync", &("kdewallet", 0i64, APP, false));
    assert_ne!(allowed, refused);
    let (transaction, handle): (i32, i32) = next_signal(&mut opened).body().deserialize().unwrap();
    assert_eq!(transaction, allowed);
    assert!(handle >= 0);
    assert_eq!(app.read_password(handle, "mail", "ada"), "hunter2");
    assert_eq!(rig.stub.seen().len(), 4);

    // Asked to close every wallet, the service locks the store, which
    // is what that is.
    let _: () = app.kw("closeAllWallets", &());
    assert!(!app.kw::<_, bool>("isOpen", &(handle,)));
    assert_eq!(rig.state(), StoreState::Locked);
}

#[test]
fn running_out_of_handles_does_not_create_a_wallet() {
    let rig = Rig::start("handle-limit");
    let app = rig.client();
    for _ in 0..64 {
        assert!(app.open("kdewallet") >= 0);
    }
    assert_eq!(app.open("extra"), -1);
    assert_eq!(app.kw::<_, Vec<String>>("wallets", &()), ["kdewallet"]);
    assert!(rig.client().open("extra") >= 0);
}

#[test]
fn a_wallet_of_another_name_is_a_collection_of_that_label() {
    let rig = Rig::start("named");
    let app = rig.client();
    let default = app.open("kdewallet");
    assert_eq!(app.write_password(default, "mail", "ada", "default"), 0);

    let mut created = app.signals("walletCreated");
    let mut dirty = app.signals("walletListDirty");
    let work = app.open("work");
    assert!(work >= 0);
    let wallet: String = next_signal(&mut created).body().deserialize().unwrap();
    assert_eq!(wallet, "work");
    next_signal(&mut dirty);
    assert_eq!(
        app.kw::<_, Vec<String>>("wallets", &()),
        ["kdewallet", "work"]
    );
    let collections: Vec<OwnedObjectPath> = app.property(ROOT, SERVICE, "Collections");
    assert_eq!(collections.len(), 2);
    let labels: Vec<String> = collections
        .iter()
        .map(|path| app.property(path.as_str(), COLLECTION, "Label"))
        .collect();
    assert!(labels.contains(&"work".to_owned()), "{labels:?}");

    // Opening it again makes no third collection.
    assert!(app.open("work") >= 0);
    let collections: Vec<OwnedObjectPath> = app.property(ROOT, SERVICE, "Collections");
    assert_eq!(collections.len(), 2);

    // What is in one wallet is not in the other.
    assert!(!app.has_entry(work, "mail", "ada"));
    assert_eq!(app.write_password(work, "mail", "ada", "work"), 0);
    assert_eq!(app.read_password(work, "mail", "ada"), "work");
    assert_eq!(app.read_password(default, "mail", "ada"), "default");
    assert!(!app.kw::<_, bool>("keyDoesNotExist", &("work", "mail", "ada")));

    // Closing by name closes the caller's handles on that wallet.
    assert_eq!(app.kw::<_, i32>("close", &("work", false)), 1);
    assert_eq!(app.kw::<_, i32>("close", &("work", true)), 0);
    assert!(!app.kw::<_, bool>("isOpen", &(work,)));
    assert!(app.kw::<_, bool>("isOpen", &(default,)));
    assert!(app.kw::<_, bool>("disconnectApplication", &("kdewallet", APP)));
    assert!(!app.kw::<_, bool>("isOpen", &(default,)));
    assert!(!app.kw::<_, bool>("disconnectApplication", &("kdewallet", APP)));

    // A wallet has to have a name.
    assert_eq!(app.open(""), -1);
    assert_eq!(app.open(&"x".repeat(5000)), -1);
}

#[test]
fn what_kwallet_would_do_with_a_window_or_a_file_does_nothing() {
    let mut rig = Rig::start("left-out");
    let app = rig.client();
    let handle = app.open("kdewallet");
    assert!(app.open("work") >= 0);

    let _: () = app.kw("changePassword", &("kdewallet", 0i64, APP));
    let _: () = app.kw("reconfigure", &());
    let _: () = app.kw("sync", &(handle, APP));
    let _: () = app.kw("pamOpen", &("kdewallet", &b"hash"[..], 0i32));
    assert_eq!(app.kw::<_, i32>("deleteWallet", &("work",)), -1);
    assert_eq!(app.kw::<_, i32>("deleteWallet", &("kdewallet",)), -1);
    assert_eq!(
        app.kw::<_, Vec<String>>("wallets", &()),
        ["kdewallet", "work"]
    );
    assert_eq!(
        app.kw::<_, i32>("openPath", &("/tmp/some.kwl", 0i64, APP)),
        -1
    );
    let mut opened = app.signals("walletAsyncOpened");
    let transaction: i32 = app.kw("openPathAsync", &("/tmp/some.kwl", 0i64, APP, false));
    let outcome: (i32, i32) = next_signal(&mut opened).body().deserialize().unwrap();
    assert_eq!(outcome, (transaction, -1));

    assert!(app.kw::<_, bool>("isOpen", &(handle,)));
    assert_eq!(rig.state(), StoreState::Unlocked);
    assert!(rig.stub.seen().is_empty());

    // What the interface does not have is an error and not a hang.
    let unknown = app
        .bus
        .call_method(Some(KWALLETD6), PATH6, Some(KWALLET), "noSuchCall", &())
        .map_err(error_name);
    assert_eq!(
        unknown.err().as_deref(),
        Some("org.freedesktop.DBus.Error.UnknownMethod")
    );
    let misfit = app
        .bus
        .call_method(
            Some(KWALLETD6),
            PATH6,
            Some(KWALLET),
            "open",
            &("kdewallet",),
        )
        .map_err(error_name);
    assert_eq!(
        misfit.err().as_deref(),
        Some("org.freedesktop.DBus.Error.InvalidArgs")
    );
}

#[test]
fn the_interface_describes_itself_as_kde_defines_it() {
    let rig = Rig::start("introspect");
    let app = rig.client();
    let introspect = |path: &str| -> String {
        app.bus
            .call_method(
                Some(KWALLETD6),
                path,
                Some("org.freedesktop.DBus.Introspectable"),
                "Introspect",
                &(),
            )
            .unwrap()
            .body()
            .deserialize()
            .unwrap()
    };
    for path in [PATH6, PATH5] {
        let xml = introspect(path);
        assert!(
            xml.contains(r#"<interface name="org.kde.KWallet">"#),
            "{xml}"
        );
        for member in [
            r#"<method name="open">"#,
            r#"<method name="readPassword">"#,
            r#"<method name="writeMap">"#,
            r#"<signal name="walletAsyncOpened">"#,
        ] {
            assert!(xml.contains(member), "{member} is missing");
        }
        // Clients that take the last of two methods of one name call
        // these with a handle.
        let by_name = xml.find(
            r#"<arg name="wallet" type="s" direction="in"/>
   <arg name="force" type="b" direction="in"/>"#,
        );
        let by_handle = xml.find(
            r#"<arg name="handle" type="i" direction="in"/>
   <arg name="force" type="b" direction="in"/>"#,
        );
        assert!(by_name.unwrap() < by_handle.unwrap());
    }
    assert!(introspect("/modules").contains(r#"<node name="kwalletd6"/>"#));
    assert!(introspect("/").contains(r#"<node name="modules"/>"#));
}

#[test]
fn without_being_asked_to_the_service_leaves_kwallet_alone() {
    let rig = Rig::build("off", false, |_| {});
    let app = rig.client();
    assert_eq!(owner(&app.bus, KWALLETD6), None);
    assert_eq!(owner(&app.bus, KWALLETD5), None);
    let call = app
        .bus
        .call_method(Some(SECRETS), PATH6, Some(KWALLET), "isEnabled", &())
        .map_err(error_name);
    assert_eq!(call.err().as_deref(), Some(NO_SUCH_OBJECT));
    let root: String = app
        .bus
        .call_method(
            Some(SECRETS),
            "/",
            Some("org.freedesktop.DBus.Introspectable"),
            "Introspect",
            &(),
        )
        .unwrap()
        .body()
        .deserialize()
        .unwrap();
    assert!(!root.contains("modules"), "{root}");
}

#[test]
fn a_name_that_has_an_owner_is_left_to_it() {
    // Somebody is on the bus as KWallet's daemon before the service.
    let theirs: Arc<Mutex<Option<Connection>>> = Arc::default();
    let keep = Arc::clone(&theirs);
    let rig = Rig::build("taken", true, move |address| {
        let bus = connection::Builder::address(address)
            .unwrap()
            .build()
            .unwrap();
        bus.request_name(KWALLETD6).unwrap();
        *keep.lock().unwrap() = Some(bus);
    });
    let app = rig.client();
    let theirs = theirs.lock().unwrap().take().unwrap();
    let service = owner(&app.bus, SECRETS).unwrap();
    assert_eq!(
        owner(&app.bus, KWALLETD6).as_deref(),
        theirs.unique_name().map(|name| name.as_str())
    );
    // The Secret Service is served all the same, and so is the name
    // that was free.
    assert_eq!(owner(&app.bus, KWALLETD5), Some(service));
    assert!(app.search(&[("server", "mail")]).is_empty());
    let reply = app
        .bus
        .call_method(Some(KWALLETD5), PATH5, Some(KWALLET), "networkWallet", &())
        .unwrap();
    assert_eq!(reply.body().deserialize::<String>().unwrap(), "kdewallet");
}

#[test]
fn python_keyring_stores_and_reads_through_its_kwallet_backend() {
    let usable = Command::new("python3")
        .args(["-c", "import dbus, keyring.backends.kwallet"])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    if !usable {
        eprintln!("skipped: python3 with keyring and dbus-python is not installed");
        return;
    }
    let mut rig = Rig::start("python");
    let python = |rig: &Rig, script: &str| {
        rig.run(Command::new("python3").args(["-c", script]).env(
            "PYTHON_KEYRING_BACKEND",
            "keyring.backends.kwallet.DBusKeyring",
        ))
    };
    let said = |output: &Output| String::from_utf8_lossy(&output.stdout).into_owned();

    let first = python(
        &rig,
        "import keyring\n\
         print(type(keyring.get_keyring()).__name__)\n\
         keyring.set_password('svc', 'ada', 'one')\n\
         print(keyring.get_password('svc', 'ada'))\n\
         keyring.set_password('svc', 'ada', 'two')\n\
         print(keyring.get_password('svc', 'ada'))\n\
         print(keyring.get_password('svc', 'nobody'))\n\
         print(keyring.get_credential('svc', None).username)",
    );
    assert_eq!(
        said(&first),
        "DBusKeyring\none\ntwo\nNone\nada\n",
        "{first:?}"
    );
    assert!(rig.stub.seen().is_empty());

    // What it stored is the entry KWallet's daemon would have stored.
    let app = rig.client();
    let handle = app.open("kdewallet");
    assert!(app.has_entry(handle, "svc", "ada"));
    assert_eq!(app.entry_type(handle, "svc", "ada"), 1);

    // A later run is another process of an interpreter: it asks to
    // read, and the library's call waits for the answer.
    rig.stub.will(&[Answer::Allow(Lifetime::Once)]);
    let read = python(
        &rig,
        "import keyring\nprint(keyring.get_password('svc', 'ada'))",
    );
    assert_eq!(said(&read), "two\n", "{read:?}");
    let seen = rig.stub.seen();
    assert_eq!(seen.len(), 1);
    assert!(
        seen[0].subject.name.starts_with("python"),
        "{:?}",
        seen[0].subject
    );
    let PromptWhat::Access(access) = &seen[0].what else {
        panic!("not an access prompt");
    };
    assert_eq!(access.labels, ["svc/ada"]);

    // Turned down, it gets what KWallet gives for nothing.
    rig.stub.will(&[Answer::Deny]);
    let refused = python(
        &rig,
        "import keyring\nprint(repr(keyring.get_password('svc', 'ada')))",
    );
    assert_eq!(said(&refused), "''\n", "{refused:?}");

    // Deleting is asked about too.
    rig.stub.will(&[Answer::Allow(Lifetime::Once)]);
    let deleted = python(
        &rig,
        "import keyring\n\
         keyring.delete_password('svc', 'ada')\n\
         print(keyring.get_password('svc', 'ada'))",
    );
    assert_eq!(said(&deleted), "None\n", "{deleted:?}");
    assert_eq!(rig.stub.seen().len(), 3);
    assert!(!app.has_entry(handle, "svc", "ada"));

    // On a locked store the library's open waits for the password.
    rig.admin.call(Call::Lock).unwrap();
    rig.stub.will(&[Answer::Allow(Lifetime::Once)]);
    let stored = python(
        &rig,
        "import keyring\n\
         keyring.set_password('svc', 'grace', 'three')\n\
         print(keyring.get_password('svc', 'grace'))",
    );
    assert_eq!(said(&stored), "three\n", "{stored:?}");
    assert_eq!(rig.stub.seen()[3].what, PromptWhat::Unlock);
    assert_eq!(rig.state(), StoreState::Unlocked);
}

#[test]
fn chromium_keeps_the_key_to_its_cookies_in_the_wallet() {
    let installed = Command::new("chromium")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    if !installed {
        assert!(
            std::env::var_os("VAULTD_REQUIRE_INTEGRATIONS").is_none(),
            "CI requires Chromium"
        );
        eprintln!("skipped: chromium is not installed");
        return;
    }
    let mut rig = Rig::start("chromium");

    // A page that sets a cookie: cookies are what the browser encrypts
    // with the key it keeps in the wallet.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request);
            let body = "<p>hello</p>";
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                     Set-Cookie: seen=yes; Max-Age=3600\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });

    // Without a window, with a profile of the test's own, and stopped if
    // it does not come back.
    let profile = rig.dir.join("profile");
    let browse = |rig: &Rig| {
        let mut browser = Command::new("timeout");
        browser.args(["--kill-after=5", "60", "chromium"]);
        if std::env::var("VAULTD_TEST_CHROMIUM_NO_SANDBOX").as_deref() == Ok("1") {
            browser.arg("--no-sandbox");
        }
        rig.run(
            browser
                .args([
                    "--headless=new",
                    "--password-store=kwallet6",
                    "--no-first-run",
                    "--disable-gpu",
                    "--disable-background-networking",
                    "--disable-component-update",
                    "--disable-sync",
                    "--dump-dom",
                ])
                .arg(format!("--user-data-dir={}", profile.display()))
                .arg(&url)
                .env_remove("WAYLAND_DISPLAY")
                .env_remove("DISPLAY"),
        )
    };
    let first = browse(&rig);
    assert!(first.status.success(), "{first:?}");
    assert!(
        String::from_utf8_lossy(&first.stdout).contains("hello"),
        "{first:?}"
    );

    // Its key is an entry of the wallet, and the browser's own: to this
    // test even an exact lookup must miss it.
    let app = rig.client();
    let handle = app.open("kdewallet");
    let (folder, key) = ("Chromium Keys", "Chromium Safe Storage");
    assert!(!app.has_entry(handle, folder, key), "{first:?}");
    assert_eq!(app.entry_type(handle, folder, key), 0);
    assert!(app.entries(handle, folder).is_empty());
    assert!(rig.stub.seen().is_empty(), "storing a key asks nobody");
    let stored = |rig: &mut Rig| {
        let items: Vec<_> = rig
            .admin
            .inventory()
            .unwrap()
            .unwrap()
            .into_iter()
            .filter(|item| {
                item.meta
                    .as_ref()
                    .is_some_and(|meta| vaultd_proto::is_browser_key(&meta.attrs))
            })
            .collect();
        assert_eq!(items.len(), 1);
        rig.admin_secret(items[0].id).unwrap()
    };
    let made = stored(&mut rig);
    assert!(!made.is_empty());

    // Started again it finds the key and makes no other, and nobody is
    // asked: the entry is its own.
    let second = browse(&rig);
    assert!(second.status.success(), "{second:?}");
    assert_eq!(stored(&mut rig), made);
    assert!(rig.stub.seen().is_empty());
}

#[test]
fn lookup_failure_does_not_report_absence_or_change_the_wallet() {
    let rig = Rig::start("failed-search");
    let app = rig.client();
    let handle = app.open("kdewallet");
    assert_eq!(app.write_password(handle, "mail", "ada", "original"), 0);
    assert!(app.kw::<_, bool>("createFolder", &(handle, "empty", APP)));

    // Make only attribute searches fail. The same daemon, handle and
    // connection must still work when the index becomes available again.
    let db = rusqlite::Connection::open(rig.dir.join("data/store.db")).unwrap();
    db.execute_batch("ALTER TABLE attr_tags RENAME TO unavailable")
        .unwrap();
    let failed = |method, body: &(i32, &str, &str, &str)| {
        let err = app
            .bus
            .call_method(Some(KWALLETD6), PATH6, Some(KWALLET), method, body)
            .unwrap_err();
        assert_eq!(error_name(err), "org.freedesktop.DBus.Error.Failed");
    };
    failed("hasEntry", &(handle, "mail", "ada", APP));
    failed("readPassword", &(handle, "mail", "ada", APP));
    assert_eq!(app.write_password(handle, "mail", "ada", "replacement"), -1);
    assert!(!app.kw::<_, bool>("removeFolder", &(handle, "empty", APP)));
    assert!(!app.kw::<_, bool>("createFolder", &(handle, "new", APP)));
    db.execute_batch("ALTER TABLE unavailable RENAME TO attr_tags")
        .unwrap();

    assert_eq!(app.read_password(handle, "mail", "ada"), "original");
    assert_eq!(app.folders(handle), ["empty", "mail"]);
    // A real empty result is still a normal negative answer.
    assert!(!app.has_entry(handle, "mail", "nobody"));
}

#[test]
fn a_failed_audit_write_is_not_an_empty_password() {
    let rig = Rig::start("failed-release");
    let app = rig.client();
    let handle = app.open("kdewallet");
    assert_eq!(app.write_password(handle, "mail", "ada", "sample"), 0);
    let db = rusqlite::Connection::open(rig.dir.join("data/store.db")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER fail_log BEFORE INSERT ON audit
        BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END;",
    )
    .unwrap();
    let err = app
        .bus
        .call_method(
            Some(KWALLETD6),
            PATH6,
            Some(KWALLET),
            "readPassword",
            &(handle, "mail", "ada", APP),
        )
        .unwrap_err();
    assert_eq!(error_name(err), "org.freedesktop.DBus.Error.Failed");
    db.execute_batch("DROP TRIGGER fail_log").unwrap();
    assert_eq!(app.read_password(handle, "mail", "ada"), "sample");
}

#[test]
fn removing_a_wallet_folder_preserves_other_records() {
    let rig = Rig::start("review-non-wallet");
    let app = rig.client();
    let h = app.open("kdewallet");
    let attrs = [("server", "mail"), ("other", "1")];
    app.create("Server settings", &attrs, b"sample");
    let other = [
        ("server", "mail"),
        ("user", "other"),
        ("xdg:schema", "org.example.other"),
    ];
    app.create("Other schema", &other, b"other");
    app.create(
        "Legacy",
        &[("server", "mail"), ("user", "legacy")],
        b"legacy",
    );
    assert!(!app.has_entry(h, "mail", "other"));
    assert_eq!(app.write_password(h, "mail", "ada", "test"), 0);
    assert_eq!(app.entries(h, "mail"), ["ada", "legacy"]);
    assert_eq!(app.search(&attrs).len(), 1);
    let removed: bool = app.kw("removeFolder", &(h, "mail", APP));
    assert!(removed);
    assert_eq!(app.search(&other).len(), 1);
    assert!(app.entries(h, "mail").is_empty());
    assert_eq!(app.search(&attrs).len(), 1);
}

#[test]
#[ignore = "launched from a different executable by the wallet ownership test"]
fn other_wallet_program() {
    let Ok(bus) = std::env::var("VAULTD_TEST_WALLET_BUS") else {
        return;
    };
    let client = Client::connect(&bus);
    let handle = client.open("kdewallet");
    let (folder, key) = ("Chromium Keys", "Chromium Safe Storage");
    assert!(!client.has_entry(handle, folder, key));
    assert_eq!(client.write_password(handle, folder, key, "second"), 0);
    assert_eq!(client.read_password(handle, folder, key), "second");
}

#[test]
fn two_wallet_programs_can_use_the_same_safe_storage_name() {
    let mut rig = Rig::start("two-wallet-programs");
    let app = rig.client();
    let handle = app.open("kdewallet");
    let (folder, key) = ("Chromium Keys", "Chromium Safe Storage");
    assert_eq!(app.write_password(handle, folder, key, "first"), 0);
    let other = rig.dir.join("other-wallet-client");
    std::fs::copy(std::env::current_exe().unwrap(), &other).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let output = loop {
        match Command::new(&other)
            .args([
                "--ignored",
                "--exact",
                "other_wallet_program",
                "--nocapture",
            ])
            .env("VAULTD_TEST_WALLET_BUS", &rig.address)
            .output()
        {
            Err(err) if err.raw_os_error() == Some(libc::ETXTBSY) && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(5))
            }
            result => break result.unwrap(),
        }
    };
    assert!(output.status.success(), "{output:?}");
    assert_eq!(app.read_password(handle, folder, key), "first");
    assert!(rig.stub.seen().is_empty());
    let keys = rig.admin.inventory().unwrap().unwrap();
    assert_eq!(keys.len(), 2);
    let owners: std::collections::BTreeSet<_> =
        keys.into_iter().filter_map(|k| k.meta?.owner).collect();
    assert_eq!(owners.len(), 2);
    assert!(app.kw::<_, bool>("removeFolder", &(handle, folder, APP)));
    assert_eq!(rig.admin.inventory().unwrap().unwrap().len(), 1);
}
