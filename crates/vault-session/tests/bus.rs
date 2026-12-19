//! The Secret Service as clients meet it: a private message bus, the core
//! served in-process with a prompter that follows a script, and this
//! service on a thread. The test binary is one client; a second program is
//! the `secret` example copied under other names.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use vault_session::logind::Watch;
use vault_session::{Options, dh};
use vaultd::consent::{Launch, Prompter, Running, Settings};
use vaultd::core::{Config, Core};
use vaultd::crypto::KdfParams;
use vaultd::server;
use vaultd_proto::prompt::{PromptAnswer, PromptRequest, PromptVerdict, PromptWhat};
use vaultd_proto::{
    AuditTail, ById, Call, Class, CollectionRef, CreateItem, Credential, Id, Init, Lifetime, Reply,
    Secret, StoreState, Unlock, frame,
};
use zbus::blocking::{Connection, MessageIterator, connection};
use zbus::message::Message;
use zbus::zvariant::{DynamicType, Fd, ObjectPath, OwnedObjectPath, OwnedValue, Value};
use zbus::{MatchRule, message};

const NAME: &str = "org.freedesktop.secrets";
const ROOT: &str = "/org/freedesktop/secrets";
const DEFAULT: &str = "/org/freedesktop/secrets/aliases/default";
const SERVICE: &str = "org.freedesktop.Secret.Service";
const COLLECTION: &str = "org.freedesktop.Secret.Collection";
const ITEM: &str = "org.freedesktop.Secret.Item";
const PROMPT: &str = "org.freedesktop.Secret.Prompt";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const PORTAL_NAME: &str = "org.freedesktop.impl.portal.desktop.vaultd";
const PORTAL: &str = "/org/freedesktop/portal/desktop";
const PORTAL_SECRET: &str = "org.freedesktop.impl.portal.Secret";
const PORTAL_REQUEST: &str = "org.freedesktop.impl.portal.Request";

const IS_LOCKED: &str = "org.freedesktop.Secret.Error.IsLocked";
const NO_SESSION: &str = "org.freedesktop.Secret.Error.NoSession";
const NO_SUCH_OBJECT: &str = "org.freedesktop.Secret.Error.NoSuchObject";

const SOON: Duration = Duration::from_secs(10);

type Wire = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

#[derive(Clone, Copy)]
enum Answer {
    Allow(Lifetime),
    Deny,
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
        self.answers.lock().unwrap().extend(answers.iter().copied());
    }

    fn await_prompts(&self, count: usize) {
        let deadline = Instant::now() + SOON;
        while self.seen.lock().unwrap().len() < count {
            assert!(Instant::now() < deadline, "prompt {count} never came up");
            thread::sleep(Duration::from_millis(5));
        }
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

/// Starts a program that may have been copied into place a moment ago.
/// While the copy was being written, a test on another thread may have
/// started a child of its own, and until that child runs its program it
/// holds the copy open for writing: the kernel then refuses to run it.
fn started(program: &mut Command) -> Child {
    let deadline = Instant::now() + SOON;
    loop {
        match program.spawn() {
            Ok(child) => return child,
            Err(err) if err.kind() == ErrorKind::ExecutableFileBusy => {
                assert!(Instant::now() < deadline, "{program:?}: {err}");
                thread::sleep(Duration::from_millis(2));
            }
            Err(err) => panic!("{program:?}: {err}"),
        }
    }
}

/// Which front end a rig runs.
enum Front {
    /// The service on a thread of the test.
    Here,
    /// The same, taking logind's word from the rig's own bus.
    HereWatchingLogind,
    /// None: the test starts the real program.
    Absent,
    /// On a thread of the test, with a core that starts no prompt and
    /// has this program started for it.
    HereStartingPrompts(PathBuf),
}

struct Rig {
    dir: PathBuf,
    bus: Child,
    address: String,
    socket: PathBuf,
    stub: Stub,
    /// A direct connection that has presented the password.
    admin: vaultd_proto::Client,
}

impl Rig {
    /// A store with password "pw", unlocked, and the service on a bus of
    /// its own.
    fn start(name: &str) -> Rig {
        Rig::build(name, Front::Here, |_| {})
    }

    /// The same with a choice of front end. `prepare` is given the bus's
    /// address before any front end starts.
    fn build(name: &str, front: Front, prepare: impl FnOnce(&str)) -> Rig {
        Rig::cooling(name, front, Duration::ZERO, prepare)
    }

    /// The same, with the core waiting `cooldown` after a refusal before
    /// it asks for the same thing again.
    fn cooling(name: &str, front: Front, cooldown: Duration, prepare: impl FnOnce(&str)) -> Rig {
        let dir = std::env::temp_dir().join(format!("vault-session-{name}-{}", Id::random()));
        std::fs::create_dir_all(&dir).unwrap();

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

        let stub = Stub::default();
        let prompter = match &front {
            Front::HereStartingPrompts(program) => Prompter::Attached {
                program: program.clone(),
                wait: Duration::from_secs(10),
            },
            _ => Prompter::Custom(Arc::new(stub.clone())),
        };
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
                    prompter,
                    cooldown,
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
        let prompt = match &front {
            Front::HereStartingPrompts(program) => Some(program.clone()),
            _ => None,
        };
        let watch = match front {
            Front::Here | Front::HereStartingPrompts(_) => Some(None),
            Front::HereWatchingLogind => Some(Some(Watch {
                address: Some(address.clone()),
                sleep: true,
                logout: true,
            })),
            Front::Absent => None,
        };
        if let Some(watch) = watch {
            let options = Options {
                socket: socket.clone(),
                bus: Some(address.clone()),
                replace: false,
                watch,
                prompt,
                kwallet: false,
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
        }

        Rig {
            dir,
            bus,
            address,
            socket,
            stub,
            admin,
        }
    }

    fn app(&self) -> App {
        App::connect(&self.address)
    }

    fn state(&mut self) -> StoreState {
        match self.admin.call(Call::Status).unwrap() {
            Reply::Status(status) => status.state,
            other => panic!("unexpected reply: {other:?}"),
        }
    }

    /// Waits for the store to be locked, which happens a moment after
    /// whatever caused it.
    /// The audit log, oldest first.
    fn audit(&mut self) -> Vec<vaultd_proto::AuditRecord> {
        let Reply::Audit(entries) = self
            .admin
            .call(Call::AuditTail(AuditTail { count: 1000 }))
            .unwrap()
        else {
            panic!("not an audit log");
        };
        entries.into_iter().map(|entry| entry.record).collect()
    }

    /// The detail of the last time the store was locked.
    fn last_lock(&mut self) -> String {
        self.audit()
            .into_iter()
            .rev()
            .find(|record| record.event == "Lock")
            .expect("no lock in the audit log")
            .detail
            .unwrap_or_default()
    }

    fn await_locked(&mut self) {
        let deadline = Instant::now() + SOON;
        while self.state() != StoreState::Locked {
            assert!(Instant::now() < deadline, "the store stayed open");
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn open(&mut self) {
        self.admin
            .call(Call::Unlock(Unlock {
                credential: Credential::Password(Secret::from("pw")),
            }))
            .unwrap();
    }

    /// An item nobody holds a grant for, the test binary included.
    fn orphan(&mut self, label: &str, secret: &str) -> String {
        // Opens the store if a test locked it, and counts as the password
        // the administrative calls below ask for.
        self.admin
            .call(Call::Unlock(Unlock {
                credential: Credential::Password(Secret::from("pw")),
            }))
            .unwrap();
        let reply = self
            .admin
            .call(Call::CreateItem(CreateItem {
                collection: CollectionRef::Alias("default".into()),
                label: label.into(),
                attrs: BTreeMap::from([("name".to_owned(), label.to_owned())]),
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
        format!("{ROOT}/collection/{}/{}", item.collection, item.id)
    }

    fn admin_secret(&mut self, item: &str) -> String {
        let id: Id = item.rsplit('/').next().unwrap().parse().unwrap();
        match self.admin.call(Call::GetSecret(ById { id })).unwrap() {
            Reply::Secret(reply) => String::from_utf8(reply.secret.expose().to_vec()).unwrap(),
            other => panic!("unexpected reply: {other:?}"),
        }
    }

    /// A copy of the example client under another name: to the core, a
    /// different program.
    fn program(&self, name: &str) -> PathBuf {
        // Examples are in a directory above this test binary; how many
        // levels above has changed between versions of cargo.
        let exe = std::env::current_exe().unwrap();
        let built = exe
            .ancestors()
            .skip(1)
            .take(6)
            .map(|dir| dir.join("examples/secret"))
            .find(|path| path.exists())
            .expect("the `secret` example is missing; `cargo test -p vault-session` builds it");
        let copy = self.dir.join(name);
        std::fs::copy(&built, &copy).unwrap();
        copy
    }

    /// Runs a client program on this rig's bus, feeding it `stdin`.
    fn run(&self, program: &mut Command, stdin: &str) -> Output {
        let mut child = started(
            program
                .env("DBUS_SESSION_BUS_ADDRESS", &self.address)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
        );
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = self.bus.kill();
        let _ = self.bus.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct App {
    bus: Connection,
    session: OwnedObjectPath,
}

fn error_name(err: zbus::Error) -> String {
    match err {
        zbus::Error::MethodError(name, _, _) => name.to_string(),
        other => panic!("not an error reply: {other}"),
    }
}

fn strings(paths: Vec<OwnedObjectPath>) -> Vec<String> {
    paths.into_iter().map(|path| path.to_string()).collect()
}

fn dict(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

/// The next signal an iterator yields, without waiting forever.
fn next_signal(signals: MessageIterator) -> Message {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut signals = signals;
        let _ = tx.send(signals.next());
    });
    rx.recv_timeout(SOON)
        .expect("the signal never came")
        .expect("the bus went away")
        .unwrap()
}

impl App {
    fn connect(address: &str) -> App {
        let bus = connection::Builder::address(address)
            .unwrap()
            .build()
            .unwrap();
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
        App { bus, session }
    }

    fn call<B>(
        &self,
        path: &str,
        interface: &str,
        method: &str,
        body: &B,
    ) -> Result<Message, String>
    where
        B: serde::Serialize + DynamicType,
    {
        self.bus
            .call_method(Some(NAME), path, Some(interface), method, body)
            .map_err(error_name)
    }

    fn signals(&self, interface: &str, member: &str) -> MessageIterator {
        let rule = MatchRule::builder()
            .msg_type(message::Type::Signal)
            .interface(interface)
            .unwrap()
            .member(member)
            .unwrap()
            .build();
        MessageIterator::for_match_rule(rule, &self.bus, Some(64)).unwrap()
    }

    fn search(&self, attrs: &[(&str, &str)]) -> (Vec<String>, Vec<String>) {
        let reply = self
            .call(ROOT, SERVICE, "SearchItems", &(dict(attrs),))
            .unwrap();
        let (unlocked, locked): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) =
            reply.body().deserialize().unwrap();
        (strings(unlocked), strings(locked))
    }

    fn wire(&self, secret: &str) -> Wire {
        (
            self.session.clone(),
            Vec::new(),
            secret.as_bytes().to_vec(),
            "text/plain".into(),
        )
    }

    fn create(
        &self,
        collection: &str,
        label: &str,
        attrs: &[(&str, &str)],
        secret: &str,
        replace: bool,
    ) -> Result<String, String> {
        let properties = HashMap::from([
            ("org.freedesktop.Secret.Item.Label", Value::from(label)),
            (
                "org.freedesktop.Secret.Item.Attributes",
                Value::from(dict(attrs)),
            ),
        ]);
        let reply = self.call(
            collection,
            COLLECTION,
            "CreateItem",
            &(properties, self.wire(secret), replace),
        )?;
        let (item, prompt): (OwnedObjectPath, OwnedObjectPath) =
            reply.body().deserialize().unwrap();
        assert_eq!(prompt.as_str(), "/");
        Ok(item.to_string())
    }

    fn secret(&self, item: &str) -> Result<String, String> {
        let reply = self.call(item, ITEM, "GetSecret", &(self.session.clone(),))?;
        let ((session, parameters, value, content_type),): (Wire,) =
            reply.body().deserialize().unwrap();
        assert_eq!(session, self.session);
        assert!(parameters.is_empty());
        assert_eq!(content_type, "text/plain");
        Ok(String::from_utf8(value).unwrap())
    }

    fn unlock(&self, objects: &[&str]) -> (Vec<String>, String) {
        let objects: Vec<OwnedObjectPath> = objects
            .iter()
            .map(|path| OwnedObjectPath::try_from(*path).unwrap())
            .collect();
        let reply = self.call(ROOT, SERVICE, "Unlock", &(objects,)).unwrap();
        let (unlocked, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) =
            reply.body().deserialize().unwrap();
        (strings(unlocked), prompt.to_string())
    }

    /// Starts a prompt and waits for it to complete.
    fn prompt(&self, path: &str) -> (bool, OwnedValue) {
        assert_ne!(path, "/", "there is no prompt to start");
        let completed = self.signals(PROMPT, "Completed");
        self.call(path, PROMPT, "Prompt", &("",)).unwrap();
        let signal = next_signal(completed);
        assert_eq!(signal.header().path().unwrap().as_str(), path);
        signal.body().deserialize().unwrap()
    }

    fn get<T>(&self, path: &str, interface: &str, name: &str) -> Result<T, String>
    where
        T: TryFrom<OwnedValue>,
        T::Error: std::fmt::Debug,
    {
        let reply = self.call(path, PROPERTIES, "Get", &(interface, name))?;
        let value: OwnedValue = reply.body().deserialize().unwrap();
        Ok(T::try_from(value).unwrap())
    }

    fn locked(&self, path: &str, interface: &str) -> bool {
        self.get(path, interface, "Locked").unwrap()
    }
}

/// The name a prompt shows for the service that passed a request on: its
/// program's path. Here the service runs inside the test binary.
fn relay() -> String {
    std::env::current_exe().unwrap().display().to_string()
}

/// Where the portal would put request number `n`.
fn request(n: u32) -> String {
    format!("{PORTAL}/request/1_7/r{n}")
}

/// Asks for a sandboxed program's key the way the desktop portal does:
/// the outcome and whatever was written to the pipe.
fn retrieve(bus: &Connection, app: &str, handle: &str) -> Result<(u32, Vec<u8>), String> {
    let (mut reader, writer) = std::io::pipe().unwrap();
    let reply = bus
        .call_method(
            Some(PORTAL_NAME),
            PORTAL,
            Some(PORTAL_SECRET),
            "RetrieveSecret",
            &(
                ObjectPath::try_from(handle).unwrap(),
                app,
                Fd::from(writer.as_fd()),
                HashMap::<&str, Value<'_>>::new(),
            ),
        )
        .map_err(error_name)?;
    drop(writer);
    let (response, results): (u32, HashMap<String, OwnedValue>) =
        reply.body().deserialize().unwrap();
    assert!(results.is_empty());
    let mut key = Vec::new();
    reader.read_to_end(&mut key).unwrap();
    Ok((response, key))
}

/// The same from a thread, for a call that has to wait for the user.
/// Returns once the service has the request waiting.
fn retrieving(
    bus: &Connection,
    app: &'static str,
    handle: String,
) -> thread::JoinHandle<(u32, Vec<u8>)> {
    let call = {
        let (bus, handle) = (bus.clone(), handle.clone());
        thread::spawn(move || retrieve(&bus, app, &handle).unwrap())
    };
    // A request is an object for as long as it waits.
    let deadline = Instant::now() + SOON;
    while bus
        .call_method(
            Some(PORTAL_NAME),
            handle.as_str(),
            Some("org.freedesktop.DBus.Introspectable"),
            "Introspect",
            &(),
        )
        .is_err()
    {
        assert!(Instant::now() < deadline, "{handle} never started waiting");
        thread::sleep(Duration::from_millis(5));
    }
    call
}

fn unlocked_paths(result: OwnedValue) -> Vec<String> {
    strings(Vec::<OwnedObjectPath>::try_from(result).unwrap())
}

#[test]
fn what_a_program_stores_reads_back_without_asking() {
    let rig = Rig::start("own");
    let app = rig.app();

    let default: OwnedObjectPath = app
        .call(ROOT, SERVICE, "ReadAlias", &("default",))
        .unwrap()
        .body()
        .deserialize()
        .unwrap();
    let collections: Vec<OwnedObjectPath> = app.get(ROOT, SERVICE, "Collections").unwrap();
    assert_eq!(collections, vec![default.clone()]);
    assert!(!app.locked(default.as_str(), COLLECTION));
    assert_eq!(
        app.get::<String>(default.as_str(), COLLECTION, "Label")
            .unwrap(),
        "Default"
    );

    let attrs = [
        ("service", "mail"),
        ("user", "ada"),
        ("xdg:schema", "org.example.Mail"),
    ];
    let item = app
        .create(DEFAULT, "Mail", &attrs, "hunter2", true)
        .unwrap();
    assert!(item.starts_with(default.as_str()), "{item}");

    assert_eq!(
        app.search(&[("service", "mail")]),
        (vec![item.clone()], vec![])
    );
    assert_eq!(app.search(&[("service", "other")]), (vec![], vec![]));
    assert_eq!(app.secret(&item).unwrap(), "hunter2");
    assert!(!app.locked(&item, ITEM));
    assert_eq!(app.get::<String>(&item, ITEM, "Label").unwrap(), "Mail");
    assert_eq!(
        app.get::<HashMap<String, String>>(&item, ITEM, "Attributes")
            .unwrap(),
        dict(&attrs)
    );
    assert_eq!(
        app.get::<String>(&item, ITEM, "Type").unwrap(),
        "org.example.Mail"
    );
    assert!(app.get::<u64>(&item, ITEM, "Created").unwrap() > 1_700_000_000);
    let items: Vec<OwnedObjectPath> = app.get(default.as_str(), COLLECTION, "Items").unwrap();
    assert_eq!(strings(items), vec![item.clone()]);

    // Storing again with the same attributes replaces; without `replace`
    // it adds.
    let again = app
        .create(DEFAULT, "Mail", &attrs, "hunter3", true)
        .unwrap();
    assert_eq!(again, item);
    assert_eq!(app.secret(&item).unwrap(), "hunter3");
    let second = app.create(DEFAULT, "Mail", &attrs, "other", false).unwrap();
    assert_ne!(second, item);
    assert_eq!(app.search(&[("user", "ada")]).0.len(), 2);

    // The same item under the paths other services use for the default
    // collection.
    let id = item.rsplit('/').next().unwrap();
    for collection in [DEFAULT, "/org/freedesktop/secrets/collection/login"] {
        assert_eq!(
            app.secret(&format!("{collection}/{id}")).unwrap(),
            "hunter3"
        );
        let reply = app
            .call(
                collection,
                COLLECTION,
                "SearchItems",
                &(dict(&[("user", "ada")]),),
            )
            .unwrap();
        let found: Vec<OwnedObjectPath> = reply.body().deserialize().unwrap();
        assert_eq!(found.len(), 2);
    }

    // Changing and deleting what is one's own needs nobody's leave.
    app.call(&item, ITEM, "SetSecret", &(app.wire("hunter4"),))
        .unwrap();
    assert_eq!(app.secret(&item).unwrap(), "hunter4");
    app.call(
        &item,
        PROPERTIES,
        "Set",
        &(ITEM, "Label", Value::from("Mail account")),
    )
    .unwrap();
    assert_eq!(
        app.get::<String>(&item, ITEM, "Label").unwrap(),
        "Mail account"
    );
    let prompt: OwnedObjectPath = app
        .call(&item, ITEM, "Delete", &())
        .unwrap()
        .body()
        .deserialize()
        .unwrap();
    assert_eq!(prompt.as_str(), "/");
    assert_eq!(app.secret(&item), Err(NO_SUCH_OBJECT.into()));
    assert!(rig.stub.seen().is_empty(), "nothing here should have asked");
}

#[test]
fn only_the_owner_can_inspect_a_session_or_prompt() {
    let mut rig = Rig::start("object-owner");
    let app = rig.app();
    let other = rig.app();
    rig.admin.call(Call::Lock).unwrap();
    let (_, prompt) = app.unlock(&[DEFAULT]);
    assert_ne!(prompt, "/");
    let inspect = |who: &App, path: &str| {
        who.call(
            path,
            "org.freedesktop.DBus.Introspectable",
            "Introspect",
            &(),
        )
    };
    for path in [app.session.as_str(), prompt.as_str()] {
        let (folder, name) = path.rsplit_once('/').unwrap();
        let children =
            |who: &App| -> String { inspect(who, folder).unwrap().body().deserialize().unwrap() };
        let node = format!(r#"<node name="{name}"/>"#);
        assert!(children(&app).contains(&node));
        assert!(!children(&other).contains(&node));
        inspect(&app, path).unwrap();
        assert_eq!(inspect(&other, path).unwrap_err(), NO_SUCH_OBJECT);
    }
    app.call(&prompt, "org.freedesktop.Secret.Prompt", "Dismiss", &())
        .unwrap();
    app.call(
        app.session.as_str(),
        "org.freedesktop.Secret.Session",
        "Close",
        &(),
    )
    .unwrap();
    for path in [app.session.as_str(), prompt.as_str()] {
        assert_eq!(inspect(&app, path).unwrap_err(), NO_SUCH_OBJECT);
    }
}

#[test]
fn an_encrypted_session_carries_secrets_both_ways() {
    let rig = Rig::start("dh");
    let app = rig.app();

    let ours = dh::Keypair::generate();
    let reply = app
        .call(
            ROOT,
            SERVICE,
            "OpenSession",
            &(
                "dh-ietf1024-sha256-aes128-cbc-pkcs7",
                Value::from(ours.public().to_vec()),
            ),
        )
        .unwrap();
    let (theirs, session): (OwnedValue, OwnedObjectPath) = reply.body().deserialize().unwrap();
    let key = ours.agree(&Vec::<u8>::try_from(theirs).unwrap()).unwrap();

    let (iv, sealed) = key.seal(b"over the wire");
    let properties = HashMap::from([(
        "org.freedesktop.Secret.Item.Attributes",
        Value::from(dict(&[("k", "v")])),
    )]);
    let wire: Wire = (session.clone(), iv, sealed.clone(), "text/plain".into());
    let reply = app
        .call(
            DEFAULT,
            COLLECTION,
            "CreateItem",
            &(properties, wire, false),
        )
        .unwrap();
    let (item, _): (OwnedObjectPath, OwnedObjectPath) = reply.body().deserialize().unwrap();

    let reply = app
        .call(item.as_str(), ITEM, "GetSecret", &(session.clone(),))
        .unwrap();
    let ((_, iv, value, _),): (Wire,) = reply.body().deserialize().unwrap();
    assert_ne!(value, sealed, "each secret gets its own IV");
    assert_eq!(&**key.open(&iv, &value).unwrap(), b"over the wire");
    // The plain session of the same client reads the same secret.
    assert_eq!(app.secret(item.as_str()).unwrap(), "over the wire");

    let reply = app
        .call(
            ROOT,
            SERVICE,
            "GetSecrets",
            &(vec![item.clone()], session.clone()),
        )
        .unwrap();
    let secrets: HashMap<OwnedObjectPath, Wire> = reply.body().deserialize().unwrap();
    let (_, iv, value, _) = &secrets[&item];
    assert_eq!(&**key.open(iv, value).unwrap(), b"over the wire");

    // What does not decrypt is refused, not stored. The cipher of this
    // protocol checks nothing but its padding, and a whole block of noise
    // has valid padding once in a few hundred keys, so this sends what no
    // key can make valid: less than a block.
    let garbage: Wire = (
        session.clone(),
        vec![0; 16],
        vec![1; 15],
        "text/plain".into(),
    );
    assert_eq!(
        app.call(item.as_str(), ITEM, "SetSecret", &(garbage,))
            .unwrap_err(),
        "org.freedesktop.DBus.Error.InvalidArgs"
    );

    // Sessions are their owner's, and gone once closed.
    let other = rig.app();
    assert_eq!(
        other
            .call(item.as_str(), ITEM, "GetSecret", &(session.clone(),))
            .unwrap_err(),
        NO_SESSION
    );
    app.call(
        session.as_str(),
        "org.freedesktop.Secret.Session",
        "Close",
        &(),
    )
    .unwrap();
    assert_eq!(
        app.call(item.as_str(), ITEM, "GetSecret", &(session.clone(),))
            .unwrap_err(),
        NO_SESSION
    );

    for (algorithm, input) in [
        ("rot13", Value::from("")),
        ("dh-ietf1024-sha256-aes128-cbc-pkcs7", Value::from("text")),
        (
            "dh-ietf1024-sha256-aes128-cbc-pkcs7",
            Value::from(vec![1u8]),
        ),
    ] {
        let err = app
            .call(ROOT, SERVICE, "OpenSession", &(algorithm, input))
            .unwrap_err();
        assert!(err.starts_with("org.freedesktop.DBus.Error."), "{err}");
    }
}

/// An error reply's name and message.
fn failure(err: zbus::Error) -> (String, String) {
    match err {
        zbus::Error::MethodError(name, message, _) => {
            (name.to_string(), message.unwrap_or_default())
        }
        other => panic!("not an error reply: {other}"),
    }
}

#[test]
fn a_refused_request_fails_with_the_reason() {
    let mut rig = Rig::cooling("refused", Front::Here, Duration::from_secs(300), |_| {});
    let item = rig.orphan("Bank", "0000");
    let app = rig.app();
    let read = |app: &App| {
        app.bus
            .call_method(
                Some(NAME),
                item.as_str(),
                Some(ITEM),
                "GetSecret",
                &(app.session.clone(),),
            )
            .map(drop)
            .map_err(failure)
    };

    // The store is open: the error has the name clients unlock for, and
    // does not say that anything is locked.
    assert_eq!(
        read(&app),
        Err((
            IS_LOCKED.to_owned(),
            "consent required to read this item. Call Unlock to ask for it.".to_owned()
        ))
    );

    // Turned down once, the core does not ask again for a while. The
    // client hears why from its Prompt call, not a prompt dismissed in
    // silence.
    rig.stub.will(&[Answer::Deny]);
    let (_, prompt) = app.unlock(&[&item]);
    assert!(app.prompt(&prompt).0);
    let (_, prompt) = app.unlock(&[&item]);
    let (name, message) = failure(
        app.bus
            .call_method(Some(NAME), prompt.as_str(), Some(PROMPT), "Prompt", &("",))
            .unwrap_err(),
    );
    assert_eq!(name, "org.freedesktop.DBus.Error.LimitsExceeded");
    assert!(
        message.starts_with("the last request was declined. Try again in "),
        "{message}"
    );
    assert_eq!(
        app.call(&prompt, PROMPT, "Prompt", &("",)).unwrap_err(),
        NO_SUCH_OBJECT
    );
    assert_eq!(rig.stub.seen().len(), 1);

    // A locked store is called locked.
    rig.admin.call(Call::Lock).unwrap();
    assert_eq!(
        read(&app),
        Err((
            IS_LOCKED.to_owned(),
            "the store is locked. Call Unlock to unlock it.".to_owned()
        ))
    );
}

#[test]
fn clients_say_why_a_request_was_refused() {
    let mut rig = Rig::cooling(
        "refused-clients",
        Front::Here,
        Duration::from_secs(300),
        |_| {},
    );
    rig.orphan("Bank", "0000");
    // One prompt for each client that is installed and ran.
    let mut asked = 0;

    if installed("secret-tool") {
        let lookup = || {
            rig.run(
                Command::new("secret-tool").args(["lookup", "name", "Bank"]),
                "",
            )
        };
        rig.stub.will(&[Answer::Deny]);
        let declined = lookup();
        assert!(!declined.status.success(), "{declined:?}");
        let refused = lookup();
        assert!(!refused.status.success(), "{refused:?}");
        let said = String::from_utf8_lossy(&refused.stderr);
        assert!(
            said.starts_with("secret-tool: the last request was declined. Try again in "),
            "{said}"
        );
        asked += 1;
    } else {
        eprintln!("skipped: secret-tool is not installed");
    }

    let usable = Command::new("python3")
        .args(["-c", "import secretstorage"])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    if usable {
        let script = "import secretstorage\n\
                      bus = secretstorage.dbus_init()\n\
                      item = next(secretstorage.search_items(bus, {'name': 'Bank'}))\n\
                      print(item.unlock())";
        rig.stub.will(&[Answer::Deny]);
        let declined = rig.run(Command::new("python3").args(["-c", script]), "");
        assert_eq!(
            String::from_utf8_lossy(&declined.stdout),
            "True\n",
            "{declined:?}"
        );
        let refused = rig.run(Command::new("python3").args(["-c", script]), "");
        assert!(!refused.status.success(), "{refused:?}");
        let said = String::from_utf8_lossy(&refused.stderr);
        assert!(said.contains("the last request was declined."), "{said}");
        asked += 1;
    } else {
        eprintln!("skipped: python3 with secretstorage is not installed");
    }
    assert_eq!(rig.stub.seen().len(), asked);
}

#[test]
fn another_programs_item_is_locked_until_the_user_agrees() {
    let mut rig = Rig::start("locked-item");
    let item = rig.orphan("Bank", "0000");
    let app = rig.app();

    // Found, never hidden, and locked for this caller.
    assert_eq!(
        app.search(&[("name", "Bank")]),
        (vec![], vec![item.clone()])
    );
    assert!(app.locked(&item, ITEM));
    // In a private collection its label and attributes stay out of sight.
    assert_eq!(app.get::<String>(&item, ITEM, "Label").unwrap(), "");
    assert!(
        app.get::<HashMap<String, String>>(&item, ITEM, "Attributes")
            .unwrap()
            .is_empty()
    );
    let reply = app
        .call(
            ROOT,
            SERVICE,
            "GetSecrets",
            &(
                vec![OwnedObjectPath::try_from(item.as_str()).unwrap()],
                app.session.clone(),
            ),
        )
        .unwrap();
    let secrets: HashMap<OwnedObjectPath, Wire> = reply.body().deserialize().unwrap();
    assert!(secrets.is_empty());

    rig.stub.will(&[Answer::Allow(Lifetime::Session)]);
    let (unlocked, prompt) = app.unlock(&[&item]);
    assert!(unlocked.is_empty());
    let everything = MatchRule::builder().msg_type(message::Type::Signal).build();
    let mut heard = MessageIterator::for_match_rule(everything, &app.bus, Some(64)).unwrap();
    let (dismissed, result) = app.prompt(&prompt);
    assert!(!dismissed);
    assert_eq!(unlocked_paths(result), vec![item.clone()]);

    // The outcome is the first thing the client hears. go-keyring takes
    // whatever signal comes first for the prompt's result.
    let first = heard.next().unwrap().unwrap();
    assert_eq!(first.header().member().unwrap().as_str(), "Completed");
    // Then the client is told the item changed for it, and can read it.
    let change = next_signal(heard);
    assert_eq!(
        change.header().member().unwrap().as_str(),
        "PropertiesChanged"
    );
    assert_eq!(change.header().path().unwrap().as_str(), item);
    let (interface, changed, _): (String, HashMap<String, OwnedValue>, Vec<String>) =
        change.body().deserialize().unwrap();
    assert_eq!(interface, ITEM);
    assert!(!bool::try_from(changed["Locked"].try_clone().unwrap()).unwrap());
    assert_eq!(app.secret(&item).unwrap(), "0000");
    assert_eq!(
        app.search(&[("name", "Bank")]),
        (vec![item.clone()], vec![])
    );
    assert_eq!(app.get::<String>(&item, ITEM, "Label").unwrap(), "Bank");
    // Asking again needs no prompt.
    assert_eq!(app.unlock(&[&item]), (vec![item.clone()], "/".into()));

    // The prompt was about this program, asked through the service.
    let seen = rig.stub.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].relayer, Some(relay()));
    assert_eq!(seen[0].subject.pid, std::process::id());
    let PromptWhat::Access(access) = &seen[0].what else {
        panic!("not an access prompt");
    };
    assert_eq!(access.labels, ["Bank"]);
    assert!(access.ops.read && !access.ops.write && !access.ops.delete);

    // A second client is another connection of the same program, so the
    // grant covers it; the prompt object was the first client's alone.
    let other = rig.app();
    assert_eq!(other.secret(&item).unwrap(), "0000");
    assert_eq!(
        other.call(&prompt, PROMPT, "Prompt", &("",)).unwrap_err(),
        NO_SUCH_OBJECT
    );
}

#[test]
fn saying_no_completes_the_prompt_as_dismissed() {
    let mut rig = Rig::start("deny");
    let item = rig.orphan("Bank", "0000");
    let app = rig.app();

    rig.stub.will(&[Answer::Deny]);
    let (_, prompt) = app.unlock(&[&item]);
    let (dismissed, result) = app.prompt(&prompt);
    assert!(dismissed);
    assert!(unlocked_paths(result).is_empty());
    assert!(app.locked(&item, ITEM));

    // A client can also call its own prompt off, before or after starting
    // it.
    let (_, prompt) = app.unlock(&[&item]);
    let completed = app.signals(PROMPT, "Completed");
    app.call(&prompt, PROMPT, "Dismiss", &()).unwrap();
    let (dismissed, _): (bool, OwnedValue) = next_signal(completed).body().deserialize().unwrap();
    assert!(dismissed);
    assert_eq!(rig.stub.seen().len(), 1, "an unstarted prompt asks nobody");

    let (_, prompt) = app.unlock(&[&item]);
    let completed = app.signals(PROMPT, "Completed");
    app.call(&prompt, PROMPT, "Prompt", &("",)).unwrap();
    rig.stub.await_prompts(2);
    app.call(&prompt, PROMPT, "Dismiss", &()).unwrap();
    let (dismissed, _): (bool, OwnedValue) = next_signal(completed).body().deserialize().unwrap();
    assert!(dismissed);
    assert_eq!(
        app.call(&prompt, PROMPT, "Prompt", &("",)).unwrap_err(),
        NO_SUCH_OBJECT
    );
    assert!(app.locked(&item, ITEM));
}

#[test]
fn a_locked_store_opens_through_a_prompt() {
    let mut rig = Rig::start("locked-store");
    let app = rig.app();
    let own = app
        .create(DEFAULT, "Own", &[("name", "Own")], "mine", false)
        .unwrap();
    let default: OwnedObjectPath = app
        .call(ROOT, SERVICE, "ReadAlias", &("default",))
        .unwrap()
        .body()
        .deserialize()
        .unwrap();
    let default = default.to_string();

    let changes = app.signals(PROPERTIES, "PropertiesChanged");
    rig.admin.call(Call::Lock).unwrap();

    // Everyone hears the collection lock; this client also hears about
    // the item it was told was unlocked.
    let mut heard = Vec::new();
    let mut changes = Some(changes);
    while heard.len() < 2 {
        let (tx, rx) = mpsc::channel();
        let mut iter = changes.take().unwrap();
        thread::spawn(move || {
            let next = iter.next();
            let _ = tx.send((next, iter));
        });
        let (next, iter) = rx.recv_timeout(SOON).expect("a lock change never came");
        changes = Some(iter);
        let signal = next.unwrap().unwrap();
        let (_, changed, _): (String, HashMap<String, OwnedValue>, Vec<String>) =
            signal.body().deserialize().unwrap();
        assert!(bool::try_from(changed["Locked"].try_clone().unwrap()).unwrap());
        heard.push(signal.header().path().unwrap().to_string());
    }
    heard.sort();
    assert_eq!(heard, [default.clone(), own.clone()]);

    assert!(app.locked(&default, COLLECTION));
    assert!(app.locked(&own, ITEM));
    // Still found while locked.
    assert_eq!(app.search(&[("name", "Own")]), (vec![], vec![own.clone()]));
    assert_eq!(app.secret(&own), Err(IS_LOCKED.into()));
    assert_eq!(
        app.create(DEFAULT, "New", &[("name", "New")], "x", true),
        Err(IS_LOCKED.into())
    );

    // libsecret's answer to that error: unlock the collection, try again.
    rig.stub.will(&[Answer::Allow(Lifetime::Once)]);
    let (unlocked, prompt) = app.unlock(&[DEFAULT]);
    assert!(unlocked.is_empty());
    let (dismissed, result) = app.prompt(&prompt);
    assert!(!dismissed);
    assert_eq!(unlocked_paths(result), vec![DEFAULT.to_owned()]);
    assert_eq!(rig.stub.seen()[0].what, PromptWhat::Unlock);
    assert!(!app.locked(&default, COLLECTION));
    app.create(DEFAULT, "New", &[("name", "New")], "x", true)
        .unwrap();
    assert_eq!(app.secret(&own).unwrap(), "mine");
    assert_eq!(app.unlock(&[DEFAULT, &own]).1, "/");

    // Asking for an item of a locked store is one prompt, not two.
    let other = rig.orphan("Bank", "0000");
    rig.admin.call(Call::Lock).unwrap();
    rig.stub.will(&[Answer::Allow(Lifetime::Once)]);
    let (_, prompt) = app.unlock(&[&other]);
    let (dismissed, result) = app.prompt(&prompt);
    assert!(!dismissed);
    assert_eq!(unlocked_paths(result), vec![other.clone()]);
    assert_eq!(app.secret(&other).unwrap(), "0000");
    assert_eq!(rig.stub.seen().len(), 2);
    // That grant was for one request, whose reads come close together: the
    // client may read the item again at once, and it stays unlocked for it
    // that long.
    assert!(!app.locked(&other, ITEM));
    assert_eq!(app.secret(&other).unwrap(), "0000");

    // A client may lock the store itself.
    let reply = app
        .call(
            ROOT,
            SERVICE,
            "Lock",
            &(vec![OwnedObjectPath::try_from(DEFAULT).unwrap()],),
        )
        .unwrap();
    let (locked, _): (Vec<OwnedObjectPath>, OwnedObjectPath) = reply.body().deserialize().unwrap();
    assert_eq!(strings(locked), [DEFAULT]);
    assert!(app.locked(&default, COLLECTION));
}

#[test]
fn a_program_that_leaves_takes_its_question_with_it() {
    let mut rig = Rig::start("leaves");
    rig.orphan("Bank", "0000");
    let asker = rig.program("asker");

    // The prompt is up and nobody answers it.
    let mut child = started(
        Command::new(&asker)
            .args(["lookup", "name=Bank"])
            .env("DBUS_SESSION_BUS_ADDRESS", &rig.address)
            .stdout(Stdio::null())
            .stderr(Stdio::null()),
    );
    rig.stub.await_prompts(1);
    let waiting = |rig: &mut Rig| match rig.admin.call(Call::ListConsents).unwrap() {
        Reply::Consents(waiting) => waiting.len(),
        other => panic!("unexpected reply: {other:?}"),
    };
    assert_eq!(waiting(&mut rig), 1);

    // Some programs give up after a few seconds and exit. The user is not
    // left looking at a question nobody is waiting on.
    child.kill().unwrap();
    child.wait().unwrap();
    let deadline = Instant::now() + SOON;
    while waiting(&mut rig) != 0 {
        assert!(
            Instant::now() < deadline,
            "the request outlived its program"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn changing_another_programs_item_waits_for_the_user() {
    let mut rig = Rig::start("held");
    let item = rig.orphan("Bank", "0000");
    let app = rig.app();

    // Stored with `replace`, this lands on the other program's item. The
    // call is answered once the user has agreed, with the item's path.
    rig.stub.will(&[Answer::Allow(Lifetime::Once)]);
    let replaced = app
        .create(DEFAULT, "Bank", &[("name", "Bank")], "1111", true)
        .unwrap();
    assert_eq!(replaced, item);
    assert_eq!(rig.admin_secret(&item), "1111");
    let seen = rig.stub.seen();
    let PromptWhat::Access(access) = &seen[0].what else {
        panic!("not an access prompt");
    };
    assert!(access.ops.write && !access.ops.read && !access.ops.delete);
    // Leave to write is not leave to read.
    assert!(app.locked(&item, ITEM));

    // Turned down, the call fails and nothing changes.
    rig.stub.will(&[Answer::Deny]);
    assert_eq!(
        app.create(DEFAULT, "Bank", &[("name", "Bank")], "2222", true),
        Err(IS_LOCKED.into())
    );
    assert_eq!(rig.admin_secret(&item), "1111");

    // The same for a secret set directly and for a property.
    rig.stub
        .will(&[Answer::Allow(Lifetime::Once), Answer::Deny]);
    app.call(&item, ITEM, "SetSecret", &(app.wire("3333"),))
        .unwrap();
    assert_eq!(rig.admin_secret(&item), "3333");
    assert_eq!(
        app.call(
            &item,
            PROPERTIES,
            "Set",
            &(ITEM, "Label", Value::from("Mine now")),
        )
        .unwrap_err(),
        IS_LOCKED
    );
    assert_eq!(rig.stub.seen().len(), 4);

    // Deleting has a prompt of its own to hand back.
    rig.stub
        .will(&[Answer::Deny, Answer::Allow(Lifetime::Once)]);
    let delete = |app: &App| -> String {
        let prompt: OwnedObjectPath = app
            .call(&item, ITEM, "Delete", &())
            .unwrap()
            .body()
            .deserialize()
            .unwrap();
        prompt.to_string()
    };
    let (dismissed, _) = app.prompt(&delete(&app));
    assert!(dismissed);
    assert_eq!(rig.admin_secret(&item), "3333");
    let deleted = app.signals(COLLECTION, "ItemDeleted");
    let (dismissed, _) = app.prompt(&delete(&app));
    assert!(!dismissed);
    let (gone,): (OwnedObjectPath,) = {
        let signal = next_signal(deleted);
        (signal.body().deserialize().unwrap(),)
    };
    assert_eq!(gone.as_str(), item);
    assert_eq!(app.search(&[("name", "Bank")]), (vec![], vec![]));
}

#[test]
fn changes_to_the_store_are_announced() {
    let mut rig = Rig::start("signals");
    let app = rig.app();
    let watcher = rig.app();

    let created = watcher.signals(COLLECTION, "ItemCreated");
    let changed = watcher.signals(COLLECTION, "ItemChanged");
    let item = app
        .create(DEFAULT, "One", &[("name", "One")], "1", false)
        .unwrap();
    let path: OwnedObjectPath = next_signal(created).body().deserialize().unwrap();
    assert_eq!(path.as_str(), item);
    app.call(&item, ITEM, "SetSecret", &(app.wire("2"),))
        .unwrap();
    let path: OwnedObjectPath = next_signal(changed).body().deserialize().unwrap();
    assert_eq!(path.as_str(), item);

    // A change made past the bus is announced on it as well.
    let created = watcher.signals(COLLECTION, "ItemCreated");
    let other = rig.orphan("Two", "2");
    let path: OwnedObjectPath = next_signal(created).body().deserialize().unwrap();
    assert_eq!(path.as_str(), other);

    let collections = watcher.signals(SERVICE, "CollectionCreated");
    let properties = HashMap::from([(
        "org.freedesktop.Secret.Collection.Label",
        Value::from("Work"),
    )]);
    let reply = app
        .call(ROOT, SERVICE, "CreateCollection", &(properties, ""))
        .unwrap();
    let (work, prompt): (OwnedObjectPath, OwnedObjectPath) = reply.body().deserialize().unwrap();
    assert_eq!(prompt.as_str(), "/");
    let path: OwnedObjectPath = next_signal(collections).body().deserialize().unwrap();
    assert_eq!(path, work);
    assert_eq!(
        app.get::<String>(work.as_str(), COLLECTION, "Label")
            .unwrap(),
        "Work"
    );
    assert_eq!(
        app.get::<Vec<OwnedObjectPath>>(ROOT, SERVICE, "Collections")
            .unwrap()
            .len(),
        2
    );
    let inside = app
        .create(work.as_str(), "Three", &[("name", "Three")], "3", false)
        .unwrap();
    assert!(inside.starts_with(work.as_str()));

    // Asking for the alias a collection already has returns that one.
    let properties = HashMap::from([(
        "org.freedesktop.Secret.Collection.Label",
        Value::from("Another default"),
    )]);
    let reply = app
        .call(ROOT, SERVICE, "CreateCollection", &(properties, "default"))
        .unwrap();
    let (existing, _): (OwnedObjectPath, OwnedObjectPath) = reply.body().deserialize().unwrap();
    let default: OwnedObjectPath = app
        .call(ROOT, SERVICE, "ReadAlias", &("default",))
        .unwrap()
        .body()
        .deserialize()
        .unwrap();
    assert_eq!(existing, default);
}

#[test]
fn what_the_bus_cannot_do_is_said_plainly() {
    let rig = Rig::start("refusals");
    let app = rig.app();
    let item = app
        .create(DEFAULT, "One", &[("name", "One")], "1", false)
        .unwrap();
    let default: OwnedObjectPath = app
        .call(ROOT, SERVICE, "ReadAlias", &("default",))
        .unwrap()
        .body()
        .deserialize()
        .unwrap();
    let default = default.to_string();
    let missing = format!("{default}/00000000000000000000000000000000");

    let not_supported = "org.freedesktop.DBus.Error.NotSupported";
    assert_eq!(
        app.call(&default, COLLECTION, "Delete", &()).unwrap_err(),
        not_supported
    );
    assert_eq!(
        app.call(
            ROOT,
            SERVICE,
            "SetAlias",
            &("default", OwnedObjectPath::try_from("/").unwrap()),
        )
        .unwrap_err(),
        not_supported
    );
    // Setting an alias to what it already is changes nothing and is fine.
    app.call(
        ROOT,
        SERVICE,
        "SetAlias",
        &(
            "default",
            OwnedObjectPath::try_from(default.as_str()).unwrap(),
        ),
    )
    .unwrap();
    assert_eq!(
        app.call(
            &default,
            PROPERTIES,
            "Set",
            &(COLLECTION, "Label", Value::from("Renamed")),
        )
        .unwrap_err(),
        not_supported
    );
    let none: OwnedObjectPath = app
        .call(ROOT, SERVICE, "ReadAlias", &("nothing",))
        .unwrap()
        .body()
        .deserialize()
        .unwrap();
    assert_eq!(none.as_str(), "/");

    for (path, interface, method) in [
        (missing.as_str(), ITEM, "Delete"),
        (
            "/org/freedesktop/secrets/collection/nope",
            COLLECTION,
            "Delete",
        ),
        ("/org/freedesktop/secrets/prompt/p999", PROMPT, "Prompt"),
        (
            "/org/freedesktop/secrets/session/s999",
            "org.freedesktop.Secret.Session",
            "Close",
        ),
        ("/org/freedesktop/secrets/what/ever", SERVICE, "Lock"),
    ] {
        assert_eq!(
            app.call(path, interface, method, &()).unwrap_err(),
            NO_SUCH_OBJECT,
            "{path}"
        );
    }
    assert_eq!(app.secret(&missing), Err(NO_SUCH_OBJECT.into()));
    // An item is only at home in its own collection.
    let elsewhere = format!(
        "{ROOT}/collection/00000000000000000000000000000000/{}",
        item.rsplit('/').next().unwrap()
    );
    assert_eq!(app.secret(&elsewhere), Err(NO_SUCH_OBJECT.into()));

    assert_eq!(
        app.call(ROOT, SERVICE, "Explode", &()).unwrap_err(),
        "org.freedesktop.DBus.Error.UnknownMethod"
    );
    assert_eq!(
        app.call(ROOT, COLLECTION, "Delete", &()).unwrap_err(),
        "org.freedesktop.DBus.Error.UnknownInterface"
    );
    assert_eq!(
        app.call(ROOT, SERVICE, "SearchItems", &("not a dictionary",))
            .unwrap_err(),
        "org.freedesktop.DBus.Error.InvalidArgs"
    );
    assert_eq!(
        app.get::<String>(&item, ITEM, "Colour").unwrap_err(),
        "org.freedesktop.DBus.Error.UnknownProperty"
    );
    assert_eq!(
        app.call(
            &item,
            PROPERTIES,
            "Set",
            &(ITEM, "Locked", Value::from(false)),
        )
        .unwrap_err(),
        "org.freedesktop.DBus.Error.PropertyReadOnly"
    );

    // Every object describes itself, and the tree can be walked from the
    // top.
    let introspect = |path: &str| -> String {
        app.call(
            path,
            "org.freedesktop.DBus.Introspectable",
            "Introspect",
            &(),
        )
        .unwrap()
        .body()
        .deserialize()
        .unwrap()
    };
    assert!(introspect("/").contains("<node name=\"org\"/>"));
    assert!(introspect(ROOT).contains("org.freedesktop.Secret.Service"));
    let id = default.rsplit('/').next().unwrap();
    assert!(introspect("/org/freedesktop/secrets/collection").contains(id));
    assert!(introspect("/org/freedesktop/secrets/aliases").contains("\"default\""));
    assert!(introspect(&default).contains(item.rsplit('/').next().unwrap()));
    assert!(introspect(&item).contains("org.freedesktop.Secret.Item"));
    assert!(introspect(app.session.as_str()).contains("org.freedesktop.Secret.Session"));
    app.call(ROOT, "org.freedesktop.DBus.Peer", "Ping", &())
        .unwrap();

    let all: HashMap<String, OwnedValue> = app
        .call(&item, PROPERTIES, "GetAll", &(ITEM,))
        .unwrap()
        .body()
        .deserialize()
        .unwrap();
    let mut names: Vec<&str> = all.keys().map(String::as_str).collect();
    names.sort();
    assert_eq!(
        names,
        [
            "Attributes",
            "Created",
            "Label",
            "Locked",
            "Modified",
            "Type"
        ]
    );
}

/// The check this front end exists for: the core decides for the program
/// that asked, not for the service that passed the request on.
#[test]
fn one_program_is_told_apart_from_another() {
    let mut rig = Rig::start("programs");
    let alpha = rig.program("alpha");
    let beta = rig.program("beta");

    let stored = rig.run(
        Command::new(&alpha).args(["store", "Token", "service=demo"]),
        "s3cret",
    );
    assert!(stored.status.success(), "{stored:?}");
    let item = String::from_utf8(stored.stdout).unwrap().trim().to_owned();

    // The program that stored it reads it back, in a new process, unasked.
    let own = rig.run(Command::new(&alpha).args(["lookup", "service=demo"]), "");
    assert_eq!(String::from_utf8_lossy(&own.stdout), "s3cret", "{own:?}");
    assert!(rig.stub.seen().is_empty());

    // Another program finds the item locked and has to ask; turned down,
    // it gets nothing.
    rig.stub
        .will(&[Answer::Deny, Answer::Allow(Lifetime::Persistent)]);
    let refused = rig.run(Command::new(&beta).args(["lookup", "service=demo"]), "");
    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    assert!(refused.stdout.is_empty());
    let allowed = rig.run(Command::new(&beta).args(["lookup", "service=demo"]), "");
    assert_eq!(
        String::from_utf8_lossy(&allowed.stdout),
        "s3cret",
        "{allowed:?}"
    );

    let seen = rig.stub.seen();
    assert_eq!(seen.len(), 2);
    for prompt in &seen {
        assert_eq!(prompt.subject.name, "beta");
        assert_eq!(prompt.subject.exe, beta.display().to_string());
        assert_eq!(prompt.subject.class, Class::UserBinary);
        assert_eq!(prompt.relayer, Some(relay()));
        assert!(prompt.lifetimes.contains(&Lifetime::Persistent));
    }

    // Allowed for good, it is not asked again.
    let again = rig.run(Command::new(&beta).args(["lookup", "service=demo"]), "");
    assert_eq!(String::from_utf8_lossy(&again.stdout), "s3cret");
    assert_eq!(rig.stub.seen().len(), 2);

    // Every release names the program that got the secret and the
    // service it came through.
    let Reply::Audit(entries) = rig
        .admin
        .call(Call::AuditTail(AuditTail { count: 100 }))
        .unwrap()
    else {
        panic!("not an audit log");
    };
    let id: Id = item.rsplit('/').next().unwrap().parse().unwrap();
    let releases: Vec<_> = entries
        .iter()
        .map(|entry| &entry.record)
        .filter(|record| record.event == "GetSecret" && record.outcome == "released")
        .collect();
    assert_eq!(releases.len(), 3);
    let readers: Vec<&str> = releases
        .iter()
        .map(|record| {
            assert_eq!(record.items, [id]);
            assert_eq!(record.channel, Some(vaultd_proto::Channel::Relayed));
            let detail = record.detail.as_deref().unwrap_or_default();
            assert!(detail.contains("relayed by"), "{detail}");
            record
                .subject
                .as_ref()
                .unwrap()
                .exe
                .rsplit('/')
                .next()
                .unwrap()
        })
        .collect();
    assert_eq!(readers, ["alpha", "beta", "beta"]);
}

#[test]
fn a_sandboxed_programs_key_is_kept_for_the_portal() {
    let mut rig = Rig::start("portal");
    // This client stands in for the desktop portal.
    let app = rig.app();

    let (response, key) = retrieve(&app.bus, "org.example.Mail", &request(1)).unwrap();
    assert_eq!(response, 0);
    assert_eq!(key.len(), 64);
    // The same key every time, and another for another program.
    assert_eq!(
        retrieve(&app.bus, "org.example.Mail", &request(2)).unwrap(),
        (0, key.clone())
    );
    let (_, chat) = retrieve(&app.bus, "org.example.Chat", &request(3)).unwrap();
    assert_eq!(chat.len(), 64);
    assert_ne!(chat, key);

    // The key is an item like any other, marked the way GNOME's keyring
    // marks these.
    let marks = [
        ("xdg:schema", "org.freedesktop.portal.Secret"),
        ("app_id", "org.example.Mail"),
    ];
    let (unlocked, locked) = app.search(&marks);
    assert_eq!((unlocked.len(), locked.len()), (1, 0));
    assert_eq!(
        app.get::<String>(&unlocked[0], ITEM, "Label").unwrap(),
        "org.example.Mail"
    );

    // A program that is not the portal and asks all the same gets a key of
    // its own, never the one the portal holds, and nobody is bothered.
    let rogue = rig.program("rogue");
    let asked = rig.run(
        Command::new(&rogue).args(["portal", "org.example.Mail"]),
        "",
    );
    assert!(asked.status.success(), "{asked:?}");
    let hex: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
    let got = String::from_utf8(asked.stdout).unwrap();
    assert_eq!(got.trim().len(), 128);
    assert_ne!(got.trim(), hex);
    assert!(rig.stub.seen().is_empty());
    // Neither does an item planted under the same marks become the key.
    assert!(app.search(&marks).1.is_empty());
    assert_eq!(
        retrieve(&app.bus, "org.example.Mail", &request(4)).unwrap(),
        (0, key)
    );

    // Programs outside a sandbox have no name here.
    assert_eq!(
        retrieve(&app.bus, "", &request(5)),
        Err("org.freedesktop.DBus.Error.InvalidArgs".into())
    );
    assert_eq!(
        retrieve(&app.bus, "../etc", &request(6)),
        Err("org.freedesktop.DBus.Error.InvalidArgs".into())
    );
    let version = app
        .bus
        .call_method(
            Some(PORTAL_NAME),
            PORTAL,
            Some(PROPERTIES),
            "Get",
            &(PORTAL_SECRET, "version"),
        )
        .unwrap();
    let version: OwnedValue = version.body().deserialize().unwrap();
    assert_eq!(u32::try_from(version).unwrap(), 1);

    // The log names the app each key was asked for, and that it is the
    // word of whoever called the portal backend.
    let records = rig.audit();
    let keys: Vec<_> = records
        .iter()
        .filter(|record| matches!(record.event.as_str(), "CreateItem" | "GetSecret"))
        .collect();
    assert!(!keys.is_empty());
    let apps: HashSet<Option<&str>> = keys
        .iter()
        .map(|record| {
            assert!(record.subject.as_ref().unwrap().app_id.is_none());
            let portal = record.portal.as_ref().unwrap();
            assert!(!portal.service_owner);
            Some(portal.app_id.as_str())
        })
        .collect();
    assert_eq!(
        apps,
        HashSet::from([Some("org.example.Mail"), Some("org.example.Chat")])
    );
    for record in keys {
        let detail = record.detail.as_deref().unwrap_or_default();
        assert!(detail.contains("via portal"), "{record:?}");
    }
}

#[test]
fn the_portal_waits_while_the_store_is_locked() {
    let mut rig = Rig::start("portal-locked");
    let app = rig.app();
    let (_, mail) = retrieve(&app.bus, "org.example.Mail", &request(1)).unwrap();
    let password = || {
        Call::Unlock(Unlock {
            credential: Credential::Password(Secret::from("pw")),
        })
    };

    // Two sandboxed programs start while the store is locked. The user is
    // asked once, and both get their keys when the store opens.
    rig.admin.call(Call::Lock).unwrap();
    let first = retrieving(&app.bus, "org.example.Mail", request(2));
    let second = retrieving(&app.bus, "org.example.Chat", request(3));
    rig.stub.await_prompts(1);
    assert_eq!(rig.stub.seen()[0].what, PromptWhat::Unlock);
    rig.admin.call(password()).unwrap();
    assert_eq!(first.join().unwrap(), (0, mail.clone()));
    let (response, chat) = second.join().unwrap();
    assert_eq!((response, chat.len()), (0, 64));
    assert_eq!(rig.stub.seen().len(), 1);

    // Turned down, the program is told the request was cancelled and gets
    // nothing.
    rig.admin.call(Call::Lock).unwrap();
    rig.stub.will(&[Answer::Deny]);
    assert_eq!(
        retrieve(&app.bus, "org.example.Mail", &request(4)).unwrap(),
        (1, Vec::new())
    );

    // The portal gives up on a request: it ends, and so does the question.
    let closing = retrieving(&app.bus, "org.example.Mail", request(5));
    rig.stub.await_prompts(3);
    let close = |handle: &str| {
        app.bus
            .call_method(
                Some(PORTAL_NAME),
                handle,
                Some(PORTAL_REQUEST),
                "Close",
                &(),
            )
            .map(|_| ())
            .map_err(error_name)
    };
    // Only by the request's own path.
    assert_eq!(
        close(&request(6)),
        Err("org.freedesktop.Secret.Error.NoSuchObject".into())
    );
    close(&request(5)).unwrap();
    assert_eq!(closing.join().unwrap(), (1, Vec::new()));
    assert_eq!(
        close(&request(5)),
        Err("org.freedesktop.Secret.Error.NoSuchObject".into())
    );
    let Reply::Consents(waiting) = rig.admin.call(Call::ListConsents).unwrap() else {
        panic!("not consents");
    };
    assert!(waiting.is_empty(), "{waiting:?}");

    // Opened again, the key is the one from before.
    rig.admin.call(password()).unwrap();
    assert_eq!(
        retrieve(&app.bus, "org.example.Mail", &request(7)).unwrap(),
        (0, mail)
    );
}

/// Stands in for logind on the rig's bus: hands out delay locks, announces
/// sleep and says whether this user is logged in.
struct Logind {
    bus: Connection,
    /// What it answers when asked for this user's state.
    user: Arc<Mutex<&'static str>>,
    /// One for each time it was asked.
    asked: mpsc::Receiver<()>,
    /// The far end of each delay lock given out. It reads end-of-file once
    /// the holder has let go.
    locks: mpsc::Receiver<std::io::PipeReader>,
}

impl Logind {
    fn start(address: &str) -> Logind {
        let bus = connection::Builder::address(address)
            .unwrap()
            .build()
            .unwrap();
        let calls = MessageIterator::from(&bus);
        bus.request_name("org.freedesktop.login1").unwrap();
        let (tx, locks) = mpsc::channel();
        let replies = bus.clone();
        let user = Arc::new(Mutex::new("active"));
        let (asked_tx, asked) = mpsc::channel();
        let state = user.clone();
        // SAFETY: getuid cannot fail.
        let me = format!("/org/freedesktop/login1/user/_{}", unsafe {
            libc::getuid()
        });
        thread::spawn(move || {
            for msg in calls {
                let Ok(msg) = msg else { return };
                let header = msg.header();
                if msg.message_type() != message::Type::MethodCall {
                    continue;
                }
                let member = header.member().map(|member| member.as_str());
                if member == Some("Get") {
                    assert_eq!(header.path().map(|path| path.as_str()), Some(me.as_str()));
                    let (interface, property): (String, String) = msg.body().deserialize().unwrap();
                    assert_eq!(
                        (interface.as_str(), property.as_str()),
                        ("org.freedesktop.login1.User", "State")
                    );
                    let state = *state.lock().unwrap();
                    replies.reply(&header, &Value::from(state)).unwrap();
                    let _ = asked_tx.send(());
                    continue;
                }
                if member != Some("Inhibit") {
                    continue;
                }
                let (what, _, _, mode): (String, String, String, String) =
                    msg.body().deserialize().unwrap();
                assert_eq!((what.as_str(), mode.as_str()), ("sleep", "delay"));
                let (reader, writer) = std::io::pipe().unwrap();
                replies.reply(&header, &Fd::from(writer.as_fd())).unwrap();
                if tx.send(reader).is_err() {
                    return;
                }
            }
        });
        Logind {
            bus,
            user,
            asked,
            locks,
        }
    }

    /// Says a session ended, leaving this user in `state`, and waits until
    /// the service has asked about it.
    fn session_removed(&self, state: &'static str) {
        *self.user.lock().unwrap() = state;
        let path = ObjectPath::try_from("/org/freedesktop/login1/session/_37").unwrap();
        self.bus
            .emit_signal(
                None::<&str>,
                "/org/freedesktop/login1",
                "org.freedesktop.login1.Manager",
                "SessionRemoved",
                &("7", path),
            )
            .unwrap();
        self.asked
            .recv_timeout(SOON)
            .expect("nobody asked whether the user is still logged in");
    }

    fn announce(&self, going_down: bool) {
        self.bus
            .emit_signal(
                None::<&str>,
                "/org/freedesktop/login1",
                "org.freedesktop.login1.Manager",
                "PrepareForSleep",
                &going_down,
            )
            .unwrap();
    }

    fn next_lock(&self) -> std::io::PipeReader {
        self.locks
            .recv_timeout(SOON)
            .expect("no delay lock was taken")
    }
}

#[test]
fn the_store_locks_before_the_machine_sleeps() {
    let mut logind = None;
    let mut rig = Rig::build("sleep", Front::HereWatchingLogind, |address| {
        logind = Some(Logind::start(address));
    });
    let logind = logind.unwrap();
    // The service asked to be waited for.
    let mut held = logind.next_lock();
    assert_eq!(rig.state(), StoreState::Unlocked);

    logind.announce(true);
    // It lets go of the delay only once the keys are gone.
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut rest = Vec::new();
        let _ = tx.send(held.read_to_end(&mut rest));
    });
    rx.recv_timeout(SOON)
        .expect("the delay lock was never released")
        .unwrap();
    assert_eq!(rig.state(), StoreState::Locked);
    // The log says why.
    assert!(
        rig.last_lock().contains("system sleep"),
        "{}",
        rig.last_lock()
    );

    // Awake again, it asks to be waited for the next time.
    logind.announce(false);
    logind.next_lock();
    rig.open();
    logind.announce(true);
    rig.await_locked();
}

#[test]
fn the_store_locks_when_the_last_session_is_gone() {
    let mut logind = None;
    let mut rig = Rig::build("logout", Front::HereWatchingLogind, |address| {
        logind = Some(Logind::start(address));
    });
    let logind = logind.unwrap();
    logind.next_lock();

    // Somebody's session ended, and this user still has one. The service
    // takes the news one at a time, so once it asks about the second it
    // has done all it will about the first.
    logind.session_removed("online");
    logind.session_removed("active");
    assert_eq!(rig.state(), StoreState::Unlocked);

    // The last one ended and the user's services are kept running.
    logind.session_removed("lingering");
    rig.await_locked();
    assert!(rig.last_lock().contains("logout"), "{}", rig.last_lock());

    // Or they are being stopped, and this service has not been yet.
    rig.open();
    logind.session_removed("closing");
    rig.await_locked();
}

/// Starts the real program on the rig's bus and waits until it serves.
/// What it goes on to say is to be read from the second value, which has
/// to outlive it.
/// A core that runs as a user of its own cannot reach the display. It
/// says that a prompt is wanted, and this service starts one.
#[test]
fn the_prompt_is_started_here_for_a_core_that_cannot_start_one() {
    let dir = std::env::temp_dir().join(format!("vault-session-prompt-{}", Id::random()));
    std::fs::create_dir_all(&dir).unwrap();
    // Stands in for the prompt: writes down how it was started.
    let program = dir.join("prompt");
    let ran = dir.join("ran");
    std::fs::write(
        &program,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > {0}.part && mv {0}.part {0}\n",
            ran.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&program, PermissionsExt::from_mode(0o755)).unwrap();

    let mut rig = Rig::build("prompts", Front::HereStartingPrompts(program), |_| {});
    // The service connects to the core with its first request, and
    // hears what the core announces from then on.
    rig.app().search(&[("no", "such")]);
    assert!(!ran.exists());

    // A request for the user, from any program: this one makes it on the
    // core's own socket.
    rig.admin.call(Call::Lock).unwrap();
    let (mut asker, _) = vaultd_proto::Client::connect(&rig.socket, "asker").unwrap();
    asker
        .call(Call::StartConsent(vaultd_proto::StartConsent {
            what: vaultd_proto::ConsentWhat::Unlock,
            display: BTreeMap::new(),
        }))
        .unwrap();

    let deadline = Instant::now() + SOON;
    while !ran.exists() {
        assert!(Instant::now() < deadline, "no prompt was started");
        thread::sleep(Duration::from_millis(10));
    }
    let args = std::fs::read_to_string(&ran).unwrap();
    assert_eq!(args, format!("--attach\n{}\n", rig.socket.display()));
    let _ = std::fs::remove_dir_all(&dir);
}

fn front_end(rig: &Rig) -> (Child, BufReader<std::process::ChildStderr>) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_vault-session"))
        .arg("--socket")
        .arg(&rig.socket)
        // This machine's logind is none of a test's business: the rig's bus
        // has none.
        .arg("--keep-open-on-sleep")
        .env("DBUS_SESSION_BUS_ADDRESS", &rig.address)
        .env("DBUS_SYSTEM_BUS_ADDRESS", &rig.address)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    said.read_line(&mut line).unwrap();
    assert!(line.contains("serving"), "{line}");
    (child, said)
}

#[test]
fn the_store_locks_when_the_session_ends() {
    let mut rig = Rig::build("ends", Front::Absent, |_| {});

    // Stopped, as the service manager stops it at logout.
    let (mut child, _said) = front_end(&rig);
    assert_eq!(rig.state(), StoreState::Unlocked);
    // SAFETY: a signal to the child started above.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    assert!(child.wait().unwrap().success());
    assert_eq!(rig.state(), StoreState::Locked);
    assert!(rig.last_lock().contains("exit"), "{}", rig.last_lock());

    // Or the session's bus goes away under it.
    rig.open();
    let (mut child, mut said) = front_end(&rig);
    rig.bus.kill().unwrap();
    let mut rest = String::new();
    said.read_to_string(&mut rest).unwrap();
    assert!(child.wait().unwrap().success(), "{rest}");
    assert_eq!(rig.state(), StoreState::Locked);
    assert!(rig.last_lock().contains("exit"), "{}", rig.last_lock());
}

#[test]
fn the_log_says_what_happens() {
    let mut rig = Rig::build("log", Front::Absent, |_| {});
    let item = rig.orphan("Bank", "0000");
    let (mut child, mut said) = front_end(&rig);
    let mut line = String::new();

    // A request that waits for an answer says so once, with the request
    // to answer from a terminal: the core may have no prompt to show.
    let app = rig.app();
    let (_, prompt) = app.unlock(&[&item]);
    app.call(&prompt, PROMPT, "Prompt", &("",)).unwrap();
    said.read_line(&mut line).unwrap();
    let id = item.rsplit('/').next().unwrap();
    let me = std::env::current_exe().unwrap();
    let expected = format!(
        "vault-session: {}: read {} waits for consent, request ",
        me.file_name().unwrap().to_string_lossy(),
        &id[..12]
    );
    assert!(line.starts_with(&expected), "{line}");
    assert!(line.ends_with(" (vaultctl consent)\n"), "{line}");
    let request = &line[expected.len()..line.len() - " (vaultctl consent)\n".len()];
    assert_eq!(request.len(), 12, "{line}");
    app.call(&prompt, PROMPT, "Dismiss", &()).unwrap();

    // Stopped, it says what became of the store.
    // SAFETY: a signal to the child started above.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    let mut rest = String::new();
    said.read_to_string(&mut rest).unwrap();
    assert!(child.wait().unwrap().success());
    assert_eq!(rest, "vault-session: store locked (exit)\n");
}

#[test]
fn a_core_that_is_not_running_is_said_plainly() {
    let rig = Rig::build("no-core", Front::Absent, |_| {});
    let nowhere = rig.dir.join("nothing.sock");
    let mut child = Command::new(env!("CARGO_BIN_EXE_vault-session"))
        .arg("--socket")
        .arg(&nowhere)
        .args(["--keep-open-on-sleep", "--keep-open-on-exit"])
        .env("DBUS_SESSION_BUS_ADDRESS", &rig.address)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    said.read_line(&mut line).unwrap();
    assert_eq!(line, "vault-session: serving org.freedesktop.secrets\n");
    line.clear();
    said.read_line(&mut line).unwrap();
    assert_eq!(
        line,
        format!(
            "vault-session: cannot reach vaultd at {}. Requests fail until it is running.\n",
            nowhere.display()
        )
    );

    let bus = connection::Builder::address(rig.address.as_str())
        .unwrap()
        .build()
        .unwrap();
    let err = bus
        .call_method(
            Some(NAME),
            ROOT,
            Some(PROPERTIES),
            "Get",
            &(SERVICE, "Collections"),
        )
        .unwrap_err();
    assert_eq!(
        failure(err),
        (
            "org.freedesktop.DBus.Error.Failed".to_owned(),
            "vaultd is not running. Run `vaultctl doctor` for details.".to_owned()
        )
    );
    child.kill().unwrap();
    child.wait().unwrap();
}

fn installed(program: &str) -> bool {
    Command::new(program)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

#[test]
fn secret_tool_stores_and_reads() {
    if !installed("secret-tool") {
        eprintln!("skipped: secret-tool is not installed");
        return;
    }
    let rig = Rig::start("secret-tool");
    let stored = rig.run(
        Command::new("secret-tool").args([
            "store",
            "--label=Demo",
            "service",
            "demo",
            "user",
            "ada",
        ]),
        "s3cret",
    );
    assert!(stored.status.success(), "{stored:?}");

    // secret-tool is a tool anyone can drive, so it holds nothing from
    // one run to the next and has to ask.
    rig.stub
        .will(&[Answer::Allow(Lifetime::Once), Answer::Deny]);
    let lookup = || {
        rig.run(
            Command::new("secret-tool").args(["lookup", "service", "demo", "user", "ada"]),
            "",
        )
    };
    let found = lookup();
    assert_eq!(
        String::from_utf8_lossy(&found.stdout),
        "s3cret",
        "{found:?}"
    );
    let seen = rig.stub.seen();
    assert_eq!(seen[0].subject.name, "secret-tool");
    assert_eq!(seen[0].subject.class, Class::Interpreter);
    assert_eq!(seen[0].lifetimes, [Lifetime::Once, Lifetime::Process]);

    // Turned down, it reports nothing found instead of hanging.
    let refused = lookup();
    assert!(refused.stdout.is_empty(), "{refused:?}");
    assert!(!refused.status.success());

    let cleared = rig.run(
        Command::new("secret-tool").args(["search", "service", "demo"]),
        "",
    );
    assert!(cleared.status.success(), "{cleared:?}");
}

#[test]
fn python_keyring_stores_and_reads() {
    let usable = Command::new("python3")
        .args(["-c", "import keyring, secretstorage"])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    if !usable {
        eprintln!("skipped: python3 with keyring and secretstorage is not installed");
        return;
    }
    let rig = Rig::start("python");
    let python = |script: &str| {
        rig.run(
            Command::new("python3").args(["-c", script]).env(
                "PYTHON_KEYRING_BACKEND",
                "keyring.backends.SecretService.Keyring",
            ),
            "",
        )
    };

    let first = python(
        "import keyring\n\
         keyring.set_password('svc', 'ada', 'one')\n\
         print(keyring.get_password('svc', 'ada'))\n\
         keyring.set_password('svc', 'ada', 'two')\n\
         print(keyring.get_password('svc', 'ada'))",
    );
    assert_eq!(
        String::from_utf8_lossy(&first.stdout),
        "one\ntwo\n",
        "{first:?}"
    );
    assert!(rig.stub.seen().is_empty());

    // A later run is another process of an interpreter: it asks to read.
    rig.stub.will(&[Answer::Allow(Lifetime::Process)]);
    let read = python("import keyring\nprint(keyring.get_password('svc', 'ada'))");
    assert_eq!(String::from_utf8_lossy(&read.stdout), "two\n", "{read:?}");

    // And to overwrite. The library ignores a prompt handed back from
    // storing, so the store call itself waits for the answer. What it
    // stored is its own to read back: the item is this process's now.
    rig.stub.will(&[Answer::Allow(Lifetime::Process)]);
    let write = python(
        "import keyring\n\
         keyring.set_password('svc', 'ada', 'three')\n\
         print(keyring.get_password('svc', 'ada'))",
    );
    assert_eq!(
        String::from_utf8_lossy(&write.stdout),
        "three\n",
        "{write:?}"
    );
    let seen = rig.stub.seen();
    assert_eq!(seen.len(), 2);
    let PromptWhat::Access(access) = &seen[1].what else {
        panic!("not an access prompt");
    };
    assert!(access.ops.write);
    assert_eq!(access.labels, ["Password for 'ada' on 'svc'"]);

    // Turned down, the library raises instead of pretending.
    rig.stub.will(&[Answer::Deny]);
    let refused = python("import keyring\nkeyring.set_password('svc', 'ada', 'four')");
    assert!(!refused.status.success(), "{refused:?}");
    rig.stub.will(&[Answer::Allow(Lifetime::Once)]);
    let read = python("import keyring\nprint(keyring.get_password('svc', 'ada'))");
    assert_eq!(String::from_utf8_lossy(&read.stdout), "three\n", "{read:?}");
}

#[test]
fn git_credential_libsecret_stores_and_reads() {
    let Some(helper) = [
        "/usr/lib/git-core/git-credential-libsecret",
        "/usr/libexec/git-core/git-credential-libsecret",
    ]
    .into_iter()
    .find(|path| Path::new(path).exists()) else {
        eprintln!("skipped: git-credential-libsecret is not installed");
        return;
    };
    let rig = Rig::start("git");
    let run = |action: &str, input: &str| rig.run(Command::new(helper).arg(action), input);

    let request = "protocol=https\nhost=example.com\n\n";
    let stored = run(
        "store",
        "protocol=https\nhost=example.com\nusername=ada\npassword=tok-1\n\n",
    );
    assert!(stored.status.success(), "{stored:?}");
    // A packaged program keeps its identity from one process to the next:
    // what it stored it reads back without a prompt.
    let got = run("get", request);
    assert_eq!(
        String::from_utf8_lossy(&got.stdout),
        "username=ada\npassword=tok-1\n",
        "{got:?}"
    );
    run(
        "store",
        "protocol=https\nhost=example.com\nusername=ada\npassword=tok-2\n\n",
    );
    let got = run("get", request);
    assert!(String::from_utf8_lossy(&got.stdout).contains("password=tok-2"));
    run(
        "erase",
        "protocol=https\nhost=example.com\nusername=ada\npassword=tok-2\n\n",
    );
    let got = run("get", request);
    assert!(got.stdout.is_empty(), "{got:?}");
    assert!(rig.stub.seen().is_empty(), "git's helper should never ask");
}

fn personal(rig: &mut Rig) -> Id {
    rig.open();
    let Reply::Item(item) = rig
        .admin
        .call(Call::CreatePersonal(CreateItem {
            collection: CollectionRef::Alias("default".into()),
            label: "My token".into(),
            attrs: BTreeMap::from([("vaultd:kind".into(), "token".into())]),
            secret: Secret::from("demo-token"),
            content_type: "text/plain".into(),
            replace: false,
        }))
        .unwrap()
    else {
        panic!()
    };
    assert!(item.meta.unwrap().owner.is_none());
    item.id
}

fn personal_target(rig: &mut Rig, id: Id) -> vaultd_proto::PersonalTarget {
    let Reply::Item(item) = rig.admin.call(Call::GetItem(ById { id })).unwrap() else {
        panic!()
    };
    vaultd_proto::PersonalTarget {
        id,
        revision: item.revision.unwrap(),
    }
}

fn lookups(rig: &mut Rig) -> vaultd_proto::LookupStatus {
    let Reply::Lookups(status) = rig
        .admin
        .call(Call::Lookup(vaultd_proto::LookupCall::Status))
        .unwrap()
    else {
        panic!()
    };
    status
}

#[test]
fn detect_connect_retry_and_disconnect() {
    use vaultd_proto::LookupCall::*;
    let mut rig = Rig::start("detect-connect");
    let item = personal(&mut rig);
    let target = personal_target(&mut rig, item);
    let alpha = rig.program("alpha");
    let beta = rig.program("beta");
    let run = |rig: &Rig, exe: &Path, who: &str| {
        rig.run(
            Command::new(exe).args(["lookup", "service=example-private-lookup", who]),
            "",
        )
    };
    rig.admin
        .call(Call::Lookup(Listen {
            exe: alpha.display().to_string(),
        }))
        .unwrap();
    assert_eq!(run(&rig, &beta, "user=").status.code(), Some(3));
    let Reply::Lookups(s) = rig.admin.call(Call::Lookup(Status)).unwrap() else {
        panic!()
    };
    assert!(s.observed.is_empty());
    assert_eq!(run(&rig, &alpha, "user=").status.code(), Some(3));
    let Reply::Lookups(s) = rig.admin.call(Call::Lookup(Status)).unwrap() else {
        panic!()
    };
    assert_eq!(s.observed.len(), 1);
    let q = &s.observed[0];
    assert_eq!(q.attrs.get("user").unwrap(), "");
    let (mut second, _) = vaultd_proto::Client::connect(&rig.socket, "second").unwrap();
    assert!(second.call(Call::Lookup(Status)).is_err());
    second
        .call(Call::Authenticate(vaultd_proto::Authenticate {
            password: Secret::from("pw"),
        }))
        .unwrap();
    let connect = || {
        Call::Lookup(Connect {
            observation: q.id,
            target,
            read: Some(Lifetime::Once),
        })
    };
    assert!(second.call(connect()).is_err());
    rig.admin.call(connect()).unwrap();
    assert!(rig.admin.call(connect()).is_err());
    assert_eq!(run(&rig, &alpha, "user=different").status.code(), Some(3));
    assert_eq!(run(&rig, &beta, "user=").status.code(), Some(3));
    assert_eq!(run(&rig, &alpha, "user=").stdout, b"demo-token");
    let Reply::Lookups(s) = rig.admin.call(Call::Lookup(Status)).unwrap() else {
        panic!()
    };
    assert_eq!(s.connections[0].releases, 1);
    let Reply::Grants(g) = rig.admin.call(Call::ListGrants).unwrap() else {
        panic!()
    };
    assert!(g.is_empty());
    rig.admin
        .call(Call::Lookup(Grant {
            connection: q.id,
            target,
            read: Lifetime::Session,
        }))
        .unwrap();
    assert_eq!(run(&rig, &alpha, "user=").stdout, b"demo-token");
    rig.admin.call(Call::Lock).unwrap();
    rig.open();
    assert_eq!(lookups(&mut rig).connections[0].lookup, *q);
    let Reply::Grants(g) = rig.admin.call(Call::ListGrants).unwrap() else {
        panic!()
    };
    assert!(g.is_empty());
    let Reply::Grant(_) = rig
        .admin
        .call(Call::AddGrant(vaultd_proto::AddGrant {
            exe: alpha.display().to_string(),
            object: vaultd_proto::ObjectMatch::Item(item),
            ops: vaultd_proto::Ops::READ,
        }))
        .unwrap()
    else {
        panic!()
    };
    rig.admin
        .call(Call::Lookup(Disconnect {
            connection: q.id,
            revoke: None,
        }))
        .unwrap();
    assert!(lookups(&mut rig).connections.is_empty());
    let Reply::Grants(g) = rig.admin.call(Call::ListGrants).unwrap() else {
        panic!()
    };
    assert_eq!(g.len(), 1);
    assert!(!format!("{:?}", rig.audit()).contains("example-private-lookup"));
}

#[test]
fn connected_lookup_never_shadows_a_real_credential() {
    use vaultd_proto::LookupCall::*;
    let mut rig = Rig::start("lookup-conflict");
    let item = personal(&mut rig);
    let target = personal_target(&mut rig, item);
    let app = rig.program("lookup-app");
    let request = |rig: &Rig| rig.run(Command::new(&app).args(["lookup", "service=late"]), "");
    rig.admin
        .call(Call::Lookup(Listen {
            exe: app.display().to_string(),
        }))
        .unwrap();
    assert_eq!(request(&rig).status.code(), Some(3));
    let observation = lookups(&mut rig).observed[0].id;
    let connect = || {
        Call::Lookup(Connect {
            observation,
            target,
            read: Some(Lifetime::Once),
        })
    };
    let add = |rig: &mut Rig| {
        let Reply::Item(it) = rig
            .admin
            .call(Call::CreateItem(CreateItem {
                collection: CollectionRef::Alias("default".into()),
                label: "Existing login".into(),
                attrs: BTreeMap::from([("service".into(), "late".into())]),
                secret: Secret::from("other-token"),
                content_type: "text/plain".into(),
                replace: false,
            }))
            .unwrap()
        else {
            panic!()
        };
        it.id
    };
    let id = add(&mut rig);
    assert!(rig.admin.call(connect()).is_err());
    assert!(lookups(&mut rig).connections.is_empty());
    rig.admin.call(Call::DeleteItem(ById { id })).unwrap();
    rig.admin.call(connect()).unwrap();
    let id = add(&mut rig);
    let conflict = request(&rig);
    assert!(!conflict.status.success());
    assert!(conflict.stdout.is_empty());
    let status = lookups(&mut rig);
    assert!(status.connections[0].conflict);
    assert_eq!(status.connections[0].releases, 0);
    rig.admin.call(Call::DeleteItem(ById { id })).unwrap();
    assert_eq!(request(&rig).stdout, b"demo-token");
    assert!(!lookups(&mut rig).connections[0].conflict);
}

#[test]
fn github_cli_discovers_personal_token() {
    use vaultd_proto::LookupCall::*;
    let gh = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|d| d.join("gh"))
        .find(|p| p.is_file());
    let Some(gh) = gh else {
        assert!(
            std::env::var_os("VAULTD_REQUIRE_INTEGRATIONS").is_none(),
            "CI requires gh"
        );
        return;
    };
    let mut rig = Rig::start("lookup-gh");
    let item = personal(&mut rig);
    let target = personal_target(&mut rig, item);
    rig.admin
        .call(Call::Lookup(Listen {
            exe: gh.display().to_string(),
        }))
        .unwrap();
    let run = |rig: &Rig| {
        rig.run(
            Command::new(&gh)
                .env_clear()
                .env("HOME", &rig.dir)
                .env("GH_CONFIG_DIR", &rig.dir)
                .env("GH_NO_UPDATE_NOTIFIER", "1")
                .args(["auth", "token", "--hostname", "github.com"]),
            "",
        )
    };
    let miss = run(&rig);
    assert!(!miss.status.success());
    let Reply::Lookups(s) = rig.admin.call(Call::Lookup(Status)).unwrap() else {
        panic!()
    };
    let q = s
        .observed
        .first()
        .unwrap_or_else(|| panic!("no search: {}", String::from_utf8_lossy(&miss.stderr)));
    rig.admin
        .call(Call::Lookup(Connect {
            observation: q.id,
            target,
            read: Some(Lifetime::Once),
        }))
        .unwrap();
    let retry = run(&rig);
    assert!(
        retry.status.success(),
        "{}",
        String::from_utf8_lossy(&retry.stderr)
    );
    assert_eq!(retry.stdout, b"demo-token\n");
    assert_eq!(lookups(&mut rig).connections[0].releases, 1);
}

#[test]
fn lookup_limits_rotation_and_cleanup() {
    use vaultd_proto::{EditPersonal, LookupCall::*};
    let mut rig = Rig::start("lookup-rotation");
    let item = personal(&mut rig);
    let target = personal_target(&mut rig, item);
    let alpha = rig.program("alpha");
    let run = |rig: &Rig| {
        rig.run(
            Command::new(&alpha).args(["lookup", "service=test-rotate", "account="]),
            "",
        )
    };
    let listen = || {
        Call::Lookup(Listen {
            exe: alpha.display().to_string(),
        })
    };
    rig.admin.call(listen()).unwrap();
    let _ = rig.run(
        Command::new(&alpha).args(["lookup", "xdg:schema=chrome_libsecret_os_crypt_password_v2"]),
        "",
    );
    assert!(lookups(&mut rig).observed.is_empty());
    assert_eq!(run(&rig).status.code(), Some(3));
    let observation = lookups(&mut rig).observed[0].id;
    let connect = |observation| {
        Call::Lookup(Connect {
            observation,
            target,
            read: Some(Lifetime::Persistent),
        })
    };
    rig.admin.call(Call::Lookup(Stop)).unwrap();
    assert!(rig.admin.call(connect(observation)).is_err());
    rig.admin.call(listen()).unwrap();
    assert_eq!(run(&rig).status.code(), Some(3));
    let observation = lookups(&mut rig).observed[0].id;
    rig.admin.call(connect(observation)).unwrap();
    rig.admin.call(Call::Lock).unwrap();
    rig.open();
    assert_eq!(run(&rig).stdout, b"demo-token");
    let Reply::Grants(g) = rig.admin.call(Call::ListGrants).unwrap() else {
        panic!()
    };
    assert_eq!(g.len(), 1);
    let edit = |target, value: Option<&str>, keep| {
        Call::EditPersonal(EditPersonal {
            target,
            detail: None,
            label: "renamed".into(),
            value: value.map(Secret::from),
            keep,
        })
    };
    rig.admin.call(edit(target, None, vec![])).unwrap();
    assert_eq!(run(&rig).stdout, b"demo-token");
    assert!(rig.admin.call(edit(target, Some("stale"), vec![])).is_err());
    let target = personal_target(&mut rig, item);
    rig.admin
        .call(edit(target, Some("updated"), vec![g[0].id]))
        .unwrap();
    assert_eq!(run(&rig).stdout, b"updated");
    let target = personal_target(&mut rig, item);
    assert!(
        rig.admin
            .call(edit(target, Some("stale"), vec![g[0].id]))
            .is_err()
    );
    assert_eq!(run(&rig).stdout, b"updated");
    rig.admin
        .call(edit(target, Some("replaced"), vec![]))
        .unwrap();
    let Reply::Grants(g) = rig.admin.call(Call::ListGrants).unwrap() else {
        panic!()
    };
    assert!(g.is_empty());
    rig.stub.will(&[Answer::Deny]);
    assert!(run(&rig).stdout.is_empty());
    assert_eq!(lookups(&mut rig).connections[0].releases, 0);
    rig.admin.call(Call::DeleteItem(ById { id: item })).unwrap();
    rig.admin.call(Call::Lock).unwrap();
    rig.open();
    assert!(lookups(&mut rig).connections.is_empty());
    assert_eq!(run(&rig).status.code(), Some(3));
}

#[test]
fn failed_route_edits_leave_no_live_or_persisted_changes() {
    use vaultd_proto::LookupCall::*;
    let mut rig = Rig::start("review-rollback");
    let item = personal(&mut rig);
    let target = personal_target(&mut rig, item);
    let app = rig.program("lookup-app");
    rig.admin
        .call(Call::Lookup(Listen {
            exe: app.display().to_string(),
        }))
        .unwrap();
    let result = rig.run(Command::new(&app).args(["lookup", "service=late"]), "");
    assert_eq!(result.status.code(), Some(3));
    let observation = lookups(&mut rig).observed[0].id;
    let db = rusqlite::Connection::open(rig.dir.join("data/store.db")).unwrap();
    db.execute_batch("CREATE TRIGGER fail_lookup BEFORE INSERT ON sealed WHEN new.name='lookup-connections-v1' BEGIN SELECT RAISE(ABORT, 'injected lookup write failure'); END;").unwrap();
    let op = rig.admin.call(Call::Lookup(Connect {
        observation,
        target,
        read: None,
    }));
    assert!(op.is_err());
    assert!(lookups(&mut rig).connections.is_empty());
    db.execute_batch("DROP TRIGGER fail_lookup").unwrap();
    rig.admin
        .call(Call::Lookup(Connect {
            observation,
            target,
            read: None,
        }))
        .unwrap();
    let connection = lookups(&mut rig).connections[0].lookup.id;
    db.execute_batch("CREATE TRIGGER fail_lookup BEFORE INSERT ON sealed WHEN new.name='lookup-connections-v1' BEGIN SELECT RAISE(ABORT, 'injected lookup write failure'); END;").unwrap();
    assert!(
        rig.admin
            .call(Call::Lookup(Disconnect {
                connection,
                revoke: None
            }))
            .is_err()
    );
    assert!(rig.admin.call(Call::DeletePersonal(target)).is_err());
    assert_eq!(lookups(&mut rig).connections.len(), 1);
    db.execute_batch("DROP TRIGGER fail_lookup").unwrap();
    rig.admin.call(Call::Lock).unwrap();
    rig.open();
    assert_eq!(lookups(&mut rig).connections[0].lookup.id, connection);
    rig.admin
        .call(Call::Lookup(Disconnect {
            connection,
            revoke: None,
        }))
        .unwrap();
    assert!(lookups(&mut rig).connections.is_empty());
}

#[test]
fn check_and_unlock_both_reject_damaged_routes() {
    use vaultd_proto::LookupCall::*;
    let mut rig = Rig::start("review-check-aliases");
    let item = personal(&mut rig);
    let target = personal_target(&mut rig, item);
    let app = rig.program("alias-app");
    rig.admin
        .call(Call::Lookup(Listen {
            exe: app.display().to_string(),
        }))
        .unwrap();
    let result = rig.run(Command::new(&app).args(["lookup", "service=demo"]), "");
    assert_eq!(result.status.code(), Some(3));
    let observation = lookups(&mut rig).observed[0].id;
    rig.admin
        .call(Call::Lookup(Connect {
            observation,
            target,
            read: None,
        }))
        .unwrap();
    let db = rusqlite::Connection::open(rig.dir.join("data/store.db")).unwrap();
    assert_eq!(
        db.execute(
            "UPDATE sealed SET ct=x'00' WHERE name='lookup-connections-v1'",
            []
        )
        .unwrap(),
        1
    );
    let Reply::Check(report) = rig.admin.call(Call::Check).unwrap() else {
        panic!("no check result")
    };
    rig.admin.call(Call::Lock).unwrap();
    let reopened = rig.admin.call(Call::Unlock(Unlock {
        credential: Credential::Password(Secret::from("pw")),
    }));
    assert!(reopened.is_err());
    assert!(!report.ok);
}

#[test]
fn route_changes_roll_back_with_the_audit_record_and_commit() {
    use vaultd_proto::LookupCall::*;
    let mut rig = Rig::start("route-faults");
    let item = personal(&mut rig);
    let target = personal_target(&mut rig, item);
    let app = rig.program("route-app");
    let db = rusqlite::Connection::open(rig.dir.join("data/store.db")).unwrap();
    db.execute_batch(
        "CREATE TABLE parent(id INTEGER PRIMARY KEY);
        CREATE TABLE child(id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);",
    )
    .unwrap();
    let observe = |rig: &mut Rig| {
        rig.admin
            .call(Call::Lookup(Listen {
                exe: app.display().to_string(),
            }))
            .unwrap();
        assert_eq!(
            rig.run(Command::new(&app).args(["lookup", "service=late"]), "")
                .status
                .code(),
            Some(3)
        );
        lookups(rig).observed[0].id
    };
    let connect = |observation| {
        Call::Lookup(Connect {
            observation,
            target,
            read: None,
        })
    };
    for fault in [
        "SELECT RAISE(ABORT,'audit failure')",
        "INSERT INTO child VALUES(1)",
    ] {
        let inject = || {
            db.execute_batch(&format!(
                "CREATE TRIGGER fail_log BEFORE INSERT ON audit BEGIN {fault}; END;"
            ))
            .unwrap()
        };
        let recover = |rig: &mut Rig| {
            db.execute_batch("DROP TRIGGER fail_log").unwrap();
            assert_eq!(rig.state(), StoreState::Locked);
            rig.open();
        };
        let observation = observe(&mut rig);
        inject();
        assert!(rig.admin.call(connect(observation)).is_err());
        recover(&mut rig);
        assert!(lookups(&mut rig).connections.is_empty());
        let observation = observe(&mut rig);
        rig.admin.call(connect(observation)).unwrap();
        let connection = lookups(&mut rig).connections[0].lookup.id;
        let disconnect = || {
            Call::Lookup(Disconnect {
                connection,
                revoke: None,
            })
        };
        for op in [disconnect(), Call::DeletePersonal(target)] {
            inject();
            assert!(rig.admin.call(op).is_err());
            recover(&mut rig);
            assert_eq!(lookups(&mut rig).connections[0].lookup.id, connection);
        }
        rig.admin.call(disconnect()).unwrap();
    }
}
