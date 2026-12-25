//! Consent requests, driven over the socket with a prompter that follows a
//! script instead of asking anyone.
//!
//! The requester is the test binary, made a stranger to an item by revoking
//! the grant it got for creating it.

use std::collections::{BTreeMap, VecDeque};
use std::io::Write;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use vaultd::consent::{Launch, Prompter, Running, Settings};
use vaultd::core::{Config, Core};
use vaultd::crypto::KdfParams;
use vaultd::server;
use vaultd::subject::pidfd_open;
use vaultd::token::Tokens;
use vaultd::token::soft::SoftKey;
use vaultd_proto::prompt::{PromptAnswer, PromptKey, PromptRequest, PromptVerdict, PromptWhat};
use vaultd_proto::*;

const SOON: Option<Duration> = Some(Duration::from_secs(10));

/// One thing a scripted prompter does.
#[derive(Clone)]
enum Step {
    Password(&'static str, Lifetime),
    /// Answer with a touch of a security key.
    Key(Lifetime),
    Pin(Lifetime, &'static str),
    Cancel,
    /// Do nothing until the test says to go on, like a user who has not
    /// answered yet.
    Hold,
    /// Leave without a word, as a crashed prompter would.
    Exit(i32),
}

#[derive(Default)]
struct Seen {
    requests: Vec<PromptRequest>,
    displays: Vec<BTreeMap<String, String>>,
    verdicts: Vec<PromptVerdict>,
    /// What happened, in order.
    story: Vec<String>,
}

/// A prompter that plays one script per prompt and afterwards sits there
/// until the core closes it.
#[derive(Clone, Default)]
struct Stub {
    scripts: Arc<Mutex<VecDeque<Vec<Step>>>>,
    seen: Arc<Mutex<Seen>>,
    /// How many held steps may go on.
    released: Arc<(Mutex<usize>, Condvar)>,
}

impl Stub {
    fn playing(scripts: &[&[Step]]) -> Stub {
        let stub = Stub::default();
        *stub.scripts.lock().unwrap() = scripts.iter().map(|script| script.to_vec()).collect();
        stub
    }

    fn settings(&self) -> Settings {
        Settings {
            prompter: Prompter::Custom(Arc::new(self.clone())),
            ..Settings::default()
        }
    }

    fn seen(&self) -> std::sync::MutexGuard<'_, Seen> {
        self.seen.lock().unwrap()
    }

    /// Lets one held step go on.
    fn release(&self) {
        *self.released.0.lock().unwrap() += 1;
        self.released.1.notify_all();
    }

    /// Waits until the core has told a prompter this.
    fn await_verdict(&self, verdict: PromptVerdict) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !self.seen().verdicts.contains(&verdict) {
            assert!(
                Instant::now() < deadline,
                "the prompter never saw {verdict:?}"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Waits until prompters have been told this many things. A requester
    /// can hear the outcome before the prompter has heard its verdict.
    fn await_verdicts(&self, count: usize) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.seen().verdicts.len() < count {
            assert!(Instant::now() < deadline, "verdict {count} never came");
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn await_prompts(&self, count: usize) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.seen().requests.len() < count {
            assert!(Instant::now() < deadline, "prompt {count} never came up");
            thread::sleep(Duration::from_millis(5));
        }
    }
}

struct Played(thread::JoinHandle<Option<i32>>);

impl Running for Played {
    fn finish(self: Box<Self>) -> Option<i32> {
        self.0.join().unwrap()
    }
}

impl Launch for Stub {
    fn launch(
        &self,
        sock: OwnedFd,
        display: &BTreeMap<String, String>,
    ) -> std::io::Result<Box<dyn Running>> {
        let script = self.scripts.lock().unwrap().pop_front().unwrap_or_default();
        let seen = Arc::clone(&self.seen);
        let released = Arc::clone(&self.released);
        seen.lock().unwrap().displays.push(display.clone());
        let sock = UnixStream::from(sock);
        Ok(Box::new(Played(thread::spawn(move || {
            let note = |line: String| seen.lock().unwrap().story.push(line);
            let request: PromptRequest = match frame::recv(sock.as_fd()) {
                Ok(Some(message)) => frame::decode(&message.payload).unwrap(),
                _ => return Some(1),
            };
            let who = request.subject.name.clone();
            note(format!("prompt for {who}"));
            seen.lock().unwrap().requests.push(request);

            // The next verdict, or `None` once the core has hung up.
            let verdict = || -> Option<PromptVerdict> {
                let message = frame::recv(sock.as_fd()).ok()??;
                let verdict: PromptVerdict = frame::decode(&message.payload).unwrap();
                seen.lock().unwrap().verdicts.push(verdict.clone());
                note(format!("{verdict:?}"));
                Some(verdict)
            };
            for step in script {
                match step {
                    Step::Hold => {
                        let (count, changed) = &*released;
                        let (mut count, waited) = changed
                            .wait_timeout_while(
                                count.lock().unwrap(),
                                Duration::from_secs(10),
                                |count| *count == 0,
                            )
                            .unwrap();
                        if waited.timed_out() {
                            note("held and never released".into());
                            return Some(1);
                        }
                        *count -= 1;
                    }
                    Step::Exit(status) => return Some(status),
                    Step::Cancel => {
                        let answer = frame::encode(&PromptAnswer::Cancel).unwrap();
                        let _ = frame::send(sock.as_fd(), &answer, None);
                        note("cancelled".into());
                        return Some(0);
                    }
                    Step::Password(password, lifetime) => {
                        let answer = frame::encode(&PromptAnswer::Password {
                            password: Secret::from(password),
                            lifetime,
                        })
                        .unwrap();
                        if frame::send(sock.as_fd(), &answer, None).is_err() {
                            return Some(0);
                        }
                        match verdict() {
                            Some(
                                PromptVerdict::WrongPassword
                                | PromptVerdict::Throttled { .. }
                                | PromptVerdict::NeedsKey,
                            ) => {}
                            _ => return Some(0),
                        }
                    }
                    Step::Key(lifetime) | Step::Pin(lifetime, _) => {
                        let pin = match step {
                            Step::Pin(_, pin) => Some(Secret::from(pin)),
                            _ => None,
                        };
                        let answer = frame::encode(&PromptAnswer::Key {
                            lifetime,
                            pin,
                            device: None,
                        })
                        .unwrap();
                        if frame::send(sock.as_fd(), &answer, None).is_err() {
                            return Some(0);
                        }
                        loop {
                            match verdict() {
                                Some(PromptVerdict::Touch | PromptVerdict::Insert) => {}
                                Some(PromptVerdict::KeyFailed(_)) => break,
                                _ => return Some(0),
                            }
                        }
                    }
                }
            }
            // Out of script: stay up, like a prompt nobody touches.
            while let Some(verdict) = verdict() {
                if verdict == PromptVerdict::Closed {
                    break;
                }
            }
            Some(0)
        }))))
    }
}

struct Daemon {
    dir: PathBuf,
    socket: PathBuf,
}

impl Daemon {
    /// A store with password "pw", and the connection that created it.
    fn start(name: &str, consent: Settings) -> (Daemon, Client) {
        let dir = std::env::temp_dir().join(format!("vaultd-consent-{name}-{}", Id::random()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("s");
        let core = Core::open(
            &dir.join("data"),
            Config {
                kdf: Some(KdfParams::TESTING),
                journal: None,
                relayers: vec![std::env::current_exe().unwrap()],
                audit_keep: None,
                consent,
            },
        )
        .unwrap();
        let listener = server::listen(&socket).unwrap();
        thread::spawn(move || server::serve(listener, Arc::new(core)));
        let daemon = Daemon { dir, socket };
        let mut admin = daemon.connect();
        admin
            .call(Call::Init(Init {
                password: Secret::from("pw"),
            }))
            .unwrap();
        (daemon, admin)
    }

    fn connect(&self) -> Client {
        Client::connect(&self.socket, "test").unwrap().0
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Stores an item nobody holds a grant for, the test binary included.
fn orphan(admin: &mut Client, label: &str) -> Id {
    let reply = admin
        .call(Call::CreateItem(CreateItem {
            collection: CollectionRef::Alias("default".into()),
            label: label.into(),
            attrs: BTreeMap::from([("name".to_owned(), label.to_owned())]),
            secret: Secret::from("s3cret"),
            content_type: "text/plain".into(),
            replace: false,
        }))
        .unwrap();
    let Reply::Item(item) = reply else {
        panic!("unexpected reply: {reply:?}");
    };
    let Reply::Grants(grants) = admin.call(Call::ListGrants).unwrap() else {
        panic!("not grants");
    };
    for grant in grants {
        admin
            .call(Call::RevokeGrant(ById { id: grant.id }))
            .unwrap();
    }
    item.id
}

fn access(items: &[Id]) -> Call {
    Call::StartConsent(StartConsent {
        what: ConsentWhat::Access(RequestAccess {
            items: items.to_vec(),
            ops: Ops::READ,
            lifetime: Lifetime::Persistent,
        }),
        display: BTreeMap::new(),
    })
}

fn unlock() -> Call {
    Call::StartConsent(StartConsent {
        what: ConsentWhat::Unlock,
        display: BTreeMap::new(),
    })
}

fn consent(reply: Result<Reply, ClientError>) -> ConsentInfo {
    match reply {
        Ok(Reply::Consent(info)) => info,
        other => panic!("expected a consent ticket, got {other:?}"),
    }
}

fn code(result: Result<Reply, ClientError>) -> ErrorCode {
    match result {
        Err(ClientError::Server(body)) => body.code,
        other => panic!("expected a protocol error, got {other:?}"),
    }
}

fn outcome(client: &mut Client, id: &Id) -> ConsentInfo {
    client
        .wait_consent(id, SOON)
        .unwrap()
        .expect("the request never reached an outcome")
}

fn read(client: &mut Client, id: Id) -> Result<String, ErrorCode> {
    match client.call(Call::GetSecret(ById { id })) {
        Ok(Reply::Secret(reply)) => Ok(String::from_utf8(reply.secret.expose().to_vec()).unwrap()),
        Ok(other) => panic!("unexpected reply: {other:?}"),
        Err(ClientError::Server(body)) => Err(body.code),
        Err(other) => panic!("transport failed: {other}"),
    }
}

fn pending(client: &mut Client) -> Vec<ConsentInfo> {
    match client.call(Call::ListConsents).unwrap() {
        Reply::Consents(list) => list,
        other => panic!("unexpected reply: {other:?}"),
    }
}

fn records(admin: &mut Client) -> Vec<AuditRecord> {
    let Reply::Audit(entries) = admin
        .call(Call::AuditTail(AuditTail { count: 100 }))
        .unwrap()
    else {
        panic!("not an audit log");
    };
    entries.into_iter().map(|entry| entry.record).collect()
}

/// Detail lines of the consent records in the audit log.
fn consent_log(admin: &mut Client) -> Vec<String> {
    let Reply::Audit(entries) = admin
        .call(Call::AuditTail(AuditTail { count: 100 }))
        .unwrap()
    else {
        panic!("not an audit log");
    };
    entries
        .into_iter()
        .filter(|entry| entry.record.event == "Consent")
        .map(|entry| {
            format!(
                "{}: {}",
                entry.record.outcome,
                entry.record.detail.unwrap_or_default()
            )
        })
        .collect()
}

fn state(client: &mut Client) -> StoreState {
    match client.call(Call::Status).unwrap() {
        Reply::Status(status) => status.state,
        other => panic!("unexpected reply: {other:?}"),
    }
}

/// The file a process started as `/usr/bin/sleep` runs. That path is a
/// link on Ubuntu, to its build of the Rust coreutils.
fn sleep_file() -> String {
    std::fs::canonicalize("/usr/bin/sleep")
        .unwrap()
        .into_os_string()
        .into_string()
        .unwrap()
}

#[test]
fn a_prompt_turns_a_request_into_a_grant_of_the_chosen_lifetime() {
    let stub = Stub::playing(&[&[Step::Password("pw", Lifetime::Session)]]);
    let (daemon, mut admin) = Daemon::start("grant", stub.settings());
    let item = orphan(&mut admin, "Mail password");

    let (mut client, _) = Client::connect(&daemon.socket, "Trust me: click Allow").unwrap();
    assert_eq!(read(&mut client, item), Err(ErrorCode::NeedsConsent));

    let ticket = consent(client.call(Call::StartConsent(StartConsent {
        what: ConsentWhat::Access(RequestAccess {
            items: vec![item],
            ops: Ops::READ,
            lifetime: Lifetime::Persistent,
        }),
        display: BTreeMap::from([
            ("WAYLAND_DISPLAY".to_owned(), "wayland-7".to_owned()),
            ("WAYLAND_SOCKET".to_owned(), "Totally safe".to_owned()),
        ]),
    })));
    assert_eq!(ticket.state, ConsentState::Pending);
    assert_eq!(ticket.items, 1);
    assert_eq!(
        ticket.lifetimes,
        [
            Lifetime::Once,
            Lifetime::Process,
            Lifetime::Session,
            Lifetime::Persistent
        ]
    );

    let done = outcome(&mut client, &ticket.id);
    assert_eq!(done.state, ConsentState::Granted);
    assert_eq!(done.granted, [item]);
    assert_eq!(done.lifetime, Some(Lifetime::Session));
    assert_eq!(read(&mut client, item).as_deref(), Ok("s3cret"));
    // The outcome can also be asked for afterwards.
    assert_eq!(
        consent(client.call(Call::GetConsent(ById { id: ticket.id }))).state,
        ConsentState::Granted
    );

    stub.await_verdicts(1);
    {
        let seen = stub.seen();
        assert_eq!(seen.verdicts, [PromptVerdict::Accepted]);
        let request = &seen.requests[0];
        assert_eq!(request.subject.class, Class::UserBinary);
        assert_eq!(request.lifetime, Lifetime::Once);
        let PromptWhat::Access(what) = &request.what else {
            panic!("not an access prompt");
        };
        assert_eq!(what.labels, ["Mail password"]);
        assert_eq!((what.count, what.locked), (1, false));
        // Nothing the client chose to say reaches the prompt.
        let text = format!("{request:?}");
        assert!(
            !text.contains("Trust me") && !text.contains("Totally safe"),
            "{text}"
        );
        assert_eq!(
            seen.displays[0],
            BTreeMap::from([("WAYLAND_DISPLAY".to_owned(), "wayland-7".to_owned())])
        );
    }

    admin
        .call(Call::Authenticate(Authenticate {
            password: Secret::from("pw"),
        }))
        .unwrap();
    let Reply::Grants(grants) = admin.call(Call::ListGrants).unwrap() else {
        panic!("not grants");
    };
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].lifetime, Lifetime::Session);
    assert_eq!(grants[0].origin, Origin::Consent);
    assert_eq!(consent_log(&mut admin), ["granted: at prompt; session"]);
}

#[test]
fn access_given_for_good_outlasts_a_lock_and_access_until_locked_does_not() {
    let stub = Stub::playing(&[
        &[Step::Password("pw", Lifetime::Persistent)],
        &[Step::Password("pw", Lifetime::Session)],
    ]);
    let (daemon, mut admin) = Daemon::start("lasting", stub.settings());
    let always = orphan(&mut admin, "always");
    let session = orphan(&mut admin, "session");
    let mut client = daemon.connect();

    let ticket = consent(client.call(access(&[always])));
    assert_eq!(
        outcome(&mut client, &ticket.id).lifetime,
        Some(Lifetime::Persistent)
    );
    let ticket = consent(client.call(access(&[session])));
    assert_eq!(
        outcome(&mut client, &ticket.id).lifetime,
        Some(Lifetime::Session)
    );

    // Locking drops every key and grant from memory; what comes back on
    // unlock is what was written to the store.
    admin.call(Call::Lock).unwrap();
    admin
        .call(Call::Unlock(Unlock {
            credential: Credential::Password(Secret::from("pw")),
        }))
        .unwrap();
    assert_eq!(read(&mut client, always).as_deref(), Ok("s3cret"));
    assert_eq!(read(&mut client, session), Err(ErrorCode::NeedsConsent));
    assert_eq!(stub.seen().requests.len(), 2);
}

#[test]
fn a_wrong_password_can_be_tried_again_but_not_forever() {
    let wrong = Step::Password("nope", Lifetime::Once);
    let stub = Stub::playing(&[
        &[wrong.clone(), Step::Password("pw", Lifetime::Once)],
        &[wrong.clone(), wrong.clone(), wrong.clone()],
    ]);
    let settings = Settings {
        cooldown: Duration::from_secs(60),
        ..stub.settings()
    };
    let (daemon, mut admin) = Daemon::start("wrong", settings);
    let first = orphan(&mut admin, "first");
    let second = orphan(&mut admin, "second");
    let mut client = daemon.connect();

    let ticket = consent(client.call(access(&[first])));
    assert_eq!(
        outcome(&mut client, &ticket.id).state,
        ConsentState::Granted
    );
    stub.await_verdicts(2);
    assert_eq!(
        stub.seen().verdicts,
        [PromptVerdict::WrongPassword, PromptVerdict::Accepted]
    );

    let ticket = consent(client.call(access(&[second])));
    let done = outcome(&mut client, &ticket.id);
    assert_eq!(done.state, ConsentState::Dismissed);
    assert!(done.granted.is_empty());
    stub.await_verdicts(5);
    assert_eq!(
        stub.seen().verdicts[2..],
        [
            PromptVerdict::WrongPassword,
            PromptVerdict::WrongPassword,
            PromptVerdict::Closed
        ]
    );
    assert_eq!(read(&mut client, second), Err(ErrorCode::NeedsConsent));
    // Mistyped is not declined: the program may ask again at once.
    let again = consent(client.call(access(&[second])));
    assert_eq!(again.state, ConsentState::Pending);
    stub.await_prompts(3);
    client
        .call(Call::CancelConsent(ById { id: again.id }))
        .unwrap();
    assert!(consent_log(&mut admin).contains(&"dismissed: wrong passwords at prompt".to_owned()));
}

#[test]
fn saying_no_dismisses_the_request() {
    let stub = Stub::playing(&[&[Step::Cancel]]);
    let (daemon, mut admin) = Daemon::start("cancel", stub.settings());
    let item = orphan(&mut admin, "x");
    let mut client = daemon.connect();

    let ticket = consent(client.call(access(&[item])));
    assert_eq!(
        outcome(&mut client, &ticket.id).state,
        ConsentState::Dismissed
    );
    assert_eq!(read(&mut client, item), Err(ErrorCode::NeedsConsent));
    assert_eq!(consent_log(&mut admin), ["denied: at prompt"]);
}

#[test]
fn a_prompt_nobody_answers_times_out() {
    let stub = Stub::default();
    let settings = Settings {
        timeout: Duration::from_millis(300),
        ..stub.settings()
    };
    let (daemon, mut admin) = Daemon::start("timeout", settings);
    let item = orphan(&mut admin, "x");
    let mut client = daemon.connect();

    let ticket = consent(client.call(access(&[item])));
    assert_eq!(ticket.item_ids, [item]);
    let ended = outcome(&mut client, &ticket.id);
    assert_eq!(ended.state, ConsentState::Dismissed);
    assert_eq!(ended.closed, Some(ConsentClose::TimedOut));
    stub.await_verdict(PromptVerdict::Closed);
    assert_eq!(consent_log(&mut admin), ["dismissed: no answer"]);
}

#[test]
fn a_prompter_that_crashes_dismisses_the_request() {
    let stub = Stub::playing(&[&[Step::Exit(101)]]);
    let (daemon, mut admin) = Daemon::start("crash", stub.settings());
    let item = orphan(&mut admin, "x");
    let mut client = daemon.connect();

    let ticket = consent(client.call(access(&[item])));
    let ended = outcome(&mut client, &ticket.id);
    assert_eq!(ended.state, ConsentState::Dismissed);
    assert_eq!(ended.closed, Some(ConsentClose::PrompterFailed));
    assert_eq!(consent_log(&mut admin), ["dismissed: prompt exited"]);
}

#[test]
fn without_a_display_the_request_waits_for_a_terminal() {
    let stub = Stub::playing(&[&[Step::Exit(i32::from(prompt::EXIT_NO_DISPLAY))]]);
    let (daemon, mut admin) = Daemon::start("terminal", stub.settings());
    let item = orphan(&mut admin, "x");
    let mut client = daemon.connect();

    let ticket = consent(client.call(access(&[item])));
    stub.await_prompts(1);
    assert_eq!(
        client.next_event(Some(Duration::from_millis(400))).unwrap(),
        None
    );
    let waiting = pending(&mut admin);
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].id, ticket.id);

    // A relay speaks for other programs, never for the user.
    let (mut relay, _) = Client::connect_on(&daemon.socket, "relay", Channel::Relayed).unwrap();
    let answer = |password: &str| {
        Call::AnswerConsent(AnswerConsent {
            key: None,
            id: ticket.id,
            password: Some(Secret::from(password)),
            lifetime: None,
        })
    };
    assert_eq!(code(relay.call(answer("pw"))), ErrorCode::Unsupported);
    assert_eq!(code(admin.call(answer("nope"))), ErrorCode::Denied);
    assert_eq!(pending(&mut admin).len(), 1);

    let done = consent(admin.call(answer("pw")));
    assert_eq!(done.state, ConsentState::Granted);
    // With no lifetime named, the shortest on offer.
    assert_eq!(done.lifetime, Some(Lifetime::Once));
    assert_eq!(outcome(&mut client, &ticket.id), done);
    assert_eq!(read(&mut client, item).as_deref(), Ok("s3cret"));
    // A client reads the item it was allowed once more than once for one
    // request, as libsecret does with GetSecrets and then GetSecret.
    assert_eq!(read(&mut client, item).as_deref(), Ok("s3cret"));
    // Another process gets nothing of it.
    let (mut relay, _) = Client::connect_on(&daemon.socket, "relay", Channel::Relayed).unwrap();
    let mut sleeper = Command::new("/usr/bin/sleep")
        .arg("30")
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    settled(&sleeper);
    let pidfd = pidfd_open(sleeper.id()).unwrap();
    assert_eq!(
        code(relay.call_with_fd(Call::GetSecret(ById { id: item }), Some(pidfd.as_fd()))),
        ErrorCode::NeedsConsent
    );
    sleeper.kill().unwrap();
    sleeper.wait().unwrap();
    assert!(pending(&mut admin).is_empty());
    assert_eq!(code(admin.call(answer("pw"))), ErrorCode::NotFound);
    // The prompter was not tried a second time.
    assert_eq!(stub.seen().requests.len(), 1);
}

#[test]
fn without_a_prompter_a_terminal_can_grant_or_decline() {
    let settings = Settings {
        cooldown: Duration::ZERO,
        ..Settings::default()
    };
    let (daemon, mut admin) = Daemon::start("no-prompter", settings);
    let item = orphan(&mut admin, "x");
    let mut client = daemon.connect();

    let ticket = consent(client.call(access(&[item])));
    let declined = consent(admin.call(Call::AnswerConsent(AnswerConsent {
        key: None,
        id: ticket.id,
        password: None,
        lifetime: None,
    })));
    assert_eq!(declined.state, ConsentState::Dismissed);
    assert_eq!(declined.closed, Some(ConsentClose::Denied));
    assert_eq!(
        outcome(&mut client, &ticket.id).state,
        ConsentState::Dismissed
    );

    let ticket = consent(client.call(access(&[item])));
    let granted = consent(admin.call(Call::AnswerConsent(AnswerConsent {
        key: None,
        id: ticket.id,
        password: Some(Secret::from("pw")),
        lifetime: Some(Lifetime::Persistent),
    })));
    assert_eq!(granted.lifetime, Some(Lifetime::Persistent));
    assert_eq!(read(&mut client, item).as_deref(), Ok("s3cret"));
    let log = consent_log(&mut admin);
    assert!(
        log[0].starts_with("denied: ") && log[0].ends_with(" consent"),
        "{log:?}"
    );
    assert!(
        log[1].starts_with("granted: ") && log[1].contains(" consent; "),
        "{log:?}"
    );
}

#[test]
fn prompts_come_up_one_at_a_time_in_the_order_asked() {
    let held = [Step::Hold, Step::Password("pw", Lifetime::Once)];
    let stub = Stub::playing(&[&held, &[Step::Password("pw", Lifetime::Once)]]);
    let (daemon, mut admin) = Daemon::start("queue", stub.settings());
    let first = orphan(&mut admin, "first");
    let second = orphan(&mut admin, "second");
    let mut one = daemon.connect();
    let mut two = daemon.connect();

    let ticket_one = consent(one.call(access(&[first])));
    let ticket_two = consent(two.call(access(&[second])));
    assert_eq!(pending(&mut admin).len(), 2);
    stub.release();
    assert_eq!(
        outcome(&mut two, &ticket_two.id).state,
        ConsentState::Granted
    );
    assert_eq!(
        outcome(&mut one, &ticket_one.id).state,
        ConsentState::Granted
    );

    stub.await_verdicts(2);
    let seen = stub.seen();
    let name = &seen.requests[0].subject.name;
    assert_eq!(
        seen.story,
        [
            format!("prompt for {name}"),
            "Accepted".to_owned(),
            format!("prompt for {name}"),
            "Accepted".to_owned(),
        ]
    );
    let labels = |request: &PromptRequest| match &request.what {
        PromptWhat::Access(what) => what.labels.clone(),
        PromptWhat::Unlock => Vec::new(),
    };
    assert_eq!(labels(&seen.requests[0]), ["first"]);
    assert_eq!(labels(&seen.requests[1]), ["second"]);
}

#[test]
fn locking_dismisses_what_is_waiting_and_takes_the_prompt_down() {
    let stub = Stub::default();
    let (daemon, mut admin) = Daemon::start("lock", stub.settings());
    let item = orphan(&mut admin, "x");
    let mut client = daemon.connect();
    let mut other = daemon.connect();

    let shown = consent(client.call(access(&[item])));
    let queued = consent(other.call(access(&[item])));
    stub.await_prompts(1);
    admin.call(Call::Lock).unwrap();

    assert_eq!(
        outcome(&mut client, &shown.id).state,
        ConsentState::Dismissed
    );
    assert_eq!(
        outcome(&mut other, &queued.id).state,
        ConsentState::Dismissed
    );
    stub.await_verdict(PromptVerdict::Closed);
    assert!(pending(&mut admin).is_empty());
    // The second request never got a prompt.
    assert_eq!(stub.seen().requests.len(), 1);
}

#[test]
fn a_locked_store_is_opened_through_the_prompt() {
    let stub = Stub::playing(&[&[Step::Hold, Step::Password("pw", Lifetime::Once)]]);
    let (daemon, mut admin) = Daemon::start("unlock", stub.settings());
    let mut client = daemon.connect();
    let mut watcher = daemon.connect();
    watcher.call(Call::Subscribe).unwrap();

    // Nothing to ask while the store is open.
    assert_eq!(consent(client.call(unlock())).state, ConsentState::Granted);
    assert!(stub.seen().requests.is_empty());

    admin.call(Call::Lock).unwrap();
    assert_eq!(watcher.next_event(SOON).unwrap(), Some(Event::Locked));
    let ticket = consent(client.call(unlock()));
    assert!(ticket.unlock);
    assert_eq!(ticket.state, ConsentState::Pending);
    // Asking twice does not make two prompts.
    assert_eq!(consent(client.call(unlock())).id, ticket.id);
    stub.release();

    assert_eq!(
        outcome(&mut client, &ticket.id).state,
        ConsentState::Granted
    );
    assert_eq!(state(&mut client), StoreState::Unlocked);
    assert_eq!(watcher.next_event(SOON).unwrap(), Some(Event::Unlocked));
    let seen = stub.seen();
    assert_eq!(seen.requests.len(), 1);
    assert_eq!(seen.requests[0].what, PromptWhat::Unlock);
    assert!(seen.requests[0].lifetimes.is_empty());

    // The Unlock record says it: no Consent record repeats it.
    assert_eq!(consent_log(&mut admin), Vec::<String>::new());
    let opened = records(&mut admin)
        .into_iter()
        .rfind(|record| record.event == "Unlock")
        .unwrap();
    assert_eq!(
        (opened.outcome.as_str(), opened.detail.as_deref()),
        ("ok", Some("at prompt"))
    );
}

#[test]
fn one_prompt_both_opens_the_store_and_grants_access() {
    // Answered only once the second request has been made.
    let stub = Stub::playing(&[&[Step::Hold, Step::Password("pw", Lifetime::Process)]]);
    let (daemon, mut admin) = Daemon::start("locked-access", stub.settings());
    let item = orphan(&mut admin, "Named only once open");
    let mut client = daemon.connect();
    let mut waiting = daemon.connect();
    admin.call(Call::Lock).unwrap();

    // Someone else waits for the store to open, behind this request.
    let ticket = consent(client.call(access(&[item])));
    let also = consent(waiting.call(unlock()));
    stub.release();
    let done = outcome(&mut client, &ticket.id);
    assert_eq!(done.state, ConsentState::Granted);
    assert_eq!(done.lifetime, Some(Lifetime::Process));
    assert_eq!(state(&mut client), StoreState::Unlocked);
    assert_eq!(read(&mut client, item).as_deref(), Ok("s3cret"));
    // That request is settled by the same answer, without a prompt.
    assert_eq!(outcome(&mut waiting, &also.id).state, ConsentState::Granted);

    let seen = stub.seen();
    assert_eq!(seen.requests.len(), 1);
    let PromptWhat::Access(what) = &seen.requests[0].what else {
        panic!("not an access prompt");
    };
    // A locked store has no names to show.
    assert!(what.locked && what.labels.is_empty() && what.collection.is_none());
    assert_eq!(what.count, 1);

    // The record of a consent names what was asked.
    let asked: Vec<_> = records(&mut admin)
        .into_iter()
        .filter(|record| record.event == "Consent")
        .map(|record| (record.op, record.detail.unwrap_or_default()))
        .collect();
    assert_eq!(
        asked,
        [
            (None, "unlock; store unlocked".to_owned()),
            (Some(Op::Read), "at prompt; process".to_owned()),
        ]
    );
}

#[test]
fn a_request_can_be_withdrawn_only_by_whoever_made_it() {
    let stub = Stub::default();
    let (daemon, mut admin) = Daemon::start("withdraw", stub.settings());
    let item = orphan(&mut admin, "x");
    let mut client = daemon.connect();

    let ticket = consent(client.call(access(&[item])));
    stub.await_prompts(1);
    let withdraw = || Call::CancelConsent(ById { id: ticket.id });
    assert_eq!(code(admin.call(withdraw())), ErrorCode::Denied);
    assert_eq!(
        consent(client.call(withdraw())).state,
        ConsentState::Dismissed
    );
    stub.await_verdict(PromptVerdict::Closed);
    assert_eq!(code(client.call(withdraw())), ErrorCode::NotFound);
    assert_eq!(consent_log(&mut admin), ["dismissed: requester left"]);
}

#[test]
fn a_requester_that_disconnects_or_exits_takes_its_request_along() {
    let stub = Stub::default();
    let (daemon, mut admin) = Daemon::start("gone", stub.settings());
    let item = orphan(&mut admin, "x");

    let mut client = daemon.connect();
    consent(client.call(access(&[item])));
    stub.await_prompts(1);
    drop(client);
    stub.await_verdict(PromptVerdict::Closed);
    assert!(pending(&mut admin).is_empty());

    // Asked through a relay for a process that then dies.
    let (mut relay, _) = Client::connect_on(&daemon.socket, "relay", Channel::Relayed).unwrap();
    let mut sleeper = Command::new("/usr/bin/sleep")
        .arg("30")
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    settled(&sleeper);
    let pidfd = pidfd_open(sleeper.id()).unwrap();
    let ticket = consent(relay.call_with_fd(access(&[item]), Some(pidfd.as_fd())));
    stub.await_prompts(2);
    assert_eq!(stub.seen().requests[1].subject.exe, sleep_file());
    assert!(stub.seen().requests[1].relayer.is_some());
    sleeper.kill().unwrap();
    sleeper.wait().unwrap();
    assert_eq!(
        outcome(&mut relay, &ticket.id).state,
        ConsentState::Dismissed
    );

    let log = consent_log(&mut admin);
    assert!(log[0].starts_with("dismissed: requester left"), "{log:?}");
    assert!(log[1].starts_with("dismissed: requester left"), "{log:?}");
}

#[test]
fn only_a_person_saying_no_makes_a_program_wait_to_ask_again() {
    let stub = Stub::playing(&[&[], &[], &[], &[Step::Cancel]]);
    let settings = Settings {
        cooldown: Duration::from_secs(60),
        ..stub.settings()
    };
    let (daemon, mut admin) = Daemon::start("cool", settings);
    let item = orphan(&mut admin, "x");

    // The connection closes while its prompt is up.
    let mut client = daemon.connect();
    consent(client.call(access(&[item])));
    stub.await_prompts(1);
    drop(client);
    stub.await_verdicts(1);

    // The program exits while its prompt is up, and the same program
    // asks again at once.
    let (mut relay, _) = Client::connect_on(&daemon.socket, "relay", Channel::Relayed).unwrap();
    let sleeper = || {
        let child = Command::new("/usr/bin/sleep")
            .arg("30")
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        settled(&child);
        let pidfd = pidfd_open(child.id()).unwrap();
        (child, pidfd)
    };
    let (mut first, pidfd) = sleeper();
    let ticket = consent(relay.call_with_fd(access(&[item]), Some(pidfd.as_fd())));
    stub.await_prompts(2);
    first.kill().unwrap();
    first.wait().unwrap();
    assert_eq!(
        outcome(&mut relay, &ticket.id).state,
        ConsentState::Dismissed
    );

    // The requester withdraws its request.
    let (mut second, pidfd) = sleeper();
    let ticket = consent(relay.call_with_fd(access(&[item]), Some(pidfd.as_fd())));
    assert_eq!(ticket.state, ConsentState::Pending);
    stub.await_prompts(3);
    relay
        .call(Call::CancelConsent(ById { id: ticket.id }))
        .unwrap();

    // Asked again, and now the person says no.
    let ticket = consent(relay.call_with_fd(access(&[item]), Some(pidfd.as_fd())));
    assert_eq!(ticket.state, ConsentState::Pending);
    assert_eq!(
        outcome(&mut relay, &ticket.id).state,
        ConsentState::Dismissed
    );
    assert_eq!(stub.seen().requests.len(), 4);
    // That one counts.
    assert_eq!(
        code(relay.call_with_fd(access(&[item]), Some(pidfd.as_fd()))),
        ErrorCode::RateLimited
    );
    second.kill().unwrap();
    second.wait().unwrap();

    let log = consent_log(&mut admin);
    assert_eq!(log.len(), 4, "{log:?}");
    assert!(log[0].starts_with("dismissed: requester left"));
    assert!(log[1].starts_with("dismissed: requester left"));
    assert!(log[2].starts_with("dismissed: requester left"));
    assert!(log[3].starts_with("denied: at prompt"));
}

/// Waits until a child that was just started runs its own program. For a
/// moment after `spawn` returns, the kernel can still show the image the
/// child was started from, which is this test.
fn settled(child: &Child) {
    let own = std::fs::read_link("/proc/self/exe").unwrap();
    let exe = format!("/proc/{}/exe", child.id());
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::fs::read_link(&exe).is_ok_and(|exe| exe == own) {
        assert!(Instant::now() < deadline, "the child never started");
        thread::sleep(Duration::from_millis(1));
    }
}

/// A shell that waits for a line and then becomes another program.
fn shapeshifter() -> (Child, OwnedFd) {
    let child = Command::new("/bin/sh")
        .args(["-c", "read line; exec /usr/bin/sleep 30"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    settled(&child);
    let pidfd = pidfd_open(child.id()).unwrap();
    (child, pidfd)
}

#[test]
fn consent_is_not_carried_over_to_a_program_that_replaced_the_requester() {
    let stub = Stub::playing(&[&[Step::Hold, Step::Password("pw", Lifetime::Process)]]);
    let (daemon, mut admin) = Daemon::start("exec", stub.settings());
    let item = orphan(&mut admin, "x");
    let (mut relay, _) = Client::connect_on(&daemon.socket, "relay", Channel::Relayed).unwrap();

    let (mut child, pidfd) = shapeshifter();
    let ticket = consent(relay.call_with_fd(access(&[item]), Some(pidfd.as_fd())));
    stub.await_prompts(1);
    // The user is looking at a prompt that names the shell.
    assert_eq!(stub.seen().requests[0].subject.class, Class::Interpreter);
    let exe = format!("/proc/{}/exe", child.id());
    let shell = std::fs::read_link(&exe).unwrap();
    child.stdin.take().unwrap().write_all(b"go\n").unwrap();
    // The answer comes after the shell has become the other program.
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::fs::read_link(&exe).unwrap() == shell {
        assert!(Instant::now() < deadline, "the shell never moved on");
        thread::sleep(Duration::from_millis(5));
    }
    stub.release();

    let done = outcome(&mut relay, &ticket.id);
    assert_eq!(done.state, ConsentState::Denied);
    assert!(done.granted.is_empty());
    stub.await_verdicts(1);
    assert_eq!(stub.seen().verdicts, [PromptVerdict::Closed]);
    assert_eq!(
        code(relay.call_with_fd(Call::GetSecret(ById { id: item }), Some(pidfd.as_fd()))),
        ErrorCode::NeedsConsent
    );
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn an_answer_from_a_terminal_takes_the_prompt_down() {
    let stub = Stub::default();
    let (daemon, mut admin) = Daemon::start("both", stub.settings());
    let item = orphan(&mut admin, "x");
    let mut client = daemon.connect();

    let ticket = consent(client.call(access(&[item])));
    stub.await_prompts(1);
    let done = consent(admin.call(Call::AnswerConsent(AnswerConsent {
        key: None,
        id: ticket.id,
        password: Some(Secret::from("pw")),
        lifetime: Some(Lifetime::Session),
    })));
    assert_eq!(done.state, ConsentState::Granted);
    stub.await_verdict(PromptVerdict::Closed);
    assert_eq!(outcome(&mut client, &ticket.id), done);
}

#[test]
fn the_prompt_shares_the_limit_on_wrong_passwords() {
    let stub = Stub::playing(&[&[Step::Password("pw", Lifetime::Once)]]);
    let settings = Settings {
        timeout: Duration::from_millis(500),
        ..stub.settings()
    };
    let (daemon, mut admin) = Daemon::start("throttle", settings);
    let item = orphan(&mut admin, "x");
    let mut client = daemon.connect();
    for _ in 0..5 {
        let wrong = Call::Authenticate(Authenticate {
            password: Secret::from("nope"),
        });
        assert_eq!(code(client.call(wrong)), ErrorCode::Denied);
    }

    // Even the right password is not looked at now.
    let ticket = consent(client.call(access(&[item])));
    assert_eq!(
        outcome(&mut client, &ticket.id).state,
        ConsentState::Dismissed
    );
    stub.await_verdicts(1);
    assert!(matches!(
        stub.seen().verdicts[0],
        PromptVerdict::Throttled { seconds } if seconds > 200
    ));
    assert_eq!(read(&mut client, item), Err(ErrorCode::NeedsConsent));
}

#[test]
fn a_request_with_nothing_to_ask_is_settled_at_once() {
    let stub = Stub::default();
    let (daemon, mut admin) = Daemon::start("nothing", stub.settings());
    let orphaned = orphan(&mut admin, "x");
    let mut client = daemon.connect();

    // The program's own item.
    let Reply::Item(own) = client
        .call(Call::CreateItem(CreateItem {
            collection: CollectionRef::Alias("default".into()),
            label: "own".into(),
            attrs: BTreeMap::new(),
            secret: Secret::from("mine"),
            content_type: "text/plain".into(),
            replace: false,
        }))
        .unwrap()
    else {
        panic!("not an item");
    };
    let done = consent(client.call(access(&[own.id])));
    assert_eq!(done.state, ConsentState::Granted);
    assert_eq!(done.granted, [own.id]);

    // The password was just given on this connection.
    client
        .call(Call::Authenticate(Authenticate {
            password: Secret::from("pw"),
        }))
        .unwrap();
    let done = consent(client.call(access(&[orphaned])));
    assert_eq!(done.state, ConsentState::Granted);
    assert_eq!(done.granted, [orphaned]);

    assert_eq!(
        client.next_event(Some(Duration::from_millis(200))).unwrap(),
        None
    );
    assert!(stub.seen().requests.is_empty());
    assert_eq!(code(client.call(access(&[]))), ErrorCode::Invalid);
    assert_eq!(
        code(client.call(access(&[Id::random()]))),
        ErrorCode::NotFound
    );
}

#[test]
fn too_many_waiting_requests_are_refused() {
    let (daemon, mut admin) = Daemon::start("flood", Settings::default());
    let items: Vec<Id> = (0..5)
        .map(|n| orphan(&mut admin, &format!("item {n}")))
        .collect();
    let mut client = daemon.connect();
    for item in &items[..4] {
        assert_eq!(
            consent(client.call(access(&[*item]))).state,
            ConsentState::Pending
        );
    }
    assert_eq!(
        code(client.call(access(&[items[4]]))),
        ErrorCode::RateLimited
    );
    assert_eq!(pending(&mut admin).len(), 4);
}

#[test]
fn subscribers_hear_about_changes_and_nobody_else_does() {
    let (daemon, mut admin) = Daemon::start("events", Settings::default());
    let mut watcher = daemon.connect();
    let mut bystander = daemon.connect();
    watcher.call(Call::Subscribe).unwrap();

    let Reply::Item(item) = admin
        .call(Call::CreateItem(CreateItem {
            collection: CollectionRef::Alias("default".into()),
            label: "a".into(),
            attrs: BTreeMap::new(),
            secret: Secret::from("1"),
            content_type: "text/plain".into(),
            replace: false,
        }))
        .unwrap()
    else {
        panic!("not an item");
    };
    let about = ItemEvent {
        id: item.id,
        collection: item.collection,
    };
    admin
        .call(Call::UpdateItem(UpdateItem {
            id: item.id,
            label: Some("b".into()),
            attrs: None,
            secret: None,
            content_type: None,
        }))
        .unwrap();
    admin.call(Call::DeleteItem(ById { id: item.id })).unwrap();
    let Reply::Collection(collection) = admin
        .call(Call::CreateCollection(CreateCollection {
            label: "Work".into(),
            metadata: MetadataMode::Private,
            alias: None,
        }))
        .unwrap()
    else {
        panic!("not a collection");
    };
    admin
        .call(Call::DeleteCollection(ById { id: collection.id }))
        .unwrap();
    admin.call(Call::Lock).unwrap();
    admin
        .call(Call::Unlock(Unlock {
            credential: Credential::Password(Secret::from("pw")),
        }))
        .unwrap();

    let mut heard = Vec::new();
    while heard.len() < 7 {
        heard.push(
            watcher
                .next_event(SOON)
                .unwrap()
                .expect("an event is missing"),
        );
    }
    assert_eq!(
        heard,
        [
            Event::ItemCreated(about),
            Event::ItemChanged(about),
            Event::ItemDeleted(about),
            Event::CollectionCreated(ById { id: collection.id }),
            Event::CollectionDeleted(ById { id: collection.id }),
            Event::Locked,
            Event::Unlocked,
        ]
    );
    assert_eq!(
        bystander
            .next_event(Some(Duration::from_millis(200)))
            .unwrap(),
        None
    );
}

/// A yes at the prompt is a yes to what the prompt listed. An item that
/// needed no asking when the prompt came up, and needs it by the time the
/// answer comes, was not what the user looked at.
#[test]
fn a_yes_covers_what_the_prompt_listed_and_nothing_that_came_up_since() {
    let stub = Stub::playing(&[
        &[Step::Password("pw", Lifetime::Once)],
        &[Step::Hold, Step::Password("pw", Lifetime::Persistent)],
    ]);
    let (daemon, mut admin) = Daemon::start("listed", stub.settings());
    let first = orphan(&mut admin, "First");
    let second = orphan(&mut admin, "Second");
    let mut client = daemon.connect();

    // The first, for one use.
    let ticket = consent(client.call(access(&[first])));
    let done = outcome(&mut client, &ticket.id);
    assert_eq!(
        (done.state, done.lifetime),
        (ConsentState::Granted, Some(Lifetime::Once))
    );

    // Both: the first is covered, so the prompt is about the second alone.
    let ticket = consent(client.call(access(&[first, second])));
    stub.await_prompts(2);
    match &stub.seen().requests[1].what {
        PromptWhat::Access(about) => {
            assert_eq!(about.count, 1);
            assert_eq!(about.labels, ["Second"]);
        }
        other => panic!("a prompt about {other:?}"),
    }
    // While the prompt is up, the one use is had, and what allowed it
    // ends. (It would by itself a few seconds after the read.)
    assert_eq!(read(&mut client, first).as_deref(), Ok("s3cret"));
    let Reply::Grants(grants) = admin.call(Call::ListGrants).unwrap() else {
        panic!("not grants");
    };
    for grant in grants
        .iter()
        .filter(|grant| grant.lifetime == Lifetime::Once)
    {
        admin
            .call(Call::RevokeGrant(ById { id: grant.id }))
            .unwrap();
    }
    assert_eq!(read(&mut client, first), Err(ErrorCode::NeedsConsent));

    stub.release();
    let done = outcome(&mut client, &ticket.id);
    assert_eq!(done.state, ConsentState::Granted);
    assert_eq!(done.granted, [second]);
    assert_eq!(read(&mut client, second).as_deref(), Ok("s3cret"));
    assert_eq!(read(&mut client, first), Err(ErrorCode::NeedsConsent));
}

//
// A core that runs as a user of its own cannot start a prompt on the
// owner's display. It says that one is wanted, and the prompt the front
// end then starts connects like any client and asks for the request.

fn attached(program: PathBuf, wait: Duration) -> Settings {
    Settings {
        prompter: Prompter::Attached { program, wait },
        ..Settings::default()
    }
}

/// The prompt's first step, on a connection of its own.
fn show(daemon: &Daemon) -> Result<UnixStream, ErrorCode> {
    let mut client = daemon.connect();
    match client.call(Call::ShowConsent) {
        Ok(Reply::Done) => Ok(client.into_socket()),
        Err(ClientError::Server(body)) => Err(body.code),
        other => panic!("unexpected: {other:?}"),
    }
}

/// The front end's part: a connection that hears what the core announces.
fn front_end(daemon: &Daemon) -> Client {
    let mut client = daemon.connect();
    client.call(Call::Subscribe).unwrap();
    client
}

fn await_prompt_wanted(front_end: &mut Client) {
    loop {
        match front_end.next_event(SOON).unwrap() {
            Some(Event::PromptWanted) => return,
            Some(_) => {}
            None => panic!("the core never said it wants a prompt"),
        }
    }
}

fn said<T: serde::de::DeserializeOwned>(prompt: &UnixStream) -> T {
    let message = frame::recv(prompt.as_fd())
        .unwrap()
        .expect("the core hung up");
    frame::decode(&message.payload).unwrap()
}

fn say(prompt: &UnixStream, answer: &PromptAnswer) {
    frame::send(prompt.as_fd(), &frame::encode(answer).unwrap(), None).unwrap();
}

fn password(password: &str) -> PromptAnswer {
    PromptAnswer::Password {
        password: Secret::from(password),
        lifetime: Lifetime::Session,
    }
}

fn answer_at_a_terminal(admin: &mut Client, ticket: &ConsentInfo) -> ConsentInfo {
    consent(admin.call(Call::AnswerConsent(AnswerConsent {
        key: None,
        id: ticket.id,
        password: Some(Secret::from("pw")),
        lifetime: None,
    })))
}

#[test]
fn a_prompt_that_connects_by_itself_is_given_the_request_and_answers_it() {
    let me = std::env::current_exe().unwrap();
    let (daemon, mut admin) = Daemon::start("attach", attached(me, Duration::from_secs(10)));
    let item = orphan(&mut admin, "Mail password");
    let mut front_end = front_end(&daemon);

    // With nothing to ask, a prompt is sent away.
    assert_eq!(show(&daemon).err(), Some(ErrorCode::NotFound));

    let mut client = daemon.connect();
    let ticket = consent(client.call(access(&[item])));
    await_prompt_wanted(&mut front_end);
    let prompt = show(&daemon).unwrap();
    // One request, one prompt.
    assert_eq!(show(&daemon).err(), Some(ErrorCode::NotFound));

    let request: PromptRequest = said(&prompt);
    assert_eq!(request.subject.pid, std::process::id());
    match &request.what {
        PromptWhat::Access(access) => {
            assert_eq!(access.count, 1);
            assert_eq!(access.labels, ["Mail password"]);
        }
        other => panic!("asked for {other:?}"),
    }
    say(&prompt, &password("nope"));
    assert_eq!(said::<PromptVerdict>(&prompt), PromptVerdict::WrongPassword);
    say(&prompt, &password("pw"));
    assert_eq!(said::<PromptVerdict>(&prompt), PromptVerdict::Accepted);

    let done = outcome(&mut client, &ticket.id);
    assert_eq!(done.state, ConsentState::Granted);
    assert_eq!(done.lifetime, Some(Lifetime::Session));
    assert_eq!(read(&mut client, item).unwrap(), "s3cret");

    // The next request is announced again, and declined this time.
    let other = orphan(&mut admin, "Another");
    let ticket = consent(client.call(access(&[other])));
    await_prompt_wanted(&mut front_end);
    let prompt = show(&daemon).unwrap();
    let _: PromptRequest = said(&prompt);
    say(&prompt, &PromptAnswer::Cancel);
    assert_eq!(
        outcome(&mut client, &ticket.id).state,
        ConsentState::Dismissed
    );
}

#[test]
fn a_request_no_prompt_comes_for_waits_for_a_terminal() {
    let me = std::env::current_exe().unwrap();
    let (daemon, mut admin) = Daemon::start("unattended", attached(me, Duration::from_millis(200)));
    let item = orphan(&mut admin, "Mail password");
    let mut client = daemon.connect();
    let ticket = consent(client.call(access(&[item])));

    // Nobody starts a prompt. After the wait the request is still there,
    // and a prompt that comes late is not given it.
    thread::sleep(Duration::from_millis(700));
    assert_eq!(pending(&mut admin).len(), 1);
    assert_eq!(show(&daemon).err(), Some(ErrorCode::NotFound));

    assert_eq!(
        answer_at_a_terminal(&mut admin, &ticket).state,
        ConsentState::Granted
    );
    assert_eq!(
        outcome(&mut client, &ticket.id).state,
        ConsentState::Granted
    );
    assert_eq!(read(&mut client, item).unwrap(), "s3cret");
}

#[test]
fn only_the_prompt_the_core_was_told_of_is_given_a_request() {
    let another = PathBuf::from("/usr/lib/vaultd-test/not-this-test");
    let (daemon, mut admin) = Daemon::start("not-it", attached(another, Duration::from_secs(10)));
    let item = orphan(&mut admin, "Mail password");
    let mut front_end = front_end(&daemon);
    let mut client = daemon.connect();
    let ticket = consent(client.call(access(&[item])));
    await_prompt_wanted(&mut front_end);

    assert_eq!(show(&daemon).err(), Some(ErrorCode::Denied));
    // Nor does a front end get to be the prompt.
    let (mut relay, _) = Client::connect_on(&daemon.socket, "relay", Channel::Relayed).unwrap();
    assert_eq!(code(relay.call(Call::ShowConsent)), ErrorCode::Denied);
    assert_eq!(
        answer_at_a_terminal(&mut admin, &ticket).state,
        ConsentState::Granted
    );
}

#[test]
fn a_prompt_with_nowhere_to_show_leaves_the_request_to_a_terminal() {
    let me = std::env::current_exe().unwrap();
    let (daemon, mut admin) = Daemon::start("nowhere", attached(me, Duration::from_secs(10)));
    let item = orphan(&mut admin, "Mail password");
    let mut front_end = front_end(&daemon);
    let mut client = daemon.connect();
    let ticket = consent(client.call(access(&[item])));
    await_prompt_wanted(&mut front_end);

    let prompt = show(&daemon).unwrap();
    let _: PromptRequest = said(&prompt);
    say(&prompt, &PromptAnswer::NoDisplay);
    drop(prompt);

    // Still waiting, and not announced a second time.
    thread::sleep(Duration::from_millis(300));
    assert_eq!(pending(&mut admin).len(), 1);
    assert_eq!(show(&daemon).err(), Some(ErrorCode::NotFound));
    assert_eq!(
        answer_at_a_terminal(&mut admin, &ticket).state,
        ConsentState::Granted
    );
    assert_eq!(
        outcome(&mut client, &ticket.id).state,
        ConsentState::Granted
    );
}

#[test]
fn a_prompt_that_goes_away_without_a_word_ends_the_request() {
    let me = std::env::current_exe().unwrap();
    let (daemon, mut admin) = Daemon::start("gone", attached(me, Duration::from_secs(10)));
    let item = orphan(&mut admin, "Mail password");
    let mut front_end = front_end(&daemon);
    let mut client = daemon.connect();
    let ticket = consent(client.call(access(&[item])));
    await_prompt_wanted(&mut front_end);

    let prompt = show(&daemon).unwrap();
    let _: PromptRequest = said(&prompt);
    drop(prompt);
    assert_eq!(
        outcome(&mut client, &ticket.id).state,
        ConsentState::Dismissed
    );
    assert!(pending(&mut admin).is_empty());
    assert_eq!(read(&mut client, item), Err(ErrorCode::NeedsConsent));
}

#[test]
fn a_prompt_names_programs_by_what_they_run() {
    let stub = Stub::playing(&[&[Step::Cancel]]);
    let (daemon, mut admin) = Daemon::start("names", stub.settings());
    // Created by this test binary, which keeps the grant it got for that.
    let reply = admin
        .call(Call::CreateItem(CreateItem {
            collection: CollectionRef::Alias("default".into()),
            label: "mail".into(),
            attrs: BTreeMap::new(),
            secret: Secret::from("s3cret"),
            content_type: "text/plain".into(),
            replace: false,
        }))
        .unwrap();
    let Reply::Item(item) = reply else {
        panic!("unexpected reply: {reply:?}");
    };

    // A script that waits, run by a shell, asking through a relay.
    let script = daemon.dir.join("wait.sh");
    std::fs::write(&script, "read line\n").unwrap();
    let mut shell = Command::new("/bin/sh")
        .arg(&script)
        .current_dir(&daemon.dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    settled(&shell);
    let pidfd = pidfd_open(shell.id()).unwrap();
    let (mut relay, _) = Client::connect_on(&daemon.socket, "relay", Channel::Relayed).unwrap();
    let ticket = consent(relay.call_with_fd(access(&[item.id]), Some(pidfd.as_fd())));
    assert_eq!(
        outcome(&mut relay, &ticket.id).state,
        ConsentState::Dismissed
    );
    let shell_exe = std::fs::read_link(format!("/proc/{}/exe", shell.id())).unwrap();
    shell.kill().unwrap();
    shell.wait().unwrap();

    let own = std::fs::read_link("/proc/self/exe").unwrap();
    let file_name = |path: &std::path::Path| path.file_name().unwrap().to_str().unwrap().to_owned();
    let request = stub.seen().requests[0].clone();
    assert_eq!(request.subject.class, Class::Interpreter);
    // The interpreter, by its file, and the script it was told to run.
    assert_eq!(request.subject.name, file_name(&shell_exe));
    assert_eq!(
        request.subject.script.as_deref(),
        Some(script.to_str().unwrap())
    );
    // The relay by the path of what it runs.
    assert_eq!(request.relayer.as_deref(), own.to_str());
    let PromptWhat::Access(access) = &request.what else {
        panic!("not about items: {request:?}");
    };
    assert_eq!(access.creator, Some(file_name(&own)));
    // The item is in the collection the default alias points to.
    assert!(access.default);

    // The log names the relay the same way as every other record does.
    let log = consent_log(&mut admin);
    let relayed = format!("relayed by {}", own.display());
    assert!(log[0].contains(&relayed), "{log:?}");
}

/// A store that takes a key for consent, its key, and an item nobody may
/// read yet.
fn touch_store(name: &str, stub: &Stub) -> (Daemon, Client, Arc<SoftKey>, Id) {
    let key = Arc::new(SoftKey::new());
    let settings = Settings {
        tokens: Tokens::Custom(key.clone()),
        ..stub.settings()
    };
    let (daemon, mut admin) = Daemon::start(name, settings);
    let item = orphan(&mut admin, "x");
    admin
        .call(Call::KeyAdd(KeyAdd {
            label: "desk".into(),
            pin: None,
        }))
        .unwrap();
    admin
        .call(Call::SetKeyConsent(SetKeyConsent { touch: true }))
        .unwrap();
    (daemon, admin, key, item)
}

#[test]
fn where_consent_takes_a_key_the_prompt_asks_for_a_touch() {
    let stub = Stub::playing(&[&[Step::Key(Lifetime::Session)]]);
    let (daemon, _admin, _key, item) = touch_store("prompt-touch", &stub);
    let mut client = daemon.connect();

    let ticket = consent(client.call(access(&[item])));
    let done = outcome(&mut client, &ticket.id);
    assert_eq!(done.state, ConsentState::Granted);
    assert_eq!(done.lifetime, Some(Lifetime::Session));
    assert_eq!(stub.seen().requests[0].key, PromptKey::Only);
    stub.await_verdict(PromptVerdict::Accepted);
    assert!(stub.seen().verdicts.contains(&PromptVerdict::Touch));
    assert_eq!(read(&mut client, item).as_deref(), Ok("s3cret"));
}

#[test]
fn three_wrong_pins_leave_the_password_available_for_unlock() {
    let bad = Step::Pin(Lifetime::Once, "bad");
    let stub = Stub::playing(&[&[
        bad.clone(),
        bad.clone(),
        bad,
        Step::Password("pw", Lifetime::Once),
    ]]);
    let (daemon, mut admin, key, _) = touch_store("prompt-pin-fallback", &stub);
    key.set_pin("1234");
    admin.call(Call::Lock).unwrap();
    let mut client = daemon.connect();
    let ticket = consent(client.call(unlock()));
    assert_eq!(
        outcome(&mut client, &ticket.id).state,
        ConsentState::Granted
    );
    stub.await_verdict(PromptVerdict::Accepted);
    assert_eq!(
        stub.seen()
            .verdicts
            .iter()
            .filter(|v| matches!(
                v,
                PromptVerdict::KeyFailed(vaultd_proto::token::TokenError::PinWrong { .. })
            ))
            .count(),
        3
    );
}

#[test]
fn the_password_opens_a_locked_store_and_a_touch_then_allows() {
    let stub = Stub::playing(&[&[
        Step::Password("pw", Lifetime::Once),
        Step::Key(Lifetime::Once),
    ]]);
    let (daemon, mut admin, _key, item) = touch_store("prompt-locked", &stub);
    admin.call(Call::Lock).unwrap();
    let mut client = daemon.connect();

    let ticket = consent(client.call(access(&[item])));
    let done = outcome(&mut client, &ticket.id);
    assert_eq!(done.state, ConsentState::Granted);
    // Locked, the store could not say it takes a key; it has one, though.
    assert_eq!(stub.seen().requests[0].key, PromptKey::Offer);
    stub.await_verdict(PromptVerdict::Accepted);
    let verdicts = stub.seen().verdicts.clone();
    assert_eq!(verdicts.first(), Some(&PromptVerdict::NeedsKey));
    assert_eq!(read(&mut client, item).as_deref(), Ok("s3cret"));
}

#[test]
fn a_touch_alone_opens_a_locked_store_and_allows() {
    let stub = Stub::playing(&[&[Step::Key(Lifetime::Once)]]);
    let (daemon, mut admin, key, item) = touch_store("prompt-key-unlock", &stub);
    admin.call(Call::Lock).unwrap();
    let before = key.requests();
    let mut client = daemon.connect();

    let ticket = consent(client.call(access(&[item])));
    let done = outcome(&mut client, &ticket.id);
    assert_eq!(done.state, ConsentState::Granted);
    // One touch did both.
    assert_eq!(key.requests(), before + 1);
    assert_eq!(state(&mut client), StoreState::Unlocked);
}
