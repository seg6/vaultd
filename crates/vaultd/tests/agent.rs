//! The core as an SSH agent: its second socket, spoken to in the agent
//! protocol's own bytes and by OpenSSH's programs.
//!
//! The requester is the test binary or a program it starts. Nobody is
//! there to answer a prompt, so the core has no prompter and a request
//! for consent is answered the way `vaultctl consent` does it.
//!
//! The tests that need OpenSSH say so and pass without it. With
//! `VAULTD_REQUIRE_OPENSSH` set they fail instead, which is for machines
//! that are meant to have it.

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use vaultd::consent::{Prompter, Settings};
use vaultd::core::{Config, Core};
use vaultd::crypto::KdfParams;
use vaultd::{agent, server};
use vaultd_proto::*;

const PATIENCE: Duration = Duration::from_secs(15);

const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const ADD_IDENTITY: u8 = 17;

struct Daemon {
    dir: PathBuf,
    socket: PathBuf,
    agent: PathBuf,
}

impl Daemon {
    /// A store with the password "pw", open, with no prompter, and the
    /// connection that made it.
    fn start(name: &str) -> (Daemon, Client) {
        let dir = std::env::temp_dir().join(format!("vaultd-agent-{name}-{}", Id::random()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = dir.join("core.sock");
        let agent_socket = agent_socket_beside(&socket);
        let core = Core::open(
            &dir.join("data"),
            Config {
                kdf: Some(KdfParams::TESTING),
                journal: None,
                relayers: Vec::new(),
                audit_keep: None,
                consent: Settings {
                    prompter: Prompter::None,
                    ..Settings::default()
                },
            },
        )
        .unwrap();
        let core = Arc::new(core);
        let listener = server::listen(&socket).unwrap();
        let agent_listener = agent::listen(&agent_socket).unwrap();
        thread::spawn({
            let core = Arc::clone(&core);
            move || server::serve(listener, core)
        });
        thread::spawn(move || agent::serve(agent_listener, core));
        let daemon = Daemon {
            dir,
            socket,
            agent: agent_socket,
        };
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

    fn agent(&self) -> Agent {
        Agent(UnixStream::connect(&self.agent).unwrap())
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn put_string(out: &mut Vec<u8>, string: &[u8]) {
    out.extend_from_slice(&(string.len() as u32).to_be_bytes());
    out.extend_from_slice(string);
}

fn take_string<'a>(from: &mut &'a [u8]) -> &'a [u8] {
    let (len, rest) = from.split_first_chunk::<4>().expect("a length");
    let (string, rest) = rest.split_at(u32::from_be_bytes(*len) as usize);
    *from = rest;
    string
}

/// A connection to the agent socket that speaks the protocol by hand.
struct Agent(UnixStream);

impl Agent {
    fn send(&mut self, message: &[u8]) {
        let mut out = Vec::new();
        put_string(&mut out, message);
        self.0.write_all(&out).unwrap();
    }

    /// The next answer, or nothing if the agent closed the connection.
    fn receive(&mut self) -> Option<Vec<u8>> {
        let mut len = [0u8; 4];
        self.0.read_exact(&mut len).ok()?;
        let mut answer = vec![0u8; u32::from_be_bytes(len) as usize];
        self.0.read_exact(&mut answer).ok()?;
        Some(answer)
    }

    fn ask(&mut self, message: &[u8]) -> Vec<u8> {
        self.send(message);
        self.receive().expect("an answer")
    }

    /// The keys the agent offers: public half and comment.
    fn identities(&mut self) -> Vec<(Vec<u8>, String)> {
        let answer = self.ask(&[REQUEST_IDENTITIES]);
        assert_eq!(answer[0], IDENTITIES_ANSWER, "{answer:?}");
        let mut rest = &answer[5..];
        let count = u32::from_be_bytes(answer[1..5].try_into().unwrap());
        let keys: Vec<_> = (0..count)
            .map(|_| {
                let public = take_string(&mut rest).to_vec();
                let comment = String::from_utf8(take_string(&mut rest).to_vec()).unwrap();
                (public, comment)
            })
            .collect();
        assert!(rest.is_empty());
        keys
    }
}

/// A key pair made from one byte, the same every time.
struct TestKey(SigningKey);

impl TestKey {
    fn of(byte: u8) -> TestKey {
        TestKey(SigningKey::from_bytes(&[byte; 32]))
    }

    fn public(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_string(&mut out, b"ssh-ed25519");
        put_string(&mut out, self.0.verifying_key().as_bytes());
        out
    }

    /// What `ssh-add` sends to hand the key over.
    fn added(&self, comment: &str) -> Vec<u8> {
        let public = self.0.verifying_key();
        let mut out = vec![ADD_IDENTITY];
        put_string(&mut out, b"ssh-ed25519");
        put_string(&mut out, public.as_bytes());
        put_string(&mut out, &[*self.0.as_bytes(), *public.as_bytes()].concat());
        put_string(&mut out, comment.as_bytes());
        out
    }

    fn sign_request(&self, data: &[u8]) -> Vec<u8> {
        let mut out = vec![SIGN_REQUEST];
        put_string(&mut out, &self.public());
        put_string(&mut out, data);
        out.extend_from_slice(&0u32.to_be_bytes());
        out
    }

    /// Whether an answer of the agent's is this key's signature of `data`.
    fn signed(&self, answer: &[u8], data: &[u8]) -> bool {
        if answer.first() != Some(&SIGN_RESPONSE) {
            return false;
        }
        let mut rest = &answer[1..];
        let mut blob = take_string(&mut rest);
        let kind = take_string(&mut blob);
        let raw = take_string(&mut blob);
        let Ok(signature) = Signature::from_slice(raw) else {
            return false;
        };
        let key: VerifyingKey = self.0.verifying_key();
        kind == b"ssh-ed25519" && key.verify_strict(data, &signature).is_ok()
    }
}

/// What `ssh` signs to log in as `user`.
fn login(user: &str) -> Vec<u8> {
    let mut data = Vec::new();
    put_string(&mut data, &[9; 32]);
    data.push(50);
    put_string(&mut data, user.as_bytes());
    put_string(&mut data, b"ssh-connection");
    put_string(&mut data, b"publickey");
    data
}

fn waiting(admin: &mut Client) -> Vec<ConsentInfo> {
    match admin.call(Call::ListConsents).unwrap() {
        Reply::Consents(waiting) => waiting,
        other => panic!("unexpected reply: {other:?}"),
    }
}

/// Waits for the one request that is to come, and returns it.
fn await_request(admin: &mut Client) -> ConsentInfo {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let mut now = waiting(admin);
        if let Some(request) = now.pop() {
            assert!(now.is_empty(), "more than one request is waiting");
            return request;
        }
        assert!(Instant::now() < deadline, "no request for consent came");
        thread::sleep(Duration::from_millis(20));
    }
}

fn answer(admin: &mut Client, request: &ConsentInfo, allow: bool, lifetime: Lifetime) {
    admin
        .call(Call::AnswerConsent(AnswerConsent {
            key: None,
            id: request.id,
            password: allow.then(|| Secret::from("pw")),
            lifetime: allow.then_some(lifetime),
        }))
        .unwrap();
}

fn audit(admin: &mut Client) -> Vec<AuditRecord> {
    match admin
        .call(Call::AuditTail(AuditTail { count: 100 }))
        .unwrap()
    {
        Reply::Audit(entries) => entries.into_iter().map(|entry| entry.record).collect(),
        other => panic!("unexpected reply: {other:?}"),
    }
}

fn keys(admin: &mut Client) -> Vec<SshKeyInfo> {
    match admin.call(Call::SshList).unwrap() {
        Reply::SshKeys(keys) => keys,
        other => panic!("unexpected reply: {other:?}"),
    }
}

fn code(result: Result<Reply, ClientError>) -> ErrorCode {
    match result {
        Err(ClientError::Server(body)) => body.code,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn the_agent_takes_a_key_lists_it_and_signs_once_the_user_agrees() {
    let (daemon, mut admin) = Daemon::start("signs");
    let key = TestKey::of(1);
    let mut agent = daemon.agent();
    assert!(agent.identities().is_empty());

    assert_eq!(agent.ask(&key.added("laptop")), [SUCCESS]);
    // Handing the same key over again changes nothing and is no error.
    assert_eq!(agent.ask(&key.added("laptop, again")), [SUCCESS]);
    assert_eq!(agent.identities(), [(key.public(), "laptop".to_owned())]);
    let listed = keys(&mut admin);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].label, "laptop");
    assert_eq!(listed[0].algorithm, "ssh-ed25519");
    assert!(
        listed[0]
            .public
            .starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI")
    );
    assert!(listed[0].fingerprint.starts_with("SHA256:"));
    // Whoever brought the key is asked like anybody else. (The
    // connection that made the store has just given the password, which
    // is why the question is put on another.)
    assert_eq!(keys(&mut daemon.connect())[0].access, Access::Ask);

    // The request waits for the user, who is told what it is for.
    let data = login("git");
    agent.send(&key.sign_request(&data));
    let request = await_request(&mut admin);
    assert_eq!(request.key_use, Some(KeyUse::Login { user: "git".into() }));
    assert_eq!(request.items, 1);
    assert_eq!(request.ops, Ops::READ);
    assert!(!request.unlock);
    assert!(
        request.subject.exe.contains("agent-"),
        "{:?}",
        request.subject
    );
    answer(&mut admin, &request, true, Lifetime::Process);
    assert!(key.signed(&agent.receive().unwrap(), &data));

    // Allowed for as long as the process lives: nobody is asked again,
    // on this connection or another of the same process.
    assert!(key.signed(&agent.ask(&key.sign_request(b"more")), b"more"));
    let mut other = daemon.agent();
    assert!(key.signed(&other.ask(&key.sign_request(b"again")), b"again"));
    assert!(waiting(&mut admin).is_empty());

    // Every signature is in the log, with the key and what it was for.
    let log = audit(&mut admin);
    let signed: Vec<_> = log
        .iter()
        .filter(|record| record.event == "SshSign" && record.outcome == "signed")
        .collect();
    assert_eq!(signed.len(), 3);
    assert!(signed.iter().all(|record| record.items == [listed[0].id]));
    assert_eq!(
        signed
            .iter()
            .filter(|record| record
                .detail
                .as_deref()
                .is_some_and(|d| d.contains("to log in as git")))
            .count(),
        1
    );
    assert!(log.iter().any(|record| record.event == "SshAdd"));
}

#[test]
fn a_private_key_is_given_to_nobody() {
    let (daemon, mut admin) = Daemon::start("kept");
    let made = match admin
        .call(Call::SshGenerate(SshGenerate {
            label: "made here".into(),
        }))
        .unwrap()
    {
        Reply::SshKey(key) => key,
        other => panic!("unexpected reply: {other:?}"),
    };
    let id = made.id;
    let get = |client: &mut Client| client.call(Call::GetSecret(ById { id }));

    // Not to a program that was never allowed anything.
    assert_eq!(code(get(&mut admin)), ErrorCode::Denied);
    // Not to one that has just presented the password.
    admin
        .call(Call::Authenticate(Authenticate {
            password: Secret::from("pw"),
        }))
        .unwrap();
    assert_eq!(code(get(&mut admin)), ErrorCode::Denied);
    // Not to one that holds a grant to read the item, which is what lets
    // it have signatures made.
    let granted = admin
        .call(Call::RequestAccess(RequestAccess {
            items: vec![id],
            ops: Ops::ALL,
            lifetime: Lifetime::Process,
        }))
        .unwrap();
    assert!(matches!(granted, Reply::Access(reply) if reply.granted == [id]));
    assert_eq!(code(get(&mut admin)), ErrorCode::Denied);
    let mut other = daemon.connect();
    assert_eq!(code(get(&mut other)), ErrorCode::Denied);

    // The item is there to be seen, and says what it is.
    let found = match admin
        .call(Call::Search(Search {
            attrs: Attrs::from([("vaultd:type".to_owned(), "ssh-key".to_owned())]),
            collection: None,
        }))
        .unwrap()
    {
        Reply::Items(items) => items,
        other => panic!("unexpected reply: {other:?}"),
    };
    assert_eq!(found.len(), 1);
    let meta = found[0]
        .meta
        .clone()
        .expect("the holder of a grant sees it");
    assert_eq!(meta.content_type, SSH_KEY_TYPE);

    // Nothing but a label changes on a key, so no program can swap the
    // key under a name the user trusts.
    let update =
        |label: Option<&str>, attrs: Option<Attrs>, secret: Option<&str>, kind: Option<&str>| {
            Call::UpdateItem(UpdateItem {
                id,
                label: label.map(str::to_owned),
                attrs,
                secret: secret.map(Secret::from),
                content_type: kind.map(str::to_owned),
            })
        };
    assert_eq!(
        code(admin.call(update(None, None, Some("mine"), None))),
        ErrorCode::Invalid
    );
    assert_eq!(
        code(admin.call(update(None, Some(meta.attrs.clone()), None, None))),
        ErrorCode::Invalid
    );
    assert_eq!(
        code(admin.call(update(None, None, None, Some("text/plain")))),
        ErrorCode::Invalid
    );
    admin
        .call(update(Some("renamed"), None, None, None))
        .unwrap();
    assert_eq!(keys(&mut admin)[0].label, "renamed");

    // And no item becomes a key by saying it is one.
    let create = |replace: bool, kind: &str| {
        Call::CreateItem(CreateItem {
            collection: CollectionRef::Alias(SSH_COLLECTION.into()),
            label: "not a key".into(),
            attrs: meta.attrs.clone(),
            secret: Secret::from("anything"),
            content_type: kind.into(),
            replace,
        })
    };
    assert_eq!(
        code(admin.call(create(false, SSH_KEY_TYPE))),
        ErrorCode::Invalid
    );
    assert_eq!(
        code(admin.call(create(true, "text/plain"))),
        ErrorCode::Invalid
    );
    let plain = match admin.call(create(false, "text/plain")).unwrap() {
        Reply::Item(item) => item.id,
        other => panic!("unexpected reply: {other:?}"),
    };
    assert_eq!(
        code(admin.call(Call::UpdateItem(UpdateItem {
            id: plain,
            label: None,
            attrs: None,
            secret: None,
            content_type: Some(SSH_KEY_TYPE.into()),
        }))),
        ErrorCode::Invalid
    );
    // An item that only has a key's attributes is not offered as one.
    assert_eq!(keys(&mut admin).len(), 1);
    assert_eq!(daemon.agent().identities().len(), 1);

    // The refusals are in the log.
    assert!(audit(&mut admin).iter().any(|record| {
        record.event == "GetSecret" && record.outcome == "denied" && record.items == [id]
    }));
}

#[test]
fn what_the_agent_does_not_serve_is_a_failure_and_changes_nothing() {
    let (daemon, mut admin) = Daemon::start("refuses");
    let key = TestKey::of(2);
    let mut agent = daemon.agent();
    assert_eq!(agent.ask(&key.added("only")), [SUCCESS]);

    let mut remove = vec![18];
    put_string(&mut remove, &key.public());
    let mut constrained = key.added("with conditions");
    constrained[0] = 25;
    constrained.extend_from_slice(&[1, 0, 0, 0, 60]);
    let mut extension = vec![27];
    put_string(&mut extension, b"session-bind@openssh.com");
    let mut unknown_key = TestKey::of(3).sign_request(b"data");
    let mut trailing = key.added("more than a key");
    trailing.push(0);
    let mut rsa = vec![ADD_IDENTITY];
    put_string(&mut rsa, b"ssh-rsa");
    let mut mismatched = TestKey::of(4).added("two halves");
    mismatched[20] ^= 1;
    for (what, message) in [
        ("remove a key", remove),
        ("remove every key", vec![19]),
        ("lock the agent", vec![22, 0, 0, 0, 0]),
        ("unlock the agent", vec![23, 0, 0, 0, 0]),
        ("a key with conditions", constrained),
        ("an extension", extension),
        (
            "a signature with a key that is not here",
            std::mem::take(&mut unknown_key),
        ),
        ("a key with something after it", trailing),
        ("a key of another kind", rsa),
        ("a key whose halves do not match", mismatched),
        (
            "a list with something after it",
            vec![REQUEST_IDENTITIES, 0],
        ),
        (
            "a signature cut short",
            key.sign_request(b"x")[..40].to_vec(),
        ),
        ("a message of no kind", vec![0]),
        ("a message of an unknown kind", vec![200, 1, 2, 3]),
        ("nothing at all", Vec::new()),
    ] {
        assert_eq!(agent.ask(&message), [FAILURE], "{what}");
    }
    // The connection is as good as before, and so is the store.
    assert_eq!(agent.identities(), [(key.public(), "only".to_owned())]);
    assert!(waiting(&mut admin).is_empty());

    // A message longer than any real one ends the connection unanswered.
    let mut agent = daemon.agent();
    agent
        .0
        .write_all(&((agent::MAX_MESSAGE + 1) as u32).to_be_bytes())
        .unwrap();
    assert_eq!(agent.receive(), None);
    // As does one that stops in the middle.
    let mut agent = daemon.agent();
    agent
        .0
        .write_all(&[0, 0, 0, 9, REQUEST_IDENTITIES])
        .unwrap();
    agent.0.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(agent.receive(), None);
    // And the agent goes on answering.
    assert_eq!(daemon.agent().identities().len(), 1);
}

#[test]
fn a_locked_store_is_opened_by_the_answer_to_the_agents_request() {
    let (daemon, mut admin) = Daemon::start("locked");
    let key = TestKey::of(5);
    assert_eq!(daemon.agent().ask(&key.added("locked away")), [SUCCESS]);
    admin.call(Call::Lock).unwrap();

    // Listing keys waits for the store to be opened.
    let mut agent = daemon.agent();
    agent.send(&[REQUEST_IDENTITIES]);
    let request = await_request(&mut admin);
    assert!(request.unlock);
    answer(&mut admin, &request, true, Lifetime::Once);
    let listed = agent.receive().unwrap();
    assert_eq!(listed[..5], [IDENTITIES_ANSWER, 0, 0, 0, 1]);

    // A signature asks once: the password opens the store and allows it.
    admin.call(Call::Lock).unwrap();
    agent.send(&key.sign_request(b"while locked"));
    let request = await_request(&mut admin);
    assert!(!request.unlock);
    assert_eq!(request.key_use, Some(KeyUse::Other));
    answer(&mut admin, &request, true, Lifetime::Once);
    assert!(key.signed(&agent.receive().unwrap(), b"while locked"));
    assert!(waiting(&mut admin).is_empty());
    assert!(matches!(
        admin.call(Call::Status).unwrap(),
        Reply::Status(status) if status.state == StoreState::Unlocked
    ));

    // Allowed once is once.
    agent.send(&key.sign_request(b"a second time"));
    let request = await_request(&mut admin);
    answer(&mut admin, &request, false, Lifetime::Once);
    assert_eq!(agent.receive().unwrap(), [FAILURE]);
}

#[test]
fn a_client_that_stops_waiting_takes_its_request_with_it() {
    let (daemon, mut admin) = Daemon::start("leaves");
    let key = TestKey::of(6);
    let mut agent = daemon.agent();
    assert_eq!(agent.ask(&key.added("asked for")), [SUCCESS]);
    agent.send(&key.sign_request(b"never mind"));
    await_request(&mut admin);
    drop(agent);
    let deadline = Instant::now() + PATIENCE;
    while !waiting(&mut admin).is_empty() {
        assert!(Instant::now() < deadline, "the request stayed");
        thread::sleep(Duration::from_millis(20));
    }
}

// --- OpenSSH ----------------------------------------------------------------

fn on_path(program: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .chain([PathBuf::from("/usr/sbin"), PathBuf::from("/usr/bin")])
        .map(|dir| dir.join(program))
        .find(|candidate| candidate.is_file())
}

/// Says why a test is not run, or fails where it has to run.
fn skip(why: &str) {
    assert!(
        std::env::var_os("VAULTD_REQUIRE_OPENSSH").is_none(),
        "{why}"
    );
    eprintln!("{why}");
}

fn openssh(programs: &[&str]) -> bool {
    let missing: Vec<&str> = programs
        .iter()
        .copied()
        .filter(|program| on_path(program).is_none())
        .collect();
    if missing.is_empty() {
        return true;
    }
    skip(&format!(
        "not run: no {} on this machine",
        missing.join(", ")
    ));
    false
}

/// A command of OpenSSH's that talks to this daemon's agent and to
/// nothing of the user's own.
fn tool(daemon: &Daemon, program: &str) -> Command {
    let mut command = Command::new(on_path(program).unwrap());
    command
        .env("SSH_AUTH_SOCK", &daemon.agent)
        .env("HOME", &daemon.dir)
        .env_remove("SSH_ASKPASS")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn ran(output: &Output) -> String {
    format!(
        "{}\n{}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn run(command: &mut Command) -> Output {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{command:?}: {}", ran(&output));
    output
}

/// Makes a key pair in a file with `ssh-keygen`.
fn keygen(daemon: &Daemon, name: &str, passphrase: &str) -> PathBuf {
    let file = daemon.dir.join(name);
    run(tool(daemon, "ssh-keygen")
        .args(["-q", "-t", "ed25519", "-C", name, "-N", passphrase, "-f"])
        .arg(&file));
    file
}

fn fingerprint(daemon: &Daemon, public: &Path) -> String {
    let output = run(tool(daemon, "ssh-keygen").arg("-lf").arg(public));
    let line = String::from_utf8(output.stdout).unwrap();
    line.split_whitespace().nth(1).unwrap().to_owned()
}

/// Waits for a program that had to wait for the user.
fn finish(mut child: Child) -> Output {
    let deadline = Instant::now() + PATIENCE;
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!(
                "the program did not end: {}",
                ran(&child.wait_with_output().unwrap())
            );
        }
        thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

#[test]
fn openssh_hands_over_keys_and_has_signatures_made() {
    if !openssh(&["ssh-keygen", "ssh-add"]) {
        return;
    }
    let (daemon, mut admin) = Daemon::start("openssh");
    let plain = keygen(&daemon, "plain", "");
    let guarded = keygen(&daemon, "guarded", "a passphrase");

    run(tool(&daemon, "ssh-add").arg(&plain));
    // `ssh-add` asks for the passphrase itself, here of a program that
    // knows it, and hands over the key it unlocked.
    let askpass = daemon.dir.join("askpass");
    std::fs::write(&askpass, "#!/bin/sh\necho 'a passphrase'\n").unwrap();
    std::fs::set_permissions(&askpass, std::fs::Permissions::from_mode(0o700)).unwrap();
    run(tool(&daemon, "ssh-add")
        .env("SSH_ASKPASS", &askpass)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .arg(&guarded));

    let listed = run(tool(&daemon, "ssh-add").arg("-l"));
    let listed = String::from_utf8(listed.stdout).unwrap();
    for key in [&plain, &guarded] {
        let print = fingerprint(&daemon, &key.with_extension("pub"));
        assert!(listed.contains(&print), "{print} is not in:\n{listed}");
    }
    // What the core says a key's public half is, is what the file says.
    let in_store = keys(&mut admin);
    assert_eq!(in_store.len(), 2);
    for key in &in_store {
        let file = daemon.dir.join(&key.label).with_extension("pub");
        let from_file = std::fs::read_to_string(file).unwrap();
        assert!(from_file.starts_with(&key.public), "{}", key.label);
    }

    // The files can go: from here on the keys are in the store alone.
    let public = guarded.with_extension("pub");
    for file in [&plain, &guarded] {
        std::fs::remove_file(file).unwrap();
    }

    // A signature as git has one made for a commit.
    let message = daemon.dir.join("message");
    std::fs::write(&message, "what is signed\n").unwrap();
    let sign = |daemon: &Daemon| {
        let _ = std::fs::remove_file(message.with_extension("sig"));
        tool(daemon, "ssh-keygen")
            .args(["-Y", "sign", "-n", "git", "-f"])
            .arg(&public)
            .arg(&message)
            .spawn()
            .unwrap()
    };
    let signing = sign(&daemon);
    let request = await_request(&mut admin);
    assert_eq!(
        request.key_use,
        Some(KeyUse::Signature {
            namespace: "git".into()
        })
    );
    assert!(
        request.subject.exe.ends_with("ssh-keygen"),
        "{:?}",
        request.subject
    );
    answer(&mut admin, &request, true, Lifetime::Once);
    let signed = finish(signing);
    assert!(signed.status.success(), "{}", ran(&signed));

    let signers = daemon.dir.join("signers");
    let line = std::fs::read_to_string(&public).unwrap();
    std::fs::write(&signers, format!("someone@example.org {line}")).unwrap();
    let mut verify = tool(&daemon, "ssh-keygen");
    verify
        .args([
            "-Y",
            "verify",
            "-n",
            "git",
            "-I",
            "someone@example.org",
            "-f",
        ])
        .arg(&signers)
        .arg("-s")
        .arg(message.with_extension("sig"))
        .stdin(std::fs::File::open(&message).unwrap());
    run(&mut verify);

    // Turned down, the program gets no signature and says so.
    let signing = sign(&daemon);
    let request = await_request(&mut admin);
    answer(&mut admin, &request, false, Lifetime::Once);
    let refused = finish(signing);
    assert!(!refused.status.success());
    assert!(!message.with_extension("sig").exists());

    // What OpenSSH's agent would do and this one does not, it is told.
    let removed = tool(&daemon, "ssh-add").arg("-D").output().unwrap();
    assert!(!removed.status.success());
    assert_eq!(keys(&mut admin).len(), 2);
}

/// An `sshd` of the test's own that lets the test's user in with one key.
struct Sshd {
    child: Child,
    port: u16,
}

impl Sshd {
    fn start(daemon: &Daemon, authorized: &Path) -> Option<Sshd> {
        let sshd = on_path("sshd")?;
        let host_key = daemon.dir.join("host");
        run(tool(daemon, "ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&host_key));
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .ok()?
            .local_addr()
            .ok()?
            .port();
        let config = daemon.dir.join("sshd_config");
        std::fs::write(
            &config,
            format!(
                "Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nAuthorizedKeysFile {}\n\
                 PidFile none\nStrictModes no\nUsePAM no\nPasswordAuthentication no\n\
                 KbdInteractiveAuthentication no\nPubkeyAuthentication yes\nLogLevel DEBUG\n",
                host_key.display(),
                authorized.display(),
            ),
        )
        .unwrap();
        let log = std::fs::File::create(daemon.dir.join("sshd.log")).unwrap();
        let child = Command::new(sshd)
            .arg("-D")
            .arg("-e")
            .arg("-f")
            .arg(&config)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .ok()?;
        let mut sshd = Sshd { child, port };
        let deadline = Instant::now() + PATIENCE;
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            if sshd.child.try_wait().ok()?.is_some() || Instant::now() >= deadline {
                return None;
            }
            thread::sleep(Duration::from_millis(50));
        }
        Some(sshd)
    }
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn ssh_logs_in_with_a_key_that_only_the_core_has() {
    if !openssh(&["ssh-keygen", "ssh-add", "ssh", "sshd"]) {
        return;
    }
    let (daemon, mut admin) = Daemon::start("login");
    // Made in the core: there never was a file with the private half.
    let made = match admin
        .call(Call::SshGenerate(SshGenerate {
            label: "for logging in".into(),
        }))
        .unwrap()
    {
        Reply::SshKey(key) => key,
        other => panic!("unexpected reply: {other:?}"),
    };
    let authorized = daemon.dir.join("authorized_keys");
    std::fs::write(&authorized, format!("{}\n", made.public)).unwrap();
    let Some(sshd) = Sshd::start(&daemon, &authorized) else {
        let said = std::fs::read_to_string(daemon.dir.join("sshd.log")).unwrap_or_default();
        skip(&format!("not run: sshd does not start here:\n{said}"));
        return;
    };

    let user = String::from_utf8(run(Command::new("id").arg("-un")).stdout).unwrap();
    let user = user.trim();
    let login = |daemon: &Daemon| {
        tool(daemon, "ssh")
            .args(["-F", "/dev/null", "-p", &sshd.port.to_string()])
            .args(["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no"])
            .args(["-o", "PreferredAuthentications=publickey"])
            .args(["-o", "IdentityFile=none", "-o", "ConnectTimeout=10"])
            .arg("-o")
            .arg(format!(
                "UserKnownHostsFile={}",
                daemon.dir.join("known").display()
            ))
            .arg(format!("{user}@127.0.0.1"))
            .arg("echo in")
            .spawn()
            .unwrap()
    };
    let logging_in = login(&daemon);
    let request = await_request(&mut admin);
    assert_eq!(request.key_use, Some(KeyUse::Login { user: user.into() }));
    assert!(
        request.subject.exe.ends_with("/ssh"),
        "{:?}",
        request.subject
    );
    answer(&mut admin, &request, true, Lifetime::Once);
    let done = finish(logging_in);
    let sshd_said = || std::fs::read_to_string(daemon.dir.join("sshd.log")).unwrap_or_default();
    assert!(
        done.status.success(),
        "{}\nsshd:\n{}",
        ran(&done),
        sshd_said()
    );
    assert_eq!(String::from_utf8_lossy(&done.stdout).trim(), "in");

    // Turned down, there is no way in.
    let logging_in = login(&daemon);
    let request = await_request(&mut admin);
    answer(&mut admin, &request, false, Lifetime::Once);
    assert!(!finish(logging_in).status.success());

    let log = audit(&mut admin);
    assert!(log.iter().any(|record| {
        record.event == "SshSign"
            && record.outcome == "signed"
            && record.items == [made.id]
            && record
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains(&format!("to log in as {user}")))
    }));
}
