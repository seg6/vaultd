//! Drives a core over its socket, the way a client would.
//!
//! The server runs inside the test process, so the calling subject is the
//! test binary itself: a user binary, known by its digest.

use std::collections::BTreeMap;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use vaultd::consent::Settings;
use vaultd::core::{Config, Core};
use vaultd::crypto::KdfParams;
use vaultd::server;
use vaultd::subject::pidfd_open;
use vaultd_proto::*;

struct Daemon {
    dir: PathBuf,
    socket: PathBuf,
}

impl Daemon {
    fn start(name: &str) -> Daemon {
        let dir = std::env::temp_dir().join(format!("vaultd-it-{name}-{}", Id::random()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("s");
        let core = Core::open(
            &dir.join("data"),
            Config {
                kdf: Some(KdfParams::TESTING),
                journal: None,
                relayers: vec![std::env::current_exe().unwrap()],
                audit_keep: None,
                consent: Settings::default(),
            },
        )
        .unwrap();
        let listener = server::listen(&socket).unwrap();
        std::thread::spawn(move || server::serve(listener, Arc::new(core)));
        Daemon { dir, socket }
    }

    fn connect(&self) -> Client {
        Client::connect(&self.socket, "test").unwrap().0
    }

    /// A store with password "pw" and the connection that created it.
    fn initialised(name: &str) -> (Daemon, Client, InitReply) {
        let daemon = Daemon::start(name);
        let mut client = daemon.connect();
        let reply = client
            .call(Call::Init(Init {
                password: Secret::from("pw"),
            }))
            .unwrap();
        let Reply::Init(init) = reply else {
            panic!("unexpected reply: {reply:?}");
        };
        (daemon, client, init)
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn attrs(pairs: &[(&str, &str)]) -> Attrs {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect::<BTreeMap<_, _>>()
}

fn add(client: &mut Client, label: &str, pairs: &[(&str, &str)], secret: &str) -> Id {
    match client
        .call(Call::CreateItem(CreateItem {
            collection: CollectionRef::Alias("default".into()),
            label: label.into(),
            attrs: attrs(pairs),
            secret: Secret::from(secret),
            content_type: "text/plain".into(),
            replace: false,
        }))
        .unwrap()
    {
        Reply::Item(item) => item.id,
        other => panic!("unexpected reply: {other:?}"),
    }
}

fn read(client: &mut Client, id: Id) -> Result<String, ErrorBody> {
    match client.call(Call::GetSecret(ById { id })) {
        Ok(Reply::Secret(reply)) => Ok(String::from_utf8(reply.secret.expose().to_vec()).unwrap()),
        Ok(other) => panic!("unexpected reply: {other:?}"),
        Err(ClientError::Server(body)) => Err(body),
        Err(other) => panic!("transport failed: {other}"),
    }
}

fn code(result: Result<Reply, ClientError>) -> ErrorCode {
    match result {
        Err(ClientError::Server(body)) => body.code,
        other => panic!("expected a protocol error, got {other:?}"),
    }
}

fn search(client: &mut Client, pairs: &[(&str, &str)]) -> Vec<ItemRef> {
    match client
        .call(Call::Search(Search {
            attrs: attrs(pairs),
            collection: None,
        }))
        .unwrap()
    {
        Reply::Items(items) => items,
        other => panic!("unexpected reply: {other:?}"),
    }
}

fn authenticate(client: &mut Client, password: &str) -> Result<Reply, ClientError> {
    client.call(Call::Authenticate(Authenticate {
        password: Secret::from(password),
    }))
}

fn unlock(client: &mut Client, credential: Credential) -> Result<Reply, ClientError> {
    client.call(Call::Unlock(Unlock { credential }))
}

fn grants(client: &mut Client) -> Vec<GrantInfo> {
    match client.call(Call::ListGrants).unwrap() {
        Reply::Grants(grants) => grants,
        other => panic!("unexpected reply: {other:?}"),
    }
}

fn audit(client: &mut Client) -> Vec<AuditEntry> {
    match client
        .call(Call::AuditTail(AuditTail { count: 100 }))
        .unwrap()
    {
        Reply::Audit(entries) => entries,
        other => panic!("unexpected reply: {other:?}"),
    }
}

/// Takes the creator's grant away, so the test binary is a stranger again.
fn revoke_all(client: &mut Client) {
    for grant in grants(client) {
        client
            .call(Call::RevokeGrant(ById { id: grant.id }))
            .unwrap();
    }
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

struct Sleeper(Child);

impl Sleeper {
    fn spawn(program: &str, args: &[&str]) -> (Sleeper, OwnedFd) {
        let child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        settled(&child);
        let pidfd = pidfd_open(child.id()).unwrap();
        (Sleeper(child), pidfd)
    }
}

impl Drop for Sleeper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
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
fn a_program_reads_back_what_it_stored_and_every_read_is_logged() {
    let daemon = Daemon::start("lifecycle");
    let (mut client, hello) = Client::connect(&daemon.socket, "test").unwrap();
    assert_eq!(hello.state, StoreState::Uninitialised);
    assert_eq!(code(client.call(Call::ListGrants)), ErrorCode::Invalid);

    let reply = client
        .call(Call::Init(Init {
            password: Secret::from("pw"),
        }))
        .unwrap();
    let Reply::Init(init) = reply else {
        panic!("unexpected reply: {reply:?}");
    };
    assert_eq!(
        init.recovery_code.split('-').count(),
        8,
        "{}",
        init.recovery_code
    );
    assert_eq!(
        code(client.call(Call::Init(Init {
            password: Secret::from("again"),
        }))),
        ErrorCode::Exists
    );

    let id = add(
        &mut client,
        "Mail",
        &[("service", "mail"), ("user", "ada")],
        "hunter2",
    );

    // A later connection from the same program holds the creator's grant: no
    // password, full metadata.
    let mut later = daemon.connect();
    let found = search(&mut later, &[("service", "mail")]);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].id, id);
    assert_eq!(found[0].collection, init.default_collection);
    assert_eq!(found[0].access, Access::Granted);
    assert_eq!(found[0].meta.as_ref().unwrap().label, "Mail");
    assert_eq!(read(&mut later, id).unwrap(), "hunter2");

    let Reply::Status(status) = later.call(Call::Status).unwrap() else {
        panic!("not a status");
    };
    assert_eq!((status.collections, status.items), (1, 1));
    assert!(!status.authenticated);

    let Reply::Whoami(me) = later.call(Call::Whoami).unwrap() else {
        panic!("not a subject");
    };
    assert_eq!(me.class, Class::UserBinary);
    assert_eq!(me.pid, std::process::id());

    let log = audit(&mut later);
    let events: Vec<_> = log
        .iter()
        .map(|entry| (entry.record.event.as_str(), entry.record.outcome.as_str()))
        .collect();
    assert_eq!(
        events,
        [
            ("Init", "ok"),
            ("CreateItem", "ok"),
            ("GetSecret", "released")
        ]
    );
    let release = &log[2].record;
    assert_eq!(release.items, [id]);
    assert_eq!(release.op, Some(Op::Read));
    assert!(release.grant.is_some());
    let subject = release.subject.as_ref().unwrap();
    assert_eq!(
        subject.exe,
        std::env::current_exe().unwrap().to_string_lossy()
    );
    assert!(subject.sha256.is_some());

    let Reply::AuditVerify(verdict) = later.call(Call::AuditVerify).unwrap() else {
        panic!("not a verdict");
    };
    assert!(verdict.ok);
    assert_eq!(verdict.records, 3);
}

#[test]
fn a_stranger_needs_the_password_and_can_turn_it_into_a_grant() {
    let (daemon, mut admin, _init) = Daemon::initialised("consent");
    let id = add(&mut admin, "Bank", &[("service", "bank")], "0000");
    revoke_all(&mut admin);

    let mut client = daemon.connect();
    // The item can be found by its exact attributes, but says nothing more.
    let found = search(&mut client, &[("service", "bank")]);
    assert_eq!(found[0].access, Access::Ask);
    assert!(found[0].meta.is_none());

    let refusal = read(&mut client, id).unwrap_err();
    assert_eq!(refusal.code, ErrorCode::NeedsConsent);
    assert_eq!(refusal.level, Some(Level::Password));
    assert_eq!(code(client.call(Call::ListGrants)), ErrorCode::NeedsConsent);
    let wants = |lifetime| {
        Call::RequestAccess(RequestAccess {
            items: vec![id],
            ops: Ops::READ,
            lifetime,
        })
    };
    assert_eq!(
        code(client.call(wants(Lifetime::Persistent))),
        ErrorCode::NeedsConsent
    );

    assert_eq!(code(authenticate(&mut client, "wrong")), ErrorCode::Denied);
    assert!(read(&mut client, id).is_err());
    authenticate(&mut client, "pw").unwrap();
    assert_eq!(read(&mut client, id).unwrap(), "0000");
    assert_eq!(
        search(&mut client, &[("service", "bank")])[0].access,
        Access::Granted
    );

    // The password alone leaves nothing behind...
    let mut other = daemon.connect();
    assert!(read(&mut other, id).is_err());

    // ...unless it is turned into a grant, here a read-only one.
    let Reply::Access(access) = client.call(wants(Lifetime::Persistent)).unwrap() else {
        panic!("not an access reply");
    };
    assert_eq!(access.granted, [id]);
    assert_eq!(access.lifetime, Lifetime::Persistent);
    assert_eq!(read(&mut other, id).unwrap(), "0000");
    assert_eq!(
        code(other.call(Call::DeleteItem(ById { id }))),
        ErrorCode::NeedsConsent
    );

    let held = grants(&mut client);
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].origin, Origin::Consent);
    assert_eq!(held[0].ops, Ops::READ);
    assert!(matches!(held[0].subject, SubjectMatch::Digest { .. }));
    assert_eq!(held[0].uses, 1);

    let outcomes: Vec<_> = audit(&mut client)
        .into_iter()
        .filter(|entry| entry.record.event == "GetSecret")
        .map(|entry| (entry.record.outcome, entry.record.grant.is_some()))
        .collect();
    assert_eq!(
        outcomes,
        [
            ("needs-consent".to_owned(), false),
            ("needs-consent".to_owned(), false),
            ("released".to_owned(), false),
            ("needs-consent".to_owned(), false),
            ("released".to_owned(), true),
        ]
    );
}

#[test]
fn a_program_that_asks_in_a_loop_does_not_fill_the_log() {
    let (daemon, mut admin, _init) = Daemon::initialised("loop");
    let id = add(&mut admin, "Bank", &[("service", "bank")], "0000");
    let other = add(&mut admin, "Mail", &[("service", "mail")], "1111");
    revoke_all(&mut admin);

    let mut client = daemon.connect();
    for _ in 0..40 {
        assert_eq!(
            read(&mut client, id).unwrap_err().code,
            ErrorCode::NeedsConsent
        );
    }
    // Another item is another matter.
    assert!(read(&mut client, other).is_err());
    let refused: Vec<_> = audit(&mut admin)
        .into_iter()
        .filter(|entry| entry.record.outcome == "needs-consent")
        .collect();
    let about = |item: Id| {
        refused
            .iter()
            .filter(move |entry| entry.record.items == [item])
    };
    assert_eq!(about(id).count(), 5);
    assert_eq!(about(other).count(), 1);
    // The last one written says that it is not the last there was.
    let details: Vec<_> = about(id)
        .map(|entry| entry.record.detail.as_deref())
        .collect();
    assert!(
        details[..4]
            .iter()
            .all(|detail| !detail.is_some_and(|d| d.contains("counted")))
    );
    assert!(details[4].is_some_and(|detail| detail.contains("counted, not recorded")));
}

#[test]
fn locking_drops_access_and_either_credential_restores_it() {
    let (daemon, mut client, init) = Daemon::initialised("lock");
    let id = add(&mut client, "Mail", &[("service", "mail")], "hunter2");

    client.call(Call::Lock).unwrap();
    assert_eq!(read(&mut client, id).unwrap_err().code, ErrorCode::Locked);
    // Lookup still works on a locked store, so a client does not conclude
    // the secret is missing and overwrite it.
    let found = search(&mut client, &[("service", "mail")]);
    assert_eq!(found[0].access, Access::Locked);
    assert!(found[0].meta.is_none());
    assert_eq!(code(authenticate(&mut client, "pw")), ErrorCode::Locked);
    assert_eq!(
        code(unlock(
            &mut client,
            Credential::Password(Secret::from("nope"))
        )),
        ErrorCode::Denied
    );

    // The recovery code unlocks and lets the password be replaced.
    unlock(
        &mut client,
        Credential::Recovery(Secret::from(init.recovery_code.as_str())),
    )
    .unwrap();
    client
        .call(Call::SetPassword(SetPassword {
            password: Secret::from("new"),
        }))
        .unwrap();
    // The code can be replaced, by whoever has just given the password,
    // and the one from before then opens nothing.
    assert_eq!(
        code(daemon.connect().call(Call::NewRecoveryCode)),
        ErrorCode::NeedsConsent
    );
    authenticate(&mut client, "new").unwrap();
    let Reply::RecoveryCode(newer) = client.call(Call::NewRecoveryCode).unwrap() else {
        panic!("not a recovery code");
    };
    assert_ne!(newer, init.recovery_code);
    assert_eq!(newer.len(), init.recovery_code.len());
    client.call(Call::Lock).unwrap();
    assert_eq!(
        code(unlock(
            &mut client,
            Credential::Recovery(Secret::from(init.recovery_code.as_str())),
        )),
        ErrorCode::Denied
    );
    unlock(
        &mut client,
        Credential::Recovery(Secret::from(newer.as_str())),
    )
    .unwrap();
    let rotated = audit(&mut client)
        .into_iter()
        .filter(|entry| entry.record.event == "NewRecoveryCode")
        .count();
    assert_eq!(rotated, 1);
    client.call(Call::Lock).unwrap();
    assert_eq!(
        code(unlock(
            &mut client,
            Credential::Password(Secret::from("pw"))
        )),
        ErrorCode::Denied
    );

    // A password presented before a lock does not count after it.
    let mut other = daemon.connect();
    unlock(&mut other, Credential::Password(Secret::from("new"))).unwrap();
    assert_eq!(code(client.call(Call::ListGrants)), ErrorCode::NeedsConsent);
    assert_eq!(
        read(&mut client, id).unwrap(),
        "hunter2",
        "the creator's grant was stored"
    );

    let failures = audit(&mut client)
        .into_iter()
        .filter(|entry| entry.record.event == "Unlock" && entry.record.outcome == "failed")
        .count();
    // Two wrong passwords and the recovery code that was replaced.
    assert_eq!(failures, 3);
}

#[test]
fn repeated_wrong_passwords_are_throttled() {
    let (daemon, mut client, _init) = Daemon::initialised("throttle");
    let mut guesser = daemon.connect();
    for _ in 0..5 {
        assert_eq!(code(authenticate(&mut guesser, "guess")), ErrorCode::Denied);
    }
    assert_eq!(
        code(authenticate(&mut guesser, "guess")),
        ErrorCode::RateLimited
    );
    assert_eq!(
        code(authenticate(&mut guesser, "pw")),
        ErrorCode::RateLimited
    );
    // What is already allowed keeps working.
    let id = add(&mut client, "Mail", &[("service", "mail")], "hunter2");
    assert_eq!(read(&mut guesser, id).unwrap(), "hunter2");
}

/// The limit is on tries, however they arrive: many at the same moment
/// are still tried one after the other, each counted before the next.
#[test]
fn wrong_passwords_sent_all_at_once_are_throttled_the_same() {
    let (daemon, _client, _init) = Daemon::initialised("throttle-at-once");
    let ready = Arc::new(std::sync::Barrier::new(24));
    let guessers: Vec<_> = (0..24)
        .map(|_| {
            let mut guesser = daemon.connect();
            let ready = Arc::clone(&ready);
            thread::spawn(move || {
                ready.wait();
                code(authenticate(&mut guesser, "guess"))
            })
        })
        .collect();
    let outcomes: Vec<ErrorCode> = guessers
        .into_iter()
        .map(|guesser| guesser.join().unwrap())
        .collect();
    let tried = outcomes
        .iter()
        .filter(|code| **code == ErrorCode::Denied)
        .count();
    let turned_away = outcomes
        .iter()
        .filter(|code| **code == ErrorCode::RateLimited)
        .count();
    assert_eq!((tried, turned_away), (5, 19), "{outcomes:?}");
}

#[test]
fn a_deny_rule_beats_a_grant_and_policy_survives_a_lock() {
    let (daemon, mut client, _init) = Daemon::initialised("policy");
    let id = add(&mut client, "Mail", &[("service", "mail")], "hunter2");

    let rule = |action| Rule {
        subject: SubjectRule::default(),
        object: ObjectRule::default(),
        op: None,
        channel: None,
        action,
        level: None,
        max_lifetime: None,
        notify: false,
    };
    let mut touch = rule(Action::Ask);
    touch.level = Some(Level::Touch);
    assert_eq!(
        code(client.call(Call::SetPolicy(SetPolicy {
            policy: Policy { rules: vec![touch] },
        }))),
        ErrorCode::Invalid,
        "a touch rule needs a security key on the store"
    );

    let mut deny = rule(Action::Deny);
    deny.object.collection = Some(vec!["default".into()]);
    deny.op = Some(vec![Op::Read]);
    let policy = Policy { rules: vec![deny] };
    client
        .call(Call::SetPolicy(SetPolicy {
            policy: policy.clone(),
        }))
        .unwrap();

    // The creator's grant and a fresh password are both in hand.
    assert_eq!(read(&mut client, id).unwrap_err().code, ErrorCode::Denied);
    assert_eq!(
        search(&mut client, &[("service", "mail")])[0].access,
        Access::Denied
    );
    assert!(
        search(&mut client, &[("service", "mail")])[0]
            .meta
            .is_none()
    );

    client.call(Call::Lock).unwrap();
    unlock(&mut client, Credential::Password(Secret::from("pw"))).unwrap();
    let Reply::Policy(stored) = client.call(Call::GetPolicy).unwrap() else {
        panic!("not a policy");
    };
    assert_eq!(stored, policy);
    assert_eq!(read(&mut client, id).unwrap_err().code, ErrorCode::Denied);

    // Only someone with the password may read or change the rules.
    let mut other = daemon.connect();
    assert_eq!(code(other.call(Call::GetPolicy)), ErrorCode::NeedsConsent);
    assert_eq!(
        code(other.call(Call::SetPolicy(SetPolicy {
            policy: Policy::default(),
        }))),
        ErrorCode::NeedsConsent
    );
}

#[test]
fn items_can_be_replaced_updated_and_deleted_by_their_owner_only() {
    let (daemon, mut admin, _init) = Daemon::initialised("items");
    let pairs = [("service", "mail"), ("user", "ada")];
    let id = add(&mut admin, "Mail", &pairs, "one");

    let replace = |secret: &str| {
        Call::CreateItem(CreateItem {
            collection: CollectionRef::Alias("default".into()),
            label: "Mail".into(),
            attrs: attrs(&pairs),
            secret: Secret::from(secret),
            content_type: "text/plain".into(),
            replace: true,
        })
    };
    let Reply::Item(same) = admin.call(replace("two")).unwrap() else {
        panic!("not an item");
    };
    assert_eq!(same.id, id);
    assert_eq!(read(&mut admin, id).unwrap(), "two");

    revoke_all(&mut admin);
    let mut stranger = daemon.connect();
    assert_eq!(
        code(stranger.call(replace("three"))),
        ErrorCode::NeedsConsent
    );
    let update = |label: &str| {
        Call::UpdateItem(UpdateItem {
            id,
            label: Some(label.into()),
            attrs: None,
            secret: None,
            content_type: None,
        })
    };
    assert_eq!(
        code(stranger.call(update("Stolen"))),
        ErrorCode::NeedsConsent
    );
    assert_eq!(
        code(stranger.call(Call::DeleteItem(ById { id }))),
        ErrorCode::NeedsConsent
    );

    let Reply::Item(updated) = admin.call(update("Post")).unwrap() else {
        panic!("not an item");
    };
    assert_eq!(updated.meta.unwrap().label, "Post");
    assert_eq!(read(&mut admin, id).unwrap(), "two");
    admin.call(Call::DeleteItem(ById { id })).unwrap();
    assert_eq!(
        code(admin.call(Call::GetItem(ById { id }))),
        ErrorCode::NotFound
    );
    assert!(search(&mut admin, &pairs).is_empty());
}

#[test]
fn an_open_collection_shows_metadata_but_not_secrets() {
    let (daemon, mut admin, _init) = Daemon::initialised("open");
    let Reply::Collection(shared) = admin
        .call(Call::CreateCollection(CreateCollection {
            label: "Shared".into(),
            metadata: MetadataMode::Open,
            alias: Some("shared".into()),
        }))
        .unwrap()
    else {
        panic!("not a collection");
    };
    let Reply::Item(item) = admin
        .call(Call::CreateItem(CreateItem {
            collection: CollectionRef::Id(shared.id),
            label: "Wi-Fi".into(),
            attrs: attrs(&[("ssid", "home")]),
            secret: Secret::from("psk"),
            content_type: "text/plain".into(),
            replace: false,
        }))
        .unwrap()
    else {
        panic!("not an item");
    };
    revoke_all(&mut admin);

    let mut stranger = daemon.connect();
    let Reply::Items(listed) = stranger
        .call(Call::ListItems(ListItems {
            collection: CollectionRef::Alias("shared".into()),
        }))
        .unwrap()
    else {
        panic!("not items");
    };
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].access, Access::Ask);
    assert_eq!(listed[0].meta.as_ref().unwrap().label, "Wi-Fi");
    assert_eq!(
        read(&mut stranger, item.id).unwrap_err().code,
        ErrorCode::NeedsConsent
    );

    // Removing a collection, or pointing its alias elsewhere, takes the
    // password.
    assert_eq!(
        code(stranger.call(Call::DeleteCollection(ById { id: shared.id }))),
        ErrorCode::NeedsConsent
    );
    assert_eq!(
        code(stranger.call(Call::CreateCollection(CreateCollection {
            label: "Mine".into(),
            metadata: MetadataMode::Open,
            alias: Some("shared".into()),
        }))),
        ErrorCode::NeedsConsent
    );
    admin
        .call(Call::DeleteCollection(ById { id: shared.id }))
        .unwrap();
    assert_eq!(
        code(stranger.call(Call::GetItem(ById { id: item.id }))),
        ErrorCode::NotFound
    );
}

#[test]
fn a_relay_is_answered_for_the_process_it_names() {
    let (daemon, mut admin, _init) = Daemon::initialised("relay");
    let (mut relay, _) = Client::connect_on(&daemon.socket, "relay", Channel::Relayed).unwrap();
    assert_eq!(code(authenticate(&mut relay, "pw")), ErrorCode::Unsupported);

    let (_sleep, sleep) = Sleeper::spawn("/usr/bin/sleep", &["30"]);
    let (_shell, shell) = Sleeper::spawn("/bin/sh", &["-c", "read line"]);

    // Stored on behalf of sleep: sleep's program owns it, not the relay.
    let Reply::Item(item) = relay
        .call_with_fd(
            Call::CreateItem(CreateItem {
                collection: CollectionRef::Alias("default".into()),
                label: "Token".into(),
                attrs: attrs(&[("app", "sleep")]),
                secret: Secret::from("zzz"),
                content_type: "text/plain".into(),
                replace: false,
            }),
            Some(sleep.as_fd()),
        )
        .unwrap()
    else {
        panic!("not an item");
    };
    let get = || Call::GetSecret(ById { id: item.id });
    assert!(matches!(
        relay.call_with_fd(get(), Some(sleep.as_fd())).unwrap(),
        Reply::Secret(_)
    ));
    assert_eq!(
        code(relay.call_with_fd(get(), Some(shell.as_fd()))),
        ErrorCode::NeedsConsent
    );
    assert_eq!(code(relay.call(get())), ErrorCode::NeedsConsent);
    assert_eq!(
        read(&mut admin, item.id).unwrap(),
        "zzz",
        "the admin just typed the password"
    );

    // Something that is not a pidfd names nobody.
    let (not_a_pidfd, _other) = UnixStream::pair().unwrap();
    assert_eq!(
        code(relay.call_with_fd(get(), Some(not_a_pidfd.as_fd()))),
        ErrorCode::Denied
    );

    let log = audit(&mut admin);
    let release = log
        .iter()
        .find(|entry| entry.record.outcome == "released")
        .unwrap();
    let subject = release.record.subject.as_ref().unwrap();
    assert_eq!(subject.exe, sleep_file());
    assert_eq!(release.record.channel, Some(Channel::Relayed));
    assert!(
        release
            .record
            .detail
            .as_ref()
            .unwrap()
            .starts_with("relayed by ")
    );

    let refused = log
        .iter()
        .find(|entry| entry.record.outcome == "needs-consent")
        .unwrap();
    assert_eq!(
        refused.record.subject.as_ref().unwrap().class,
        Class::Interpreter
    );
    assert!(refused.record.notify);
}

#[test]
fn a_lock_from_the_front_end_says_why() {
    let (_daemon, mut admin, _init) = Daemon::initialised("lock-reason");
    admin
        .call(Call::LockWith(LockWith {
            reason: LockReason::SystemSleep,
        }))
        .unwrap();
    admin
        .call(Call::Unlock(Unlock {
            credential: Credential::Password(Secret::from("pw")),
        }))
        .unwrap();
    admin.call(Call::Lock).unwrap();
    let locks: Vec<_> = audit(&mut admin)
        .into_iter()
        .filter(|entry| entry.record.event == "Lock")
        .map(|entry| entry.record.detail)
        .collect();
    assert_eq!(locks, [Some("system sleep".to_owned()), None]);
}

#[test]
fn a_portal_app_id_names_the_program_in_the_log_and_decides_nothing() {
    const APP: &str = "org.example.App";
    let (daemon, mut admin, _init) = Daemon::initialised("portal");
    let (mut relay, _) = Client::connect_on(&daemon.socket, "relay", Channel::Relayed).unwrap();
    let (_sleep, sleep) = Sleeper::spawn("/usr/bin/sleep", &["30"]);
    let (_shell, shell) = Sleeper::spawn("/bin/sh", &["-c", "read line"]);

    let Reply::Item(item) = relay
        .call_for_portal_app(
            Call::CreateItem(CreateItem {
                collection: CollectionRef::Alias("default".into()),
                label: "Portal key".into(),
                attrs: attrs(&[("app_id", APP)]),
                secret: Secret::from("zzz"),
                content_type: "text/plain".into(),
                replace: false,
            }),
            Some(sleep.as_fd()),
            APP,
        )
        .unwrap()
    else {
        panic!("not an item");
    };

    // The grant the item came with is for the program that made it, by
    // what that program is, not for the app the portal named.
    let Reply::Grants(grants) = admin.call(Call::ListGrants).unwrap() else {
        panic!("not grants");
    };
    let creator = grants
        .iter()
        .find(|grant| grant.object == ObjectMatch::Item(item.id))
        .unwrap();
    assert!(
        !matches!(creator.subject, SubjectMatch::Sandbox { .. }),
        "{:?}",
        creator.subject
    );

    // Another process the portal names the same app for gets nothing
    // from the name.
    let get = || Call::GetSecret(ById { id: item.id });
    assert_eq!(
        code(relay.call_for_portal_app(get(), Some(shell.as_fd()), APP)),
        ErrorCode::NeedsConsent
    );
    assert!(matches!(
        relay
            .call_for_portal_app(get(), Some(sleep.as_fd()), APP)
            .unwrap(),
        Reply::Secret(_)
    ));

    // Only a relaying front end may name an app, and only by an app id.
    let mut direct = daemon.connect();
    assert_eq!(
        code(direct.call_for_portal_app(get(), None, APP)),
        ErrorCode::Denied
    );
    assert_eq!(
        code(relay.call_for_portal_app(get(), Some(sleep.as_fd()), "a b")),
        ErrorCode::Invalid
    );

    let log = audit(&mut admin);
    let release = log
        .iter()
        .find(|entry| entry.record.outcome == "released")
        .unwrap();
    let subject = release.record.subject.as_ref().unwrap();
    assert_eq!(subject.exe, sleep_file());
    assert_eq!(subject.app_id, None);
    let attributed = release.record.portal.as_ref().unwrap();
    assert_eq!(attributed.app_id, APP);
    assert!(!attributed.service_owner);
    assert!(
        release
            .record
            .detail
            .as_deref()
            .unwrap()
            .starts_with("via portal; relayed by ")
    );
    assert_eq!(shown::program(Some(subject)), "sleep");
    assert_eq!(
        vaultd_proto::application::actor_name(&release.record),
        "sleep"
    );
}

#[test]
fn the_password_lets_a_named_program_in_without_a_question() {
    let (daemon, mut admin, _init) = Daemon::initialised("assign");
    let item = add(&mut admin, "Token", &[("app", "sleep")], "zzz");
    revoke_all(&mut admin);
    let (mut relay, _) = Client::connect_on(&daemon.socket, "relay", Channel::Relayed).unwrap();
    let (_sleep, sleep) = Sleeper::spawn("/usr/bin/sleep", &["30"]);
    let get = || Call::GetSecret(ById { id: item });
    assert_eq!(
        code(relay.call_with_fd(get(), Some(sleep.as_fd()))),
        ErrorCode::NeedsConsent
    );

    let assign = |exe: &str, object: ObjectMatch, ops: Ops| {
        Call::AddGrant(AddGrant {
            exe: exe.into(),
            object,
            ops,
        })
    };
    let to_item = ObjectMatch::Item(item);

    // Only whoever just typed the password, into the program that asks.
    assert_eq!(
        code(relay.call(assign("/usr/bin/sleep", to_item, Ops::READ))),
        ErrorCode::Unsupported
    );
    let mut stranger = daemon.connect();
    assert_eq!(
        code(stranger.call(assign("/usr/bin/sleep", to_item, Ops::READ))),
        ErrorCode::NeedsConsent
    );

    // Not for a program that runs whatever it is handed, nor for a script,
    // nor for nothing.
    let refused = |admin: &mut Client, call: Call| match admin.call(call) {
        Err(ClientError::Server(body)) => (body.code, body.msg),
        other => panic!("expected a refusal, got {other:?}"),
    };
    let (why, said) = refused(&mut admin, assign("/bin/sh", to_item, Ops::READ));
    assert_eq!(why, ErrorCode::Invalid);
    assert!(said.contains("asked each time"), "{said}");
    let script = daemon.dir.join("script");
    std::fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (why, said) = refused(
        &mut admin,
        assign(script.to_str().unwrap(), to_item, Ops::READ),
    );
    assert_eq!(why, ErrorCode::Invalid);
    assert!(said.contains("it is a script"), "{said}");
    let (why, _) = refused(&mut admin, assign("/no/such/program", to_item, Ops::READ));
    assert_eq!(why, ErrorCode::Invalid);
    let (why, _) = refused(
        &mut admin,
        assign("/usr/bin/sleep", ObjectMatch::Item(Id::random()), Ops::READ),
    );
    assert_eq!(why, ErrorCode::NotFound);
    let (why, _) = refused(
        &mut admin,
        assign("/usr/bin/sleep", to_item, Ops::default()),
    );
    assert_eq!(why, ErrorCode::Invalid);
    assert!(grants(&mut admin).is_empty());

    // Reading, and nothing else.
    let Reply::Grant(grant) = admin
        .call(assign("/usr/bin/sleep", to_item, Ops::READ))
        .unwrap()
    else {
        panic!("not a grant");
    };
    assert_eq!(
        (grant.object, grant.ops, grant.lifetime, grant.origin),
        (to_item, Ops::READ, Lifetime::Persistent, Origin::Admin)
    );
    let named = match &grant.subject {
        SubjectMatch::Package { exe, .. } | SubjectMatch::Digest { exe, .. } => exe.as_str(),
        other => panic!("unexpected subject: {other:?}"),
    };
    assert_eq!(
        Path::new(named),
        Path::new("/usr/bin/sleep").canonicalize().unwrap()
    );
    assert!(matches!(
        relay.call_with_fd(get(), Some(sleep.as_fd())).unwrap(),
        Reply::Secret(_)
    ));
    let rename = || {
        Call::UpdateItem(UpdateItem {
            id: item,
            label: Some("Renamed".into()),
            attrs: None,
            secret: None,
            content_type: None,
        })
    };
    assert_eq!(
        code(relay.call_with_fd(rename(), Some(sleep.as_fd()))),
        ErrorCode::NeedsConsent
    );
    // Another program is as much a stranger as before.
    let (_shell, shell) = Sleeper::spawn("/usr/bin/cat", &[]);
    assert_eq!(
        code(relay.call_with_fd(get(), Some(shell.as_fd()))),
        ErrorCode::NeedsConsent
    );

    // Said again with more, it is the same permission, wider.
    let Reply::Grant(wider) = admin
        .call(assign("/usr/bin/sleep", to_item, Ops::ALL))
        .unwrap()
    else {
        panic!("not a grant");
    };
    assert_eq!((wider.id, wider.ops), (grant.id, Ops::ALL));
    assert_eq!(grants(&mut admin).len(), 1);
    assert!(matches!(
        relay.call_with_fd(rename(), Some(sleep.as_fd())).unwrap(),
        Reply::Item(_)
    ));

    // It is in the log, and it is still there after the store was locked.
    let log = audit(&mut admin);
    let record = &log
        .iter()
        .find(|entry| entry.record.event == "AddGrant")
        .expect("a record of the permission")
        .record;
    assert_eq!(record.grant, Some(grant.id));
    assert_eq!(record.items, [item]);
    assert_eq!(record.detail.as_deref(), Some("for /usr/bin/sleep"));
    admin.call(Call::Lock).unwrap();
    unlock(&mut admin, Credential::Password(Secret::from("pw"))).unwrap();
    assert!(matches!(
        relay.call_with_fd(get(), Some(sleep.as_fd())).unwrap(),
        Reply::Secret(_)
    ));
}

#[test]
fn the_first_request_must_be_hello() {
    let daemon = Daemon::start("hello");
    let sock = UnixStream::connect(&daemon.socket).unwrap();
    let request = frame::encode(&Request {
        id: 9,
        call: Call::Status,
    })
    .unwrap();
    frame::send(sock.as_fd(), &request, None).unwrap();
    let reply = frame::recv(sock.as_fd()).unwrap().unwrap();
    let response: Response = frame::decode(&reply.payload).unwrap();
    assert_eq!(response.id, 9);
    assert!(matches!(
        response.outcome,
        Outcome::Err(ErrorBody {
            code: ErrorCode::Invalid,
            ..
        })
    ));

    // Garbage ends the connection instead of hanging it.
    frame::send(sock.as_fd(), b"not cbor", None).unwrap();
    let reply = frame::recv(sock.as_fd()).unwrap().unwrap();
    let response: Response = frame::decode(&reply.payload).unwrap();
    assert!(matches!(response.outcome, Outcome::Err(_)));
    assert!(frame::recv(sock.as_fd()).unwrap().is_none());
}

#[test]
fn audit_records_older_than_they_are_kept_for_are_dropped() {
    let (daemon, mut client, _init) = Daemon::initialised("prune");
    add(&mut client, "Mail", &[("service", "mail")], "hunter2");
    add(&mut client, "Chat", &[("service", "chat")], "hunter3");
    let written = audit(&mut client).len();
    assert!(written >= 3);

    // Once the clock has moved on a second, all of that is in the past.
    let second = || {
        let now = std::time::SystemTime::now();
        now.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
    };
    let then = second();
    while second() == then {
        thread::sleep(Duration::from_millis(5));
    }

    // Another core on the same store, told to keep nothing that is past.
    let socket = daemon.dir.join("s2");
    let core = Core::open(
        &daemon.dir.join("data"),
        Config {
            kdf: Some(KdfParams::TESTING),
            journal: None,
            relayers: vec![std::env::current_exe().unwrap()],
            audit_keep: Some(Duration::ZERO),
            consent: Settings::default(),
        },
    )
    .unwrap();
    let listener = server::listen(&socket).unwrap();
    thread::spawn(move || server::serve(listener, Arc::new(core)));
    let mut tidy = Client::connect(&socket, "test").unwrap().0;
    unlock(&mut tidy, Credential::Password(Secret::from("pw"))).unwrap();

    let left = audit(&mut tidy);
    let first = &left[0];
    assert_eq!(first.record.event, "AuditPrune");
    assert_eq!(first.seq, written as u64 + 1);
    assert_eq!(
        first.record.detail.as_deref(),
        Some(format!("records 1 to {written}").as_str())
    );
    assert_eq!(left.len(), 2, "{left:?}");
    assert_eq!(left[1].record.event, "Unlock");

    // What is left still verifies, and new records join it.
    match tidy.call(Call::AuditVerify).unwrap() {
        Reply::AuditVerify(verdict) => {
            assert!(verdict.ok);
            assert_eq!(verdict.records, 2);
        }
        other => panic!("unexpected reply: {other:?}"),
    }
    // The first core, which keeps everything, goes on from there.
    add(&mut client, "Later", &[("service", "later")], "hunter4");
    match client.call(Call::AuditVerify).unwrap() {
        Reply::AuditVerify(verdict) => assert!(verdict.ok, "{verdict:?}"),
        other => panic!("unexpected reply: {other:?}"),
    }
}

#[test]
fn roots_socket_tells_anyone_else_to_use_sudo() {
    // SAFETY: getuid has no preconditions.
    if unsafe { libc::getuid() } == 0 {
        eprintln!("not run: this test is root, whom the socket answers");
        return;
    }
    let dir = std::env::temp_dir().join(format!("vaultd-it-admin-{}", Id::random()));
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("admin.sock");
    let core = Core::open(
        &dir.join("data"),
        Config {
            kdf: Some(KdfParams::TESTING),
            journal: None,
            relayers: Vec::new(),
            audit_keep: None,
            consent: Settings::default(),
        },
    )
    .unwrap();
    let listener = server::listen(&socket).unwrap();
    thread::spawn(move || server::serve_root(listener, Arc::new(core)));

    // Whether the Hello goes out before the core hangs up or after, the
    // client reads the reason and not a reset connection.
    for _ in 0..20 {
        match Client::connect(&socket, "test") {
            Err(ClientError::Server(body)) => {
                assert_eq!(body.code, ErrorCode::Denied);
                assert_eq!(
                    body.msg,
                    "only root can use this socket. Run the command with sudo."
                );
            }
            Err(other) => panic!("turned away without a word: {other}"),
            Ok(_) => panic!("let in"),
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_program_reading_many_secrets_at_once_raises_one_alarm() {
    let (daemon, mut client, _) = Daemon::initialised("sweep");
    let ids: Vec<Id> = (0..vaultd::alarm::ITEMS)
        .map(|n| {
            add(
                &mut client,
                &format!("Item {n}"),
                &[("n", &n.to_string())],
                "s",
            )
        })
        .collect();
    let mut watcher = daemon.connect();
    watcher.call(Call::Subscribe).unwrap();

    for id in &ids {
        read(&mut client, *id).unwrap();
    }
    // More of the same sweep is not a second alarm.
    read(&mut client, ids[0]).unwrap();

    let mut alarms = Vec::new();
    while let Some(event) = watcher
        .next_event(Some(Duration::from_millis(500)))
        .unwrap()
    {
        if let Event::Alert(alert) = event {
            alarms.push(alert);
        }
    }
    assert_eq!(alarms.len(), 1, "{alarms:?}");
    let alarm = &alarms[0];
    assert_eq!(alarm.record.event, "Sweep");
    assert!(alarm.record.notify);
    assert_eq!(alarm.record.items.len(), ids.len());
    // The default collection's labels are encrypted in the store, and the
    // desktop's history is not.
    assert!(alarm.labels.is_empty(), "{:?}", alarm.labels);

    let log = audit(&mut client);
    assert_eq!(log.iter().filter(|e| e.record.event == "Sweep").count(), 1);
}

#[test]
fn preview_does_not_inherit_the_inspectors_proof_or_consume_access() {
    let (daemon, mut admin, _) = Daemon::initialised("preview");
    let id = add(
        &mut admin,
        "Mail",
        &[("service", "mail")],
        "never displayed",
    );
    let before = grants(&mut admin);
    let g = before
        .iter()
        .find(|g| g.object == ObjectMatch::Item(id))
        .unwrap();
    let preview = |s: &SubjectMatch| {
        Call::Preview(Preview::Application {
            application: application::Application::direct(s),
            item: id,
            op: Op::Read,
            channel: Channel::Relayed,
        })
    };
    let mut unverified = daemon.connect();
    assert_eq!(
        code(unverified.call(preview(&g.subject))),
        ErrorCode::NeedsConsent
    );
    for _ in 0..2 {
        let Reply::Preview(p) = admin.call(preview(&g.subject)).unwrap() else {
            panic!()
        };
        assert_eq!(p.decision, DecisionKind::Allow);
        assert_eq!(p.grant, Some(g.id));
    }
    let unknown = SubjectMatch::Instance(1);
    let Reply::Preview(p) = admin.call(preview(&unknown)).unwrap() else {
        panic!()
    };
    assert_eq!(p.decision, DecisionKind::Unknown);
    let unrelated = SubjectMatch::Package {
        name: "other".into(),
        exe: "/usr/bin/other".into(),
    };
    let Reply::Preview(p) = admin.call(preview(&unrelated)).unwrap() else {
        panic!()
    };
    assert_ne!(p.decision, DecisionKind::Allow);
    let after = grants(&mut admin);
    assert_eq!(after.iter().find(|e| e.id == g.id).unwrap().uses, g.uses);
    assert!(
        !audit(&mut admin)
            .iter()
            .any(|e| e.record.event == "GetSecret")
    );
}

#[test]
fn a_reviewed_grant_rechecks_the_identity_revision_and_operation() {
    let (_daemon, mut admin, _) = Daemon::initialised("reviewed");
    let id = add(&mut admin, "Mail", &[("service", "mail")], "secret");
    let Reply::Item(item) = admin.call(Call::GetItem(ById { id })).unwrap() else {
        panic!()
    };
    let revision = item.revision.unwrap();
    let exe = sleep_file().to_owned();
    let Reply::GrantSubject(subject) = admin.call(Call::ReviewGrant { exe: exe.clone() }).unwrap()
    else {
        panic!()
    };
    let commit = |subject, revision, assign| Call::GrantIfCurrent {
        grant: AddGrant {
            exe: exe.clone(),
            ops: Ops::READ,
            object: ObjectMatch::Item(id),
        },
        revision,
        subject,
        assign,
    };
    let before = grants(&mut admin).len();
    assert_eq!(
        code(admin.call(commit(SubjectMatch::Instance(7), revision, false))),
        ErrorCode::Denied
    );
    assert_eq!(
        code(admin.call(commit(subject.clone(), revision, true))),
        ErrorCode::Denied
    );
    assert_eq!(
        code(admin.call(commit(subject.clone(), revision + 1, false))),
        ErrorCode::Invalid
    );
    assert_eq!(grants(&mut admin).len(), before);
    assert!(matches!(
        admin.call(commit(subject, revision, false)),
        Ok(Reply::Grant(_))
    ));
}
