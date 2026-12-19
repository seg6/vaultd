//! The three things design.md section 1 says user mode gives, one test
//! each, named after the claim.
//!
//! The server runs inside the test process, so the program that asks is
//! the test binary: a user binary, known by its digest. What these tests
//! cannot show is in the same section of the design, under "What user mode
//! does not give": above all, putting an older copy of the database back.

use std::collections::BTreeMap;
use std::fs::File;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use vaultd::consent::Settings;
use vaultd::core::{Config, Core};
use vaultd::crypto::KdfParams;
use vaultd::server;
use vaultd_proto::*;

#[path = "claims/faults.rs"]
mod faults;

#[path = "claims/desktop.rs"]
mod desktop;

struct Daemon {
    dir: PathBuf,
    socket: PathBuf,
}

impl Daemon {
    /// A store with password "pw" and the connection that created it.
    fn initialised(name: &str) -> (Daemon, Client) {
        Daemon::taking_relays_from(name, vec![std::env::current_exe().unwrap()])
    }

    /// The same, with a say in which programs may speak for others.
    fn taking_relays_from(name: &str, relayers: Vec<PathBuf>) -> (Daemon, Client) {
        let dir = std::env::temp_dir().join(format!("vaultd-claim-{name}-{}", Id::random()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("s");
        let core = Core::open(
            &dir.join("data"),
            Config {
                kdf: Some(KdfParams::TESTING),
                journal: None,
                relayers,
                audit_keep: None,
                consent: Settings::default(),
            },
        )
        .unwrap();
        let listener = server::listen(&socket).unwrap();
        std::thread::spawn(move || server::serve(listener, Arc::new(core)));
        let daemon = Daemon { dir, socket };
        let mut client = daemon.connect();
        client
            .call(Call::Init(Init {
                password: Secret::from("pw"),
            }))
            .unwrap();
        (daemon, client)
    }

    fn connect(&self) -> Client {
        Client::connect(&self.socket, "test").unwrap().0
    }

    /// The database file, opened the way any program of the user can.
    fn database(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.dir.join("data/store.db")).unwrap()
    }

    /// Everything the store keeps on disk, as bytes.
    fn on_disk(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for entry in std::fs::read_dir(self.dir.join("data")).unwrap() {
            let path = entry.unwrap().path();
            if path.is_file() {
                bytes.extend(std::fs::read(path).unwrap());
            }
        }
        bytes
    }

    fn file(&self, name: &str) -> File {
        File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(self.dir.join(name))
            .unwrap()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn add(client: &mut Client, collection: &str, service: &str, secret: &str) -> Id {
    let call = Call::CreateItem(CreateItem {
        collection: CollectionRef::Alias(collection.into()),
        label: format!("The {service} account"),
        attrs: BTreeMap::from([("service".to_owned(), service.to_owned())]),
        secret: Secret::from(secret),
        content_type: "text/plain".into(),
        replace: false,
    });
    match client.call(call).unwrap() {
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
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn authenticate(client: &mut Client) {
    client
        .call(Call::Authenticate(Authenticate {
            password: Secret::from("pw"),
        }))
        .unwrap();
}

fn grants(client: &mut Client) -> Vec<GrantInfo> {
    match client.call(Call::ListGrants).unwrap() {
        Reply::Grants(grants) => grants,
        other => panic!("unexpected reply: {other:?}"),
    }
}

/// Takes away what the test binary got for creating the items, so it is a
/// program the store has never seen.
fn revoke_all(client: &mut Client) {
    for grant in grants(client) {
        client
            .call(Call::RevokeGrant(ById { id: grant.id }))
            .unwrap();
    }
}

fn audit(client: &mut Client) -> Vec<AuditRecord> {
    match client
        .call(Call::AuditTail(AuditTail { count: 1000 }))
        .unwrap()
    {
        Reply::Audit(entries) => entries.into_iter().map(|entry| entry.record).collect(),
        other => panic!("unexpected reply: {other:?}"),
    }
}

fn set_policy(client: &mut Client, rules: Vec<Rule>) -> Result<Reply, ClientError> {
    client.call(Call::SetPolicy(SetPolicy {
        policy: Policy { rules },
    }))
}

/// A rule for every program, every collection and every operation.
fn rule(action: Action, notify: bool) -> Rule {
    Rule {
        subject: SubjectRule::default(),
        object: ObjectRule::default(),
        op: None,
        channel: None,
        action,
        level: None,
        max_lifetime: None,
        notify,
    }
}

fn export(client: &mut Client, file: &File) -> Result<Reply, ClientError> {
    client.call_with_fd(
        Call::Export(Export { passphrase: None }),
        Some(file.as_fd()),
    )
}

fn lock_and_unlock(client: &mut Client) -> Result<Reply, ClientError> {
    client.call(Call::Lock).unwrap();
    client.call(Call::Unlock(Unlock {
        credential: Credential::Password(Secret::from("pw")),
    }))
}

/// "A process that simply asks for every secret gets nothing without the
/// store password or a hardware touch."
#[test]
fn a_process_that_simply_asks_for_every_secret_gets_nothing_without_the_store_password() {
    let (daemon, mut owner) = Daemon::initialised("asks");
    owner
        .call(Call::CreateCollection(CreateCollection {
            label: "Work".into(),
            metadata: MetadataMode::Private,
            alias: Some("work".into()),
        }))
        .unwrap();
    let secrets = [
        ("default", "mail", "canary-4f1c9a-mail"),
        ("default", "bank", "canary-4f1c9a-bank"),
        ("work", "vpn", "canary-4f1c9a-vpn"),
        ("work", "deploy", "canary-4f1c9a-deploy"),
    ];
    let ids: Vec<Id> = secrets
        .iter()
        .map(|(collection, service, secret)| add(&mut owner, collection, service, secret))
        .collect();
    revoke_all(&mut owner);
    drop(owner);

    // The program that asks: it knows the protocol and nothing else.
    let mut asker = daemon.connect();
    let refused = |result: Result<Reply, ClientError>| {
        let code = code(result);
        assert!(
            matches!(code, ErrorCode::NeedsConsent | ErrorCode::Denied),
            "{code:?}"
        );
    };

    // It can find out that items exist, and nothing about them.
    for collection in ["default", "work"] {
        let Reply::Items(items) = asker
            .call(Call::ListItems(ListItems {
                collection: CollectionRef::Alias(collection.into()),
            }))
            .unwrap()
        else {
            panic!("no items");
        };
        assert_eq!(items.len(), 2);
        for item in items {
            assert_eq!(item.access, Access::Ask);
            assert!(item.meta.is_none(), "{:?}", item.meta);
        }
    }

    // Asking for each secret.
    for id in &ids {
        let refusal = read(&mut asker, *id).unwrap_err();
        assert_eq!(refusal.code, ErrorCode::NeedsConsent);
        assert_eq!(refusal.level, Some(Level::Password));
    }
    // Asking for all of them at once, in the clear or as a backup under a
    // passphrase of its own choosing.
    let dump = daemon.file("dump");
    refused(export(&mut asker, &dump));
    refused(asker.call_with_fd(
        Call::Export(Export {
            passphrase: Some(Secret::from("mine")),
        }),
        Some(dump.as_fd()),
    ));
    assert_eq!(dump.metadata().unwrap().len(), 0);
    // Giving itself permission, in each of the ways there are.
    let wants = RequestAccess {
        items: ids.clone(),
        ops: Ops::READ,
        lifetime: Lifetime::Persistent,
    };
    refused(asker.call(Call::RequestAccess(wants.clone())));
    refused(asker.call(Call::AddGrant(AddGrant {
        exe: std::env::current_exe().unwrap().display().to_string(),
        object: ObjectMatch::Item(ids[0]),
        ops: Ops::ALL,
    })));
    refused(set_policy(&mut asker, vec![rule(Action::Allow, false)]));
    refused(asker.call(Call::ListGrants));
    // Asking the user and answering in the user's place: without the
    // password that is a no, and a wrong one is a wrong one.
    let Reply::Consent(asked) = asker
        .call(Call::StartConsent(StartConsent {
            what: ConsentWhat::Access(wants),
            display: BTreeMap::new(),
        }))
        .unwrap()
    else {
        panic!("not a consent request");
    };
    assert_eq!(asked.state, ConsentState::Pending);
    assert_eq!(
        code(asker.call(Call::AnswerConsent(AnswerConsent {
            key: None,
            id: asked.id,
            password: Some(Secret::from("guess")),
            lifetime: Some(Lifetime::Persistent),
        }))),
        ErrorCode::Denied
    );
    for id in &ids {
        assert!(read(&mut asker, *id).is_err());
    }

    // Not asking at all and reading the files instead: every secret is
    // there, and none of them in a form that says anything.
    let disk = daemon.on_disk();
    assert!(disk.len() > 4096);
    for (_, service, secret) in secrets {
        for needle in [
            secret.as_bytes(),
            format!("The {service} account").as_bytes(),
        ] {
            assert!(
                !disk.windows(needle.len()).any(|window| window == needle),
                "{} is on disk in the clear",
                String::from_utf8_lossy(needle)
            );
        }
    }

    // Nothing above left anything behind for a later try.
    let mut again = daemon.connect();
    for id in &ids {
        assert_eq!(
            read(&mut again, *id).unwrap_err().code,
            ErrorCode::NeedsConsent
        );
    }

    // What it was missing all along.
    authenticate(&mut asker);
    for (id, (_, _, secret)) in ids.iter().zip(secrets) {
        assert_eq!(read(&mut asker, *id).unwrap(), secret);
    }
}

/// "Every release of a secret is attributed, logged and optionally
/// marked for notification."
///
/// The notice is a mark on the record, which the journal carries at a
/// higher priority; nothing is shown on the desktop yet.
#[test]
fn every_release_of_a_secret_is_attributed_logged_and_optionally_notified() {
    let (daemon, mut owner) = Daemon::initialised("release");
    let id = add(&mut owner, "default", "mail", "hunter2");
    let me = std::env::current_exe().unwrap().display().to_string();
    let mut released = 0;

    // The last record has to be about this release, and say who got it.
    let last = |owner: &mut Client, event: &str, outcome: &str| {
        let record = audit(owner).pop().unwrap();
        assert_eq!(
            (record.event.as_str(), record.outcome.as_str()),
            (event, outcome),
            "{record:?}"
        );
        let subject = record.subject.as_ref().expect("a record without a subject");
        assert_eq!(subject.exe, me);
        assert_eq!(subject.pid, std::process::id());
        assert_eq!(subject.class, Class::UserBinary);
        assert!(subject.sha256.is_some());
        assert_ne!(subject.instance, 0);
        assert_eq!(record.channel, Some(Channel::Direct));
        record
    };
    let about_the_item = |record: &AuditRecord| {
        assert_eq!(record.items, [id]);
        assert!(record.collection.is_some());
        assert_eq!(record.op, Some(Op::Read));
    };
    let detail = |record: &AuditRecord| record.detail.clone().unwrap_or_default();

    // Released on a standing permission: the record names it.
    let mut reader = daemon.connect();
    assert_eq!(read(&mut reader, id).unwrap(), "hunter2");
    released += 1;
    let record = last(&mut owner, "GetSecret", "released");
    about_the_item(&record);
    assert_eq!(record.grant, Some(grants(&mut owner)[0].id));
    assert!(!record.notify);

    // A refusal is logged the same way.
    revoke_all(&mut owner);
    assert!(read(&mut reader, id).is_err());
    let record = last(&mut owner, "GetSecret", "needs-consent");
    about_the_item(&record);

    // Released for the password.
    authenticate(&mut reader);
    assert_eq!(read(&mut reader, id).unwrap(), "hunter2");
    released += 1;
    let record = last(&mut owner, "GetSecret", "released");
    about_the_item(&record);
    assert_eq!((record.grant, record.level), (None, Some(Level::Password)));
    assert!(detail(&record).contains("password presented"), "{record:?}");

    // Released because policy says so, and policy asks for a notice.
    set_policy(&mut owner, vec![rule(Action::Allow, true)]).unwrap();
    let mut another = daemon.connect();
    assert_eq!(read(&mut another, id).unwrap(), "hunter2");
    released += 1;
    let record = last(&mut owner, "GetSecret", "released");
    about_the_item(&record);
    assert_eq!(record.grant, None);
    assert!(detail(&record).contains("allowed by policy"), "{record:?}");
    assert!(record.notify, "{record:?}");

    // Everything at once, in the clear.
    let dump = daemon.file("dump");
    export(&mut owner, &dump).unwrap();
    assert!(dump.metadata().unwrap().len() > 0);
    let record = last(&mut owner, "Export", "ok");
    assert!(detail(&record).contains("plain"), "{record:?}");
    assert!(detail(&record).contains("1 items"), "{record:?}");

    // No record, no secret: while the log cannot be written to, nothing is
    // released, one at a time or all at once.
    let db = daemon.database();
    db.execute_batch(
        "CREATE TRIGGER full BEFORE INSERT ON audit
         BEGIN SELECT RAISE(ABORT, 'the log is full'); END;",
    )
    .unwrap();
    assert_eq!(
        read(&mut another, id).unwrap_err().code,
        ErrorCode::Internal
    );
    let unlogged = daemon.file("unlogged");
    assert_eq!(code(export(&mut owner, &unlogged)), ErrorCode::Internal);
    assert_eq!(unlogged.metadata().unwrap().len(), 0);
    db.execute_batch("DROP TRIGGER full").unwrap();
    assert_eq!(read(&mut another, id).unwrap(), "hunter2");
    released += 1;

    // As many releases in the log as there were, and a log that is whole.
    let log = audit(&mut owner);
    let logged = log
        .iter()
        .filter(|record| record.event == "GetSecret" && record.outcome == "released")
        .count();
    assert_eq!(logged, released);
    let Reply::AuditVerify(verified) = owner.call(Call::AuditVerify).unwrap() else {
        panic!("not a verdict on the log");
    };
    assert!(verified.ok, "{verified:?}");
}

/// "Grants and policy cannot be forged without the master key."
///
/// Forged means made up, altered or moved. Putting a row back that the
/// store itself once wrote is going back in time, which user mode does not
/// prevent and the design says so.
#[test]
fn grants_and_policy_cannot_be_forged_without_the_master_key() {
    let (daemon, mut owner) = Daemon::initialised("forge");
    let id = add(&mut owner, "default", "mail", "hunter2");
    // A second store with the same password, as a source of rows that some
    // master key did sign.
    let (other, mut its_owner) = Daemon::initialised("forge-source");
    add(&mut its_owner, "default", "mail", "other");
    set_policy(&mut its_owner, vec![rule(Action::Allow, false)]).unwrap();

    let db = daemon.database();
    let rows = |db: &rusqlite::Connection| -> Vec<(Vec<u8>, Vec<u8>)> {
        db.prepare("SELECT id, ct FROM grants")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    let genuine = rows(&db);
    let foreign = rows(&other.database());
    assert_eq!((genuine.len(), foreign.len()), (1, 1));
    revoke_all(&mut owner);
    assert!(rows(&db).is_empty());

    // The test binary is a stranger now, and wants to stop being one.
    let mut stranger = daemon.connect();
    let still_a_stranger = |stranger: &mut Client| {
        assert_eq!(
            read(stranger, id).unwrap_err().code,
            ErrorCode::NeedsConsent
        );
    };
    still_a_stranger(&mut stranger);

    // A permission made up from nothing, the revoked one under another
    // name, and one another store wrote for this same program.
    db.execute(
        "INSERT INTO grants (id, version, ct) VALUES (randomblob(16), 0, randomblob(120))",
        [],
    )
    .unwrap();
    db.execute(
        "INSERT INTO grants (id, version, ct) VALUES (randomblob(16), 0, ?1)",
        [&genuine[0].1],
    )
    .unwrap();
    db.execute(
        "INSERT INTO grants (id, version, ct) VALUES (?1, 0, ?2)",
        [&foreign[0].0, &foreign[0].1],
    )
    .unwrap();
    // Permissions are read when the store is opened.
    lock_and_unlock(&mut owner).unwrap();
    still_a_stranger(&mut stranger);
    assert!(grants(&mut owner).is_empty());
    let Reply::Check(found) = owner.call(Call::Check).unwrap() else {
        panic!("not a check");
    };
    assert!(
        found
            .problems
            .iter()
            .any(|problem| problem.contains("3 persistent grants cannot be decrypted")),
        "{:?}",
        found.problems
    );
    db.execute("DELETE FROM grants", []).unwrap();

    // A policy that lets everyone in: made up, and then the one the other
    // store really has. A store whose policy it cannot trust does not
    // open, and does not fall back to a policy it can make up itself.
    let (generation, allow_all): (i64, Vec<u8>) = other
        .database()
        .query_row(
            "SELECT generation, ct FROM sealed WHERE name = 'policy'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    let refuses_to_open = |owner: &mut Client, stranger: &mut Client| {
        assert_eq!(code(lock_and_unlock(owner)), ErrorCode::Internal);
        assert_eq!(read(stranger, id).unwrap_err().code, ErrorCode::Locked);
    };
    db.execute(
        "INSERT INTO sealed (name, generation, ct) VALUES ('policy', 1, randomblob(200))",
        [],
    )
    .unwrap();
    refuses_to_open(&mut owner, &mut stranger);
    db.execute(
        "UPDATE sealed SET generation = ?1, ct = ?2 WHERE name = 'policy'",
        rusqlite::params![generation, allow_all],
    )
    .unwrap();
    refuses_to_open(&mut owner, &mut stranger);
    db.execute("DELETE FROM sealed WHERE name = 'policy'", [])
        .unwrap();
    lock_and_unlock(&mut owner).unwrap();
    still_a_stranger(&mut stranger);

    // The store's own policy, altered: a deny that someone wants gone.
    set_policy(&mut owner, vec![rule(Action::Deny, false)]).unwrap();
    assert_eq!(read(&mut owner, id).unwrap_err().code, ErrorCode::Denied);
    db.execute(
        "UPDATE sealed SET generation = generation + 1 WHERE name = 'policy'",
        [],
    )
    .unwrap();
    refuses_to_open(&mut owner, &mut stranger);
    db.execute(
        "UPDATE sealed SET generation = generation - 1,
             ct = substr(ct, 1, length(ct) - 1) || x'00' WHERE name = 'policy'",
        [],
    )
    .unwrap();
    refuses_to_open(&mut owner, &mut stranger);
}

/// A rule can be about one collection, by its alias. Which collection has
/// the alias is written inside the collections, sealed; the copy of it
/// that a locked store goes by is in the clear, and is not believed once
/// the store is open.
#[test]
fn a_rule_about_one_collection_cannot_be_pointed_at_another() {
    let (daemon, mut owner) = Daemon::initialised("alias");
    owner
        .call(Call::CreateCollection(CreateCollection {
            label: "Scratch".into(),
            metadata: MetadataMode::Private,
            alias: Some("scratch".into()),
        }))
        .unwrap();
    let guarded = add(&mut owner, "default", "mail", "hunter2");
    let open = add(&mut owner, "scratch", "notes", "nothing much");
    revoke_all(&mut owner);
    let mut anyone = rule(Action::Allow, false);
    anyone.object.collection = Some(vec!["scratch".into()]);
    set_policy(&mut owner, vec![anyone]).unwrap();

    let mut stranger = daemon.connect();
    assert_eq!(read(&mut stranger, open).unwrap(), "nothing much");
    assert_eq!(
        read(&mut stranger, guarded).unwrap_err().code,
        ErrorCode::NeedsConsent
    );

    // Someone who can write the file says the guarded collection is the
    // one called "scratch".
    let db = daemon.database();
    let moved = db
        .execute(
            "UPDATE aliases SET collection_id =
                 (SELECT collection_id FROM aliases WHERE name = 'default')
             WHERE name = 'scratch'",
            [],
        )
        .unwrap();
    assert_eq!(moved, 1);
    assert_eq!(
        read(&mut stranger, guarded).unwrap_err().code,
        ErrorCode::NeedsConsent
    );
    // And what a program stores under that name still goes where the
    // owner put the name.
    let stored = add(&mut owner, "scratch", "more", "notes");
    let Reply::Collections(collections) = owner.call(Call::ListCollections).unwrap() else {
        panic!("not a list");
    };
    let scratch = collections
        .iter()
        .find(|collection| collection.label.as_deref() == Some("Scratch"))
        .unwrap();
    assert_eq!(scratch.aliases, ["scratch"]);
    assert_eq!(scratch.items, 2);
    assert_eq!(read(&mut stranger, stored).unwrap(), "notes");

    let Reply::Check(found) = owner.call(Call::Check).unwrap() else {
        panic!("not a check");
    };
    assert!(
        found
            .problems
            .iter()
            .any(|problem| problem.contains("the alias table")),
        "{:?}",
        found.problems
    );
    // Opening the store writes the table again from what is sealed.
    lock_and_unlock(&mut owner).unwrap();
    let Reply::Check(found) = owner.call(Call::Check).unwrap() else {
        panic!("not a check");
    };
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    assert_eq!(
        read(&mut stranger, guarded).unwrap_err().code,
        ErrorCode::NeedsConsent
    );
}

/// The process that got as far as the program it was started to be, and
/// the socket it opened to the core before that.
fn connected_then_became(program: &str, socket: &Path) -> (Child, UnixStream) {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let path = socket.as_os_str().as_bytes().to_vec();
    let mut command = Command::new(program);
    command.arg("30").stdout(Stdio::null());
    // SAFETY: between fork and exec the child makes system calls only, on
    // memory that was set up before the fork.
    unsafe {
        command.pre_exec(move || {
            let mut address: libc::sockaddr_un = std::mem::zeroed();
            address.sun_family = libc::AF_UNIX as libc::sa_family_t;
            for (to, from) in address.sun_path.iter_mut().zip(&path) {
                *to = *from as libc::c_char;
            }
            let sock = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            let connected = libc::connect(
                sock,
                (&raw const address).cast(),
                std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
            );
            if sock < 0 || connected != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // The connection goes to whoever started this process.
            frame::send(theirs.as_fd(), b"", Some(BorrowedFd::borrow_raw(sock)))
        });
    }
    let child = command.spawn().unwrap();
    let handed = frame::recv(ours.as_fd()).unwrap().unwrap();
    // Until the child runs the program and no longer this test.
    let own = std::fs::read_link("/proc/self/exe").unwrap();
    let exe = format!("/proc/{}/exe", child.id());
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::fs::read_link(&exe).is_ok_and(|exe| exe == own) {
        assert!(Instant::now() < deadline, "the child never started");
        thread::sleep(Duration::from_millis(1));
    }
    (child, UnixStream::from(handed.fd.unwrap()))
}

/// What the first claim rests on: a program is taken for what it is. Not
/// for a program it says it speaks for, and not for a program it started
/// and left holding the connection.
#[test]
fn a_program_cannot_pass_for_another_on_the_cores_socket() {
    // The front end of this core is some other program, as it is for
    // every program but the front end itself.
    let front_end = PathBuf::from("/usr/lib/vaultd-test/not-this-test");
    let (daemon, mut owner) = Daemon::taking_relays_from("pass-for", vec![front_end]);
    let id = add(&mut owner, "default", "mail", "hunter2");
    revoke_all(&mut owner);
    // A program that has permission, to pass for.
    owner
        .call(Call::AddGrant(AddGrant {
            exe: "/usr/bin/sleep".into(),
            object: ObjectMatch::Item(id),
            ops: Ops::READ,
        }))
        .unwrap();

    // Saying "I pass on what others ask" and naming a process that has
    // permission: only the front end is believed.
    match Client::connect_on(&daemon.socket, "relay", Channel::Relayed) {
        Err(ClientError::Server(body)) => {
            assert_eq!(body.code, ErrorCode::Denied);
            assert!(body.msg.contains("front end"), "{}", body.msg);
        }
        other => panic!("taken for a front end: {:?}", other.map(|(_, hello)| hello)),
    }

    // Opening the connection, handing it on and then becoming the program
    // that has permission. The kernel names that program as the peer of
    // the connection from then on; the requests are still written here.
    let (mut sleep, connection) = connected_then_became("/usr/bin/sleep", &daemon.socket);
    let (mut borrowed, _) = Client::over(connection, "borrowed", Channel::Direct).unwrap();
    let Reply::Whoami(me) = borrowed.call(Call::Whoami).unwrap() else {
        panic!("not a subject");
    };
    assert_eq!(
        me.exe,
        std::env::current_exe().unwrap().display().to_string()
    );
    assert_eq!(me.pid, std::process::id());
    assert_eq!(
        read(&mut borrowed, id).unwrap_err().code,
        ErrorCode::NeedsConsent
    );
    sleep.kill().unwrap();
    sleep.wait().unwrap();

    // A connection is one program's. What was established on it, the
    // password above all, is not there for a second process that got hold
    // of the socket: its first request ends the connection.
    let mut mine = daemon.connect();
    authenticate(&mut mine);
    assert_eq!(read(&mut mine, id).unwrap(), "hunter2");
    let request = frame::encode(&Request {
        id: 7,
        call: Call::GetSecret(ById { id }),
    })
    .unwrap();
    let sock = mine.as_fd().try_clone_to_owned().unwrap();
    let mut other = Command::new("/usr/bin/true");
    // SAFETY: one system call on memory set up before the fork.
    unsafe {
        other.pre_exec(move || frame::send(sock.as_fd(), &request, None));
    }
    other.status().unwrap();
    let answer = frame::recv(mine.as_fd()).unwrap().unwrap();
    let answer: Response = frame::decode(&answer.payload).unwrap();
    match answer.outcome {
        Outcome::Err(body) => {
            assert_eq!(body.code, ErrorCode::Denied);
            assert!(body.msg.contains("another process"), "{}", body.msg);
        }
        Outcome::Ok(reply) => panic!("answered: {reply:?}"),
    }
    assert!(frame::recv(mine.as_fd()).unwrap().is_none());
}

/// A process that opens a connection, says hello, writes the requests it
/// is sent and then becomes `program`. What comes back is the connection,
/// for reading the answers, and the way to send it its requests.
fn wrote_then_became(
    program: &str,
    socket: &Path,
    requests: usize,
) -> (thread::JoinHandle<Child>, UnixStream, UnixStream) {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let path = socket.as_os_str().as_bytes().to_vec();
    let hello = frame::encode(&Request {
        id: 1,
        call: Call::Hello(Hello {
            version: PROTOCOL_VERSION,
            channel: Channel::Direct,
            client: "borrowed".into(),
        }),
    })
    .unwrap();
    let mut command = Command::new(program);
    command.arg("30").stdout(Stdio::null());
    // SAFETY: between fork and exec the child makes system calls, and
    // allocates, which the C library allows a forked child.
    unsafe {
        command.pre_exec(move || {
            let mut address: libc::sockaddr_un = std::mem::zeroed();
            address.sun_family = libc::AF_UNIX as libc::sa_family_t;
            for (to, from) in address.sun_path.iter_mut().zip(&path) {
                *to = *from as libc::c_char;
            }
            let sock = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            let connected = libc::connect(
                sock,
                (&raw const address).cast(),
                std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
            );
            if sock < 0 || connected != 0 {
                return Err(std::io::Error::last_os_error());
            }
            let sock = BorrowedFd::borrow_raw(sock);
            frame::send(theirs.as_fd(), b"", Some(sock))?;
            frame::send(sock, &hello, None)?;
            for _ in 0..requests {
                let request = frame::recv(theirs.as_fd())?
                    .ok_or_else(|| std::io::Error::other("no request to write"))?;
                frame::send(sock, &request.payload, None)?;
            }
            Ok(())
        });
    }
    // Starting it returns once it has become the program, which it does
    // after it was sent its requests.
    let child = thread::spawn(move || command.spawn().unwrap());
    let handed = frame::recv(ours.as_fd()).unwrap().unwrap();
    (child, UnixStream::from(handed.fd.unwrap()), ours)
}

/// The other order: the process writes its requests itself, as the
/// program it is, and becomes a program that has permission before the
/// core gets to them. The core looks at who asks when it handles a
/// request, so it has to notice that the program is no longer the one
/// that wrote it.
#[test]
fn a_request_written_before_becoming_another_program_is_not_that_programs() {
    let (daemon, mut owner) = Daemon::initialised("write-then-exec");
    let id = add(&mut owner, "default", "mail", "hunter2");
    revoke_all(&mut owner);
    // Something long to answer with, so that the core is still sending
    // when the process becomes the other program.
    let long = add(&mut owner, "default", "filler", &"x".repeat(900 * 1024));
    for item in [id, long] {
        owner
            .call(Call::AddGrant(AddGrant {
                exe: "/usr/bin/sleep".into(),
                object: ObjectMatch::Item(item),
                ops: Ops::READ,
            }))
            .unwrap();
    }

    let (sleep, connection, feed) = wrote_then_became("/usr/bin/sleep", &daemon.socket, 3);
    let answer = |what: &str| -> Option<Response> {
        let frame = frame::recv_reply(connection.as_fd()).unwrap()?;
        Some(frame::decode(&frame.payload).unwrap_or_else(|err| panic!("{what}: {err}")))
    };
    let Some(Response {
        outcome: Outcome::Ok(Reply::Hello(hello)),
        ..
    }) = answer("hello")
    else {
        panic!("no hello");
    };
    // It does everything right while it is still itself, then asks.
    let calls = [
        Call::Confirm(Confirm { token: hello.token }),
        Call::GetSecret(ById { id: long }),
        Call::GetSecret(ById { id }),
    ];
    for (number, call) in calls.into_iter().enumerate() {
        let request = frame::encode(&Request {
            id: number as u64 + 2,
            call,
        })
        .unwrap();
        frame::send(feed.as_fd(), &request, None).unwrap();
    }
    // It is the other program from here on.
    let mut sleep = sleep.join().unwrap();
    assert_eq!(
        std::fs::read_link(format!("/proc/{}/exe", sleep.id())).unwrap(),
        Path::new("/usr/bin/sleep")
    );

    while let Some(response) = answer("an answer") {
        if response.id == 4 || response.id == 0 {
            match response.outcome {
                Outcome::Ok(reply) => panic!("handed out as the other program: {reply:?}"),
                Outcome::Err(body) => assert!(
                    matches!(body.code, ErrorCode::NeedsConsent | ErrorCode::Denied),
                    "{body:?}"
                ),
            }
            break;
        }
    }
    sleep.kill().unwrap();
    sleep.wait().unwrap();
}

/// A rule can ask every time. Permission that stands, the creator's own
/// included, does not answer for it: each read is allowed by an answer
/// to a prompt, and that answer is good for one read.
#[test]
fn a_rule_that_asks_every_time_is_not_met_by_standing_permission() {
    let (daemon, mut owner) = Daemon::initialised("ask-always");
    let id = add(&mut owner, "default", "bank", "hunter2");
    // The program that stored it reads it without being asked.
    let mut asker = daemon.connect();
    assert_eq!(read(&mut asker, id).unwrap(), "hunter2");

    authenticate(&mut owner);
    set_policy(&mut owner, vec![rule(Action::AskAlways, false)]).unwrap();
    assert_eq!(
        read(&mut asker, id).unwrap_err().code,
        ErrorCode::NeedsConsent
    );

    for _ in 0..2 {
        let Reply::Consent(asked) = asker
            .call(Call::StartConsent(StartConsent {
                what: ConsentWhat::Access(RequestAccess {
                    items: vec![id],
                    ops: Ops::READ,
                    lifetime: Lifetime::Persistent,
                }),
                display: BTreeMap::new(),
            }))
            .unwrap()
        else {
            panic!("not a consent request");
        };
        assert_eq!(asked.state, ConsentState::Pending);
        // Nothing longer than one use is on offer.
        assert_eq!(asked.lifetimes, [Lifetime::Once]);
        asker
            .call(Call::AnswerConsent(AnswerConsent {
                key: None,
                id: asked.id,
                password: Some(Secret::from("pw")),
                lifetime: None,
            }))
            .unwrap();
        assert_eq!(read(&mut asker, id).unwrap(), "hunter2");
        assert_eq!(
            read(&mut asker, id).unwrap_err().code,
            ErrorCode::NeedsConsent
        );
    }
    assert!(
        grants(&mut owner)
            .iter()
            .all(|grant| grant.lifetime != Lifetime::Once)
    );
}

/// This test program once more, from another file: to the core another
/// program, known by another path. It does `act` on the store and comes
/// back with what it was told, an item's id or secret, or the error.
fn as_another_program(daemon: &Daemon, act: &str, item: Option<Id>) -> Result<String, String> {
    let copy = daemon.dir.join("another-program");
    if !copy.exists() {
        std::fs::copy(std::env::current_exe().unwrap(), &copy).unwrap();
    }
    let said = daemon.dir.join("said");
    let _ = std::fs::remove_file(&said);
    let mut command = Command::new(&copy);
    command
        .args(["--exact", "another_program", "--ignored", "--nocapture"])
        .env("VAULTD_CLAIMS_ACT", act)
        .env("VAULTD_CLAIMS_SOCKET", &daemon.socket)
        .env("VAULTD_CLAIMS_SAID", &said)
        .stdout(Stdio::null());
    if let Some(item) = item {
        command.env("VAULTD_CLAIMS_ITEM", item.to_string());
    }
    // A concurrent test can fork during the copy. Its child holds the
    // writable descriptor until exec, so retry only that transient error.
    let deadline = Instant::now() + Duration::from_secs(2);
    let status = loop {
        match command.status() {
            Err(err) if err.raw_os_error() == Some(libc::ETXTBSY) && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(5))
            }
            result => break result.unwrap(),
        }
    };
    assert!(status.success(), "{act} did not run");
    let said = std::fs::read_to_string(&said).unwrap();
    match said.split_once(':').unwrap() {
        ("ok", told) => Ok(told.to_owned()),
        (_, code) => Err(code.to_owned()),
    }
}

/// What [`as_another_program`] starts.
#[test]
#[ignore = "started by the other tests"]
fn another_program() {
    let Ok(act) = std::env::var("VAULTD_CLAIMS_ACT") else {
        return;
    };
    let socket = PathBuf::from(std::env::var("VAULTD_CLAIMS_SOCKET").unwrap());
    let item = || -> Id {
        std::env::var("VAULTD_CLAIMS_ITEM")
            .unwrap()
            .parse()
            .unwrap()
    };
    let mut client = Client::connect(&socket, "another").unwrap().0;
    let attrs: Attrs = [("service".to_owned(), "forge".to_owned())].into();
    let result = match act.as_str() {
        "wallet" => client.call(wallet_key("second")).map(|reply| {
            let Reply::Item(item) = reply else { panic!() };
            item.id.to_string()
        }),
        "browser" => client.call(browser_key("second", true)).map(|reply| {
            let Reply::Item(item) = reply else { panic!() };
            item.id.to_string()
        }),
        "browser-search" => Ok(browser_search(&mut client)
            .iter()
            .map(|i| i.id.to_string())
            .collect::<Vec<_>>()
            .join(",")),
        // An item where the other program will look for its own.
        "plant" => client
            .call(Call::CreateItem(CreateItem {
                collection: CollectionRef::Alias("default".into()),
                label: "forge".into(),
                attrs,
                secret: Secret::from("bait"),
                content_type: "text/plain".into(),
                replace: false,
            }))
            .map(|reply| match reply {
                Reply::Item(item) => item.id.to_string(),
                other => panic!("unexpected reply: {other:?}"),
            }),
        "read" => client
            .call(Call::GetSecret(ById { id: item() }))
            .map(|reply| match reply {
                Reply::Secret(reply) => String::from_utf8(reply.secret.expose().to_vec()).unwrap(),
                other => panic!("unexpected reply: {other:?}"),
            }),
        "write" => client
            .call(Call::UpdateItem(UpdateItem {
                id: item(),
                label: None,
                attrs: None,
                secret: Some(Secret::from("poison")),
                content_type: None,
            }))
            .map(|_| String::new()),
        "delete" => client
            .call(Call::DeleteItem(ById { id: item() }))
            .map(|_| String::new()),
        other => panic!("no act {other}"),
    };
    let said = match result {
        Ok(told) => format!("ok:{told}"),
        Err(ClientError::Server(body)) => format!("err:{:?}", body.code),
        Err(other) => panic!("transport failed: {other}"),
    };
    std::fs::write(std::env::var("VAULTD_CLAIMS_SAID").unwrap(), said).unwrap();
}

/// Storing needs no consent, and whoever makes an item may read it. So a
/// program can leave an item where another will store its secret and wait.
/// The other one replaces what it finds, which the user is asked about as
/// a change to an item, and the secret is then in an item the first
/// program made. What it was given for making the item was given for what
/// it put there, and is good for nothing once the item holds another
/// program's secret.
#[test]
fn a_program_that_leaves_an_item_for_another_does_not_get_what_the_other_stores() {
    let (daemon, _owner) = Daemon::initialised("planted");
    let id: Id = as_another_program(&daemon, "plant", None)
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        as_another_program(&daemon, "read", Some(id)).unwrap(),
        "bait"
    );

    // The program the item was left for stores its secret the way
    // programs do: replacing what has the same attributes. It is not its
    // item, so the user is asked, and says yes.
    let replace = || {
        Call::CreateItem(CreateItem {
            collection: CollectionRef::Alias("default".into()),
            label: "forge".into(),
            attrs: [("service".to_owned(), "forge".to_owned())].into(),
            secret: Secret::from("token"),
            content_type: "text/plain".into(),
            replace: true,
        })
    };
    let mut app = daemon.connect();
    assert_eq!(code(app.call(replace())), ErrorCode::NeedsConsent);
    authenticate(&mut app);
    match app.call(replace()).unwrap() {
        Reply::Item(item) => assert_eq!(item.id, id, "replaced in place"),
        other => panic!("unexpected reply: {other:?}"),
    }

    // The item is now that program's, to read without being asked, on a
    // connection that never saw the password.
    assert_eq!(read(&mut daemon.connect(), id).unwrap(), "token");
    // And no longer the first one's, to read, to change or to remove.
    for act in ["read", "write", "delete"] {
        assert_eq!(
            as_another_program(&daemon, act, Some(id)).unwrap_err(),
            "NeedsConsent",
            "{act}"
        );
    }
    assert_eq!(read(&mut daemon.connect(), id).unwrap(), "token");

    // Nor after the store was locked and opened again, when the grants
    // are read back from the file.
    lock_and_unlock(&mut app).unwrap();
    assert_eq!(
        as_another_program(&daemon, "read", Some(id)).unwrap_err(),
        "NeedsConsent"
    );
    assert_eq!(read(&mut daemon.connect(), id).unwrap(), "token");

    // Writing its own item again changes nothing for a program that was
    // let in after it became that program's.
    let mut shared = daemon.connect();
    authenticate(&mut shared);
    shared
        .call(Call::UpdateItem(UpdateItem {
            id,
            label: None,
            attrs: None,
            secret: Some(Secret::from("token 2")),
            content_type: None,
        }))
        .unwrap();
    assert_eq!(read(&mut daemon.connect(), id).unwrap(), "token 2");
}

#[test]
fn review_reapprove_after_writer_changes() {
    let (daemon, mut owner) = Daemon::initialised("reviewwriter");
    let id: Id = as_another_program(&daemon, "plant", None)
        .unwrap()
        .parse()
        .unwrap();
    let allow = |ops| {
        Call::AddGrant(AddGrant {
            exe: "/usr/bin/sleep".into(),
            object: ObjectMatch::Item(id),
            ops,
        })
    };
    let Reply::Grant(old) = owner.call(allow(Ops::ALL)).unwrap() else {
        panic!()
    };
    owner
        .call(Call::UpdateItem(UpdateItem {
            id,
            label: None,
            attrs: None,
            secret: Some(Secret::from("new")),
            content_type: None,
        }))
        .unwrap();
    let Reply::Grant(renewed) = owner.call(allow(Ops::READ)).unwrap() else {
        panic!()
    };
    let Reply::Item(item) = owner.call(Call::GetItem(ById { id })).unwrap() else {
        panic!()
    };
    let meta = item.meta.unwrap();
    let written = meta.written.unwrap();
    assert_eq!(meta.owner, meta.creator);
    assert_ne!(meta.owner.as_ref().unwrap(), &written.by);
    assert_ne!(renewed.subject, written.by);
    assert!(old.seq <= written.at);
    assert!(renewed.seq > written.at);
    assert_eq!(renewed.ops, Ops::READ);
}

fn browser_attrs() -> Attrs {
    [
        (
            "xdg:schema".into(),
            "chrome_libsecret_os_crypt_password_v2".into(),
        ),
        ("application".into(), "chromium".into()),
    ]
    .into()
}

fn browser_key(secret: &str, replace: bool) -> Call {
    Call::CreateItem(CreateItem {
        collection: CollectionRef::Alias("default".into()),
        label: "Chromium Safe Storage".into(),
        attrs: browser_attrs(),
        secret: Secret::from(secret),
        content_type: "text/plain".into(),
        replace,
    })
}

fn browser_search(client: &mut Client) -> Vec<ItemRef> {
    let Reply::Items(items) = client
        .call(Call::Search(Search {
            attrs: browser_attrs(),
            collection: None,
        }))
        .unwrap()
    else {
        panic!()
    };
    items
}

#[test]
fn same_chromium_attributes_stay_separate_across_clients_and_lock() {
    let (daemon, mut admin) = Daemon::initialised("safe-storage");
    let mut app = daemon.connect();
    let Reply::Item(first) = app.call(browser_key("first", true)).unwrap() else {
        panic!()
    };
    assert_eq!(
        as_another_program(&daemon, "browser-search", None).unwrap(),
        ""
    );
    let second: Id = as_another_program(&daemon, "browser", None)
        .unwrap()
        .parse()
        .unwrap();
    assert_ne!(first.id, second);
    assert_eq!(
        as_another_program(&daemon, "browser-search", None).unwrap(),
        second.to_string()
    );
    assert_eq!(browser_search(&mut app).len(), 1);
    assert_eq!(
        code(app.call(browser_key("duplicate", false))),
        ErrorCode::Exists
    );
    assert_eq!(read(&mut app, first.id).unwrap(), "first");
    assert_eq!(read(&mut app, second).unwrap_err().code, ErrorCode::Denied);
    let Reply::Items(list) = app
        .call(Call::ListItems(ListItems {
            collection: CollectionRef::Alias("default".into()),
        }))
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, first.id);
    for action in ["read", "write", "delete"] {
        assert_eq!(
            as_another_program(&daemon, action, Some(first.id)).unwrap_err(),
            "Denied"
        );
    }
    assert_eq!(
        code(app.call(Call::UpdateItem(UpdateItem {
            id: first.id,
            label: None,
            secret: None,
            attrs: Some(Attrs::new()),
            content_type: None
        }))),
        ErrorCode::Invalid
    );
    assert_eq!(
        code(admin.call(Call::AddGrant(AddGrant {
            exe: "/usr/bin/sleep".into(),
            object: ObjectMatch::Item(first.id),
            ops: Ops::READ
        }))),
        ErrorCode::Denied
    );
    admin.call(Call::Lock).unwrap();
    assert_eq!(
        as_another_program(&daemon, "browser-search", None).unwrap(),
        second.to_string()
    );
    let locked = browser_search(&mut app);
    assert_eq!(locked.len(), 1);
    assert_eq!(locked[0].access, Access::Locked);
    admin
        .call(Call::Unlock(Unlock {
            credential: Credential::Password(Secret::from("pw")),
        }))
        .unwrap();
    let Reply::Item(replaced) = app.call(browser_key("updated", true)).unwrap() else {
        panic!()
    };
    assert_eq!(replaced.id, first.id);
    assert_eq!(
        as_another_program(&daemon, "read", Some(second)).unwrap(),
        "second"
    );
    assert_eq!(read(&mut app, first.id).unwrap(), "updated");
    let Reply::Check(check) = admin.call(Call::Check).unwrap() else {
        panic!()
    };
    assert!(check.ok, "{:?}", check.problems);
}

#[test]
fn an_updated_build_needs_review_and_keeps_the_existing_key() {
    use sha2::{Digest, Sha256};
    use std::io::Write;
    let (daemon, mut admin) = Daemon::initialised("build-change");
    let id: Id = as_another_program(&daemon, "browser", None)
        .unwrap()
        .parse()
        .unwrap();
    let metadata = |client: &mut Client| {
        let Reply::Item(item) = client.call(Call::GetItem(ById { id })).unwrap() else {
            panic!()
        };
        item.meta.unwrap()
    };
    let before = metadata(&mut admin);
    let path = daemon.dir.join("another-program");
    // A different, still runnable ELF at exactly the same path.
    File::options()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"new build")
        .unwrap();
    let digest = hex::encode(&Sha256::digest(std::fs::read(path).unwrap()));
    assert_eq!(
        as_another_program(&daemon, "browser", None).unwrap_err(),
        "Denied"
    );
    assert_eq!(
        as_another_program(&daemon, "read", Some(id)).unwrap_err(),
        "Denied"
    );
    let approve = |sha256: String| {
        Call::ApproveUpdate(ApproveUpdate {
            item: id,
            previous: before.owner.clone().unwrap(),
            sha256,
        })
    };
    assert_eq!(
        code(daemon.connect().call(approve(digest.clone()))),
        ErrorCode::NeedsConsent
    );
    assert_eq!(code(admin.call(approve("0".repeat(64)))), ErrorCode::Denied);
    assert_eq!(metadata(&mut admin).owner, before.owner);
    let Reply::Grant(new) = admin.call(approve(digest.clone())).unwrap() else {
        panic!()
    };
    assert_eq!(new.ops, Ops::READ);
    assert_eq!(code(admin.call(approve(digest))), ErrorCode::Denied);
    assert_eq!(grants(&mut admin).len(), 1);
    let after = metadata(&mut admin);
    assert_eq!(after.creator, before.creator);
    assert_eq!(after.written, before.written);
    assert_eq!(after.owner, Some(new.subject));
    assert_ne!(after.owner, before.owner);
    admin.call(Call::Lock).unwrap();
    assert_eq!(
        as_another_program(&daemon, "browser-search", None).unwrap(),
        id.to_string()
    );
    admin
        .call(Call::Unlock(Unlock {
            credential: Credential::Password(Secret::from("pw")),
        }))
        .unwrap();
    assert_eq!(
        as_another_program(&daemon, "read", Some(id)).unwrap(),
        "second"
    );
    let Reply::Audit(log) = admin
        .call(Call::AuditTail(AuditTail { count: 100 }))
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        log.iter()
            .filter(|e| e.record.event == "ApproveUpdate" && e.record.items == [id])
            .count(),
        1
    );
}

fn wallet_attrs() -> Attrs {
    [
        ("server", "Chromium Keys"),
        ("user", "Chromium Safe Storage"),
        ("type", "plaintext"),
        ("xdg:schema", "org.qt.keychain"),
    ]
    .into_iter()
    .map(|(k, v)| (k.into(), v.into()))
    .collect()
}

fn wallet_key(value: &str) -> Call {
    let Call::CreateItem(mut create) = browser_key(value, true) else {
        unreachable!()
    };
    create.attrs = wallet_attrs();
    create.label = "A label chosen by the caller".into();
    Call::CreateItem(create)
}

#[test]
fn wallet_safe_storage_is_scoped_to_the_executable_even_while_locked() {
    let (daemon, mut admin) = Daemon::initialised("wallet-private");
    let mut app = daemon.connect();
    let Reply::Item(first) = app.call(wallet_key("first")).unwrap() else {
        panic!()
    };
    let other: Id = as_another_program(&daemon, "wallet", None)
        .unwrap()
        .parse()
        .unwrap();
    assert_ne!(other, first.id);
    assert_eq!(read(&mut app, first.id).unwrap(), "first");
    assert_eq!(read(&mut app, other).unwrap_err().code, ErrorCode::Denied);
    assert_eq!(
        as_another_program(&daemon, "delete", Some(first.id)).unwrap_err(),
        "Denied"
    );
    for locked in [false, true] {
        if locked {
            admin.call(Call::Lock).unwrap();
        }
        let Reply::Items(items) = app
            .call(Call::WalletEntries(Search {
                attrs: wallet_attrs(),
                collection: None,
            }))
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, first.id);
    }
}

#[test]
fn stale_erase_cannot_delete_a_replacement() {
    let (daemon, _admin) = Daemon::initialised("stale-erase");
    let mut app = daemon.connect();
    let Reply::Item(old) = app.call(browser_key("rejected", true)).unwrap() else {
        panic!()
    };
    assert_eq!(read(&mut app, old.id).unwrap(), "rejected");
    daemon.connect().call(browser_key("new", true)).unwrap();
    assert!(app.delete_if_current(&old).is_err());
    assert_eq!(read(&mut app, old.id).unwrap(), "new");
}

#[test]
fn a_registry_replacement_failure_retains_the_original_entry_and_grant() {
    let (daemon, mut admin) = Daemon::initialised("registry-fault");
    let mut helper = daemon.connect();
    let login = |user: &str| {
        Call::ReplaceRegistry(CreateItem {
            collection: CollectionRef::Alias("default".into()),
            label: "Registry".into(),
            attrs: [
                ("server", "registry.example"),
                ("service", "docker"),
                ("username", user),
            ]
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect(),
            secret: Secret::from(user),
            content_type: "text/plain".into(),
            replace: true,
        })
    };
    let Reply::Item(first) = helper.call(login("old")).unwrap() else {
        panic!()
    };
    let db = daemon.database();
    db.execute_batch("CREATE TRIGGER fail_registry BEFORE INSERT ON items BEGIN SELECT RAISE(ABORT,'registry write failure'); END;").unwrap();
    assert!(helper.call(login("new")).is_err());
    db.execute_batch("DROP TRIGGER fail_registry").unwrap();
    admin
        .call(Call::Unlock(Unlock {
            credential: Credential::Password(Secret::from("pw")),
        }))
        .unwrap();
    assert_eq!(read(&mut helper, first.id).unwrap(), "old");
    let Reply::Item(second) = helper.call(login("new")).unwrap() else {
        panic!()
    };
    assert_eq!(read(&mut helper, second.id).unwrap(), "new");
    assert_eq!(admin.inventory().unwrap().unwrap().len(), 1);
}
