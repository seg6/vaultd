//! Backups, restoring from them, and the check that reads everything back.
//!
//! The server runs inside the test process, so the calling subject is the
//! test binary itself, in every store a test starts: a program that stored
//! something in one store is the same program to the store it is restored
//! into.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use vaultd::consent::Settings;
use vaultd::core::{Config, Core};
use vaultd::crypto::KdfParams;
use vaultd::server;
use vaultd_proto::*;

struct Daemon {
    dir: PathBuf,
    socket: PathBuf,
}

impl Daemon {
    fn start(name: &str) -> Daemon {
        let dir = std::env::temp_dir().join(format!("vaultd-backup-{name}-{}", Id::random()));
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

    /// A store with the given password and the connection that created it,
    /// on which the password counts as just presented.
    fn initialised(name: &str, password: &str) -> (Daemon, Client, Id) {
        let daemon = Daemon::start(name);
        let mut client = daemon.connect();
        let reply = client
            .call(Call::Init(Init {
                password: Secret::from(password),
            }))
            .unwrap();
        let Reply::Init(init) = reply else {
            panic!("unexpected reply: {reply:?}");
        };
        (daemon, client, init.default_collection)
    }

    /// A new, empty file for a backup to go into.
    fn file(&self, name: &str) -> File {
        File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(self.dir.join(name))
            .unwrap()
    }

    /// A second connection to the database file, to damage it with.
    fn database(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.dir.join("data/store.db")).unwrap()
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

fn add(client: &mut Client, collection: &str, label: &str, about: Attrs, secret: &[u8]) -> Id {
    match client
        .call(Call::CreateItem(CreateItem {
            collection: CollectionRef::Alias(collection.into()),
            label: label.into(),
            attrs: about,
            secret: Secret::new(secret.to_vec()),
            content_type: "application/octet-stream".into(),
            replace: false,
        }))
        .unwrap()
    {
        Reply::Item(item) => item.id,
        other => panic!("unexpected reply: {other:?}"),
    }
}

fn failure(result: Result<Reply, ClientError>) -> ErrorBody {
    match result {
        Err(ClientError::Server(body)) => body,
        other => panic!("expected a protocol error, got {other:?}"),
    }
}

fn export(
    client: &mut Client,
    file: &File,
    passphrase: Option<&str>,
) -> Result<Exported, ErrorBody> {
    let call = Call::Export(Export {
        passphrase: passphrase.map(Secret::from),
    });
    match client.call_with_fd(call, Some(file.as_fd())) {
        Ok(Reply::Exported(exported)) => Ok(exported),
        Ok(other) => panic!("unexpected reply: {other:?}"),
        Err(ClientError::Server(body)) => Err(body),
        Err(other) => panic!("transport failed: {other}"),
    }
}

fn import(
    client: &mut Client,
    file: &File,
    passphrase: &str,
    grants: bool,
) -> Result<Imported, ErrorBody> {
    let call = Call::Import(Import {
        passphrase: Some(Secret::from(passphrase)),
        grants,
    });
    match client.call_with_fd(call, Some(file.as_fd())) {
        Ok(Reply::Imported(imported)) => Ok(imported),
        Ok(other) => panic!("unexpected reply: {other:?}"),
        Err(ClientError::Server(body)) => Err(body),
        Err(other) => panic!("transport failed: {other}"),
    }
}

fn check(client: &mut Client) -> CheckReply {
    match client.call(Call::Check).unwrap() {
        Reply::Check(found) => found,
        other => panic!("unexpected reply: {other:?}"),
    }
}

fn authenticate(client: &mut Client, password: &str) {
    client
        .call(Call::Authenticate(Authenticate {
            password: Secret::from(password),
        }))
        .unwrap();
}

fn everything(mut file: &File) -> Vec<u8> {
    file.seek(SeekFrom::Start(0)).unwrap();
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    bytes
}

fn audited(client: &mut Client, event: &str) -> Vec<AuditRecord> {
    match client
        .call(Call::AuditTail(AuditTail { count: 1000 }))
        .unwrap()
    {
        Reply::Audit(entries) => entries
            .into_iter()
            .map(|entry| entry.record)
            .filter(|record| record.event == event)
            .collect(),
        other => panic!("unexpected reply: {other:?}"),
    }
}

/// One item as a client sees it.
#[derive(PartialEq)]
struct Item {
    id: Id,
    about: ItemMeta,
    secret: Vec<u8>,
    content_type: String,
}

impl std::fmt::Debug for Item {
    /// A failed comparison prints both sides; megabytes of secret would
    /// bury the difference.
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let shown = &self.secret[..self.secret.len().min(16)];
        write!(
            out,
            "Item {{ {} {:?} {} {} bytes starting {shown:?} }}",
            self.id,
            self.about,
            self.content_type,
            self.secret.len()
        )
    }
}

/// One collection as a client sees it.
#[derive(Debug, PartialEq)]
struct Collection {
    id: Id,
    label: Option<String>,
    metadata: MetadataMode,
    aliases: Vec<String>,
    created: i64,
    modified: i64,
    items: Vec<Item>,
}

/// Everything a backup is meant to carry, read the way a client reads it.
#[derive(Debug, PartialEq)]
struct Picture {
    collections: Vec<Collection>,
    /// Standing permissions, without the counters of their use.
    grants: Vec<String>,
    policy: String,
}

/// Takes the picture of a store. Secrets are read on a connection that has
/// not presented the password, so they come out only where a standing
/// permission of this program allows it.
fn picture(daemon: &Daemon, password: &str) -> Picture {
    let mut reader = daemon.connect();
    let Reply::Collections(listed) = reader.call(Call::ListCollections).unwrap() else {
        panic!("no collections");
    };
    let mut collections = Vec::new();
    for info in listed {
        let Reply::Items(refs) = reader
            .call(Call::ListItems(ListItems {
                collection: CollectionRef::Id(info.id),
            }))
            .unwrap()
        else {
            panic!("no items");
        };
        let mut items = Vec::new();
        for item in refs {
            let Reply::Secret(secret) = reader.call(Call::GetSecret(ById { id: item.id })).unwrap()
            else {
                panic!("no secret");
            };
            items.push(Item {
                id: item.id,
                about: *item.meta.expect("the owner sees what it stored"),
                secret: secret.secret.expose().to_vec(),
                content_type: secret.content_type,
            });
        }
        items.sort_by_key(|item| item.id.to_string());
        assert_eq!(items.len() as u64, info.items);
        let mut aliases = info.aliases;
        aliases.sort();
        collections.push(Collection {
            id: info.id,
            label: info.label,
            metadata: info.metadata,
            aliases,
            created: info.created,
            modified: info.modified,
            items,
        });
    }
    collections.sort_by_key(|collection| collection.id.to_string());

    let mut admin = daemon.connect();
    authenticate(&mut admin, password);
    let Reply::Grants(grants) = admin.call(Call::ListGrants).unwrap() else {
        panic!("no grants");
    };
    let mut grants: Vec<String> = grants
        .into_iter()
        .map(|grant| {
            format!(
                "{} {:?} {:?} {:?} {:?} {:?} {:?} {}",
                grant.id,
                grant.subject,
                grant.object,
                grant.ops,
                grant.level,
                grant.lifetime,
                grant.origin,
                grant.created
            )
        })
        .collect();
    grants.sort();
    let Reply::Policy(policy) = admin.call(Call::GetPolicy).unwrap() else {
        panic!("no policy");
    };
    Picture {
        collections,
        grants,
        policy: format!("{policy:?}"),
    }
}

/// A policy that is not the built-in one.
fn a_policy() -> Policy {
    let mut rule = Rule {
        subject: SubjectRule::default(),
        object: ObjectRule::default(),
        op: Some(vec![Op::Delete]),
        channel: None,
        action: Action::Ask,
        level: Some(Level::Password),
        max_lifetime: Some(Lifetime::Once),
        notify: false,
    };
    rule.object.collection = Some(vec!["work".into()]);
    Policy { rules: vec![rule] }
}

/// A store with a bit of everything in it.
fn a_store(name: &str) -> (Daemon, Client) {
    let (daemon, mut client, _default) = Daemon::initialised(name, "pw");
    client
        .call(Call::CreateCollection(CreateCollection {
            label: "Wörk ☂".into(),
            metadata: MetadataMode::Open,
            alias: Some("work".into()),
        }))
        .unwrap();
    add(
        &mut client,
        "default",
        "Mail",
        attrs(&[("service", "mail"), ("user", "ada")]),
        b"hunter2",
    );
    add(&mut client, "default", "", Attrs::new(), b"");
    add(
        &mut client,
        "work",
        "A key that is not text",
        attrs(&[("kind", "key"), ("ключ", "значение")]),
        &[0, 159, 146, 150, 255, 10, 13],
    );
    // More than fits into one frame, all together.
    for part in 0..4u8 {
        add(
            &mut client,
            "work",
            &format!("Large {part}"),
            attrs(&[("part", &part.to_string())]),
            &vec![part; 300 * 1024],
        );
    }
    client
        .call(Call::SetPolicy(SetPolicy { policy: a_policy() }))
        .unwrap();
    (daemon, client)
}

#[test]
fn a_backup_restores_a_store_item_for_item() {
    let (source, mut client) = a_store("round-trip");
    let original = picture(&source, "pw");
    assert_eq!(original.collections.len(), 2);
    assert_eq!(original.grants.len(), 7);

    let backup = source.file("backup.vaultd");
    let wrote = export(&mut client, &backup, Some("a passphrase")).unwrap();
    assert_eq!(
        wrote,
        Exported {
            collections: 2,
            items: 7,
            grants: 7,
        }
    );
    let bytes = everything(&backup);
    assert!(bytes.starts_with(b"VAULTD-BACKUP\n"));
    assert!(bytes.len() > 1024 * 1024);
    for secret in [&b"hunter2"[..], b"Mail", b"service"] {
        assert!(
            !bytes.windows(secret.len()).any(|window| window == secret),
            "the backup shows {:?}",
            String::from_utf8_lossy(secret)
        );
    }

    // Another store, with another password and a default collection of its
    // own, hears about what arrives.
    let (target, mut admin, made_by_init) = Daemon::initialised("round-trip-target", "other");
    let mut listener = target.connect();
    listener.call(Call::Subscribe).unwrap();
    let done = import(&mut admin, &backup, "a passphrase", true).unwrap();
    assert_eq!(
        done,
        Imported {
            collections_added: 2,
            collections_kept: 0,
            collections_removed: 1,
            items_added: 7,
            items_kept: 0,
            grants_added: 7,
            policy_restored: true,
        }
    );

    let restored = picture(&target, "other");
    assert_eq!(restored, original);
    assert!(
        restored
            .collections
            .iter()
            .all(|collection| collection.id != made_by_init)
    );
    let found = check(&mut admin);
    assert!(found.ok, "{:?}", found.problems);
    assert_eq!((found.collections, found.items, found.grants), (2, 7, 7));

    let mut created = 0;
    let mut removed = Vec::new();
    while let Some(event) = listener
        .next_event(Some(Duration::from_millis(200)))
        .unwrap()
    {
        match event {
            Event::ItemCreated(_) => created += 1,
            Event::CollectionDeleted(by) => removed.push(by.id),
            _ => {}
        }
    }
    assert_eq!(created, 7);
    assert_eq!(removed, [made_by_init]);

    // A second time there is nothing left to do.
    let again = import(&mut admin, &backup, "a passphrase", true).unwrap();
    assert_eq!(
        again,
        Imported {
            collections_kept: 2,
            items_kept: 7,
            ..Imported::default()
        }
    );
    assert_eq!(picture(&target, "other"), original);

    // Both sides have it on record.
    assert_eq!(
        audited(&mut client, "Export")
            .iter()
            .map(|r| r.outcome.as_str())
            .collect::<Vec<_>>(),
        ["started", "ok"]
    );
    let records = audited(&mut admin, "Import");
    assert_eq!(records.len(), 2);
    assert!(
        records[0]
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("7 items")),
        "{:?}",
        records[0].detail
    );

    // And what was restored survives a lock, like anything else.
    admin.call(Call::Lock).unwrap();
    admin
        .call(Call::Unlock(Unlock {
            credential: Credential::Password(Secret::from("other")),
        }))
        .unwrap();
    assert_eq!(picture(&target, "other"), original);
}

#[test]
fn a_store_that_moved_on_gets_back_what_it_lost_and_keeps_its_changes() {
    let (daemon, mut client, _default) = Daemon::initialised("moved-on", "pw");
    let changed = add(
        &mut client,
        "default",
        "Changed",
        attrs(&[("n", "1")]),
        b"old",
    );
    let deleted = add(
        &mut client,
        "default",
        "Deleted",
        attrs(&[("n", "2")]),
        b"lost",
    );
    let backup = daemon.file("backup.vaultd");
    export(&mut client, &backup, Some("pw")).unwrap();

    client
        .call(Call::UpdateItem(UpdateItem {
            id: changed,
            label: Some("Changed since".into()),
            attrs: None,
            secret: Some(Secret::from("new")),
            content_type: None,
        }))
        .unwrap();
    client.call(Call::DeleteItem(ById { id: deleted })).unwrap();
    let added = add(
        &mut client,
        "default",
        "Added",
        attrs(&[("n", "3")]),
        b"later",
    );
    client
        .call(Call::SetPolicy(SetPolicy { policy: a_policy() }))
        .unwrap();

    // Without the permissions, the item that comes back belongs to nobody.
    let done = import(&mut client, &backup, "pw", false).unwrap();
    assert_eq!(
        done,
        Imported {
            collections_kept: 1,
            items_added: 1,
            items_kept: 1,
            ..Imported::default()
        }
    );
    let secret = |client: &mut Client, id| match client.call(Call::GetSecret(ById { id })) {
        Ok(Reply::Secret(reply)) => Ok(reply.secret.expose().to_vec()),
        Ok(other) => panic!("unexpected reply: {other:?}"),
        Err(err) => Err(failure(Err(err)).code),
    };
    let mut stranger = daemon.connect();
    assert_eq!(secret(&mut stranger, changed).unwrap(), b"new");
    assert_eq!(secret(&mut stranger, added).unwrap(), b"later");
    assert_eq!(secret(&mut stranger, deleted), Err(ErrorCode::NeedsConsent));
    assert_eq!(secret(&mut client, deleted).unwrap(), b"lost");

    // With them, its owner has it back. The policy the store has stays.
    client.call(Call::DeleteItem(ById { id: deleted })).unwrap();
    let done = import(&mut client, &backup, "pw", true).unwrap();
    assert_eq!((done.items_added, done.grants_added), (1, 1));
    assert!(!done.policy_restored);
    assert_eq!(secret(&mut stranger, deleted).unwrap(), b"lost");
    let Reply::Policy(policy) = client.call(Call::GetPolicy).unwrap() else {
        panic!("no policy");
    };
    assert_eq!(format!("{policy:?}"), format!("{:?}", a_policy()));
    let found = check(&mut client);
    assert!(found.ok, "{:?}", found.problems);
}

#[test]
fn everything_in_the_clear_is_written_only_when_asked_for_by_name() {
    let (daemon, mut client) = a_store("plain");
    let file = daemon.file("everything.cbor");
    let wrote = export(&mut client, &file, None).unwrap();
    assert_eq!(wrote.items, 7);
    let backup: Backup = frame::decode(&everything(&file)).unwrap();
    assert_eq!(backup.format, BACKUP_FORMAT);
    assert_eq!(backup.grants.len(), 7);
    assert_eq!(
        format!("{:?}", backup.policy),
        format!("{:?}", Some(a_policy()))
    );
    let mail = backup
        .collections
        .iter()
        .flat_map(|collection| &collection.items)
        .find(|item| item.label == "Mail")
        .unwrap();
    assert_eq!(mail.secret.expose(), b"hunter2");
    assert_eq!(mail.attrs, attrs(&[("service", "mail"), ("user", "ada")]));
    let record = audited(&mut client, "Export").pop().unwrap();
    assert!(
        record
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("plain")),
        "{:?}",
        record.detail
    );

    // It is not a backup, and is not taken for one.
    let refused = import(&mut client, &file, "pw", true).unwrap_err();
    assert_eq!(refused.code, ErrorCode::Invalid);
    assert!(
        refused.msg.contains("not a vaultd backup"),
        "{}",
        refused.msg
    );
}

#[test]
fn backups_need_the_password_a_file_and_the_direct_channel() {
    let (daemon, mut client) = a_store("conditions");
    let backup = daemon.file("backup.vaultd");
    export(&mut client, &backup, Some("pw")).unwrap();
    let good = everything(&backup);

    // A connection that has not presented the password gets nothing, and
    // nothing is written.
    let mut stranger = daemon.connect();
    let untouched = daemon.file("untouched");
    for result in [
        export(&mut stranger, &untouched, Some("pw")).map(|_| ()),
        export(&mut stranger, &untouched, None).map(|_| ()),
        import(&mut stranger, &backup, "pw", true).map(|_| ()),
    ] {
        let refused = result.unwrap_err();
        assert_eq!(refused.code, ErrorCode::NeedsConsent);
        assert_eq!(refused.level, Some(Level::Password));
    }
    assert_eq!(
        failure(stranger.call(Call::Check)).code,
        ErrorCode::NeedsConsent
    );
    assert!(everything(&untouched).is_empty());

    // Whatever a relaying connection presents, it is not the user's hands.
    let (mut relay, _) = Client::connect_on(&daemon.socket, "relay", Channel::Relayed).unwrap();
    assert_eq!(
        failure(relay.call(Call::Export(Export { passphrase: None }))).code,
        ErrorCode::Unsupported
    );

    // No file, or something that is not one.
    let no_file = failure(client.call(Call::Export(Export {
        passphrase: Some(Secret::from("pw")),
    })));
    assert_eq!(no_file.code, ErrorCode::Invalid);
    let (reader, mut writer) = std::io::pipe().unwrap();
    let pipe = failure(client.call_with_fd(
        Call::Export(Export { passphrase: None }),
        Some(writer.as_fd()),
    ));
    assert!(pipe.msg.contains("not a regular file"), "{}", pipe.msg);
    writer.write_all(b"VAULTD-BACKUP\n").unwrap();
    let pipe = failure(client.call_with_fd(
        Call::Import(Import {
            passphrase: Some(Secret::from("pw")),
            grants: true,
        }),
        Some(reader.as_fd()),
    ));
    assert!(pipe.msg.contains("not a regular file"), "{}", pipe.msg);
    let read_only = File::open(daemon.dir.join("backup.vaultd")).unwrap();
    let refused = export(&mut client, &read_only, Some("pw")).unwrap_err();
    assert!(
        refused.msg.contains("cannot write the file"),
        "{}",
        refused.msg
    );
    assert_eq!(everything(&backup), good);
    assert_eq!(
        export(&mut client, &untouched, Some("")).unwrap_err().code,
        ErrorCode::Invalid
    );

    // A wrong passphrase, a damaged backup and a file that is something
    // else all leave the store as it was.
    let before = picture(&daemon, "pw");
    let wrong = import(&mut client, &backup, "not it", true).unwrap_err();
    assert_eq!(wrong.code, ErrorCode::Denied);
    let mut bent = good.clone();
    let last = bent.len() - 1;
    bent[last] ^= 1;
    let damaged = daemon.file("damaged");
    (&damaged).write_all(&bent).unwrap();
    assert_eq!(
        import(&mut client, &damaged, "pw", true).unwrap_err().code,
        ErrorCode::Denied
    );
    let other = daemon.file("other");
    (&other)
        .write_all(b"{\"format\": \"vaultd-export\"}")
        .unwrap();
    let refused = import(&mut client, &other, "pw", true).unwrap_err();
    assert!(
        refused.msg.contains("not a vaultd backup"),
        "{}",
        refused.msg
    );
    assert_eq!(picture(&daemon, "pw"), before);
    assert!(audited(&mut client, "Import").is_empty());

    // A locked store is neither written out nor added to.
    client.call(Call::Lock).unwrap();
    assert_eq!(
        export(&mut client, &untouched, Some("pw"))
            .unwrap_err()
            .code,
        ErrorCode::Locked
    );
    assert_eq!(
        import(&mut client, &backup, "pw", true).unwrap_err().code,
        ErrorCode::Locked
    );
    assert_eq!(failure(client.call(Call::Check)).code, ErrorCode::Locked);
}

/// Hands the core contents in the clear, the way a program that read
/// them from another keyring does.
fn import_plain(
    client: &mut Client,
    daemon: &Daemon,
    contents: &[u8],
) -> Result<Imported, ErrorBody> {
    let mut file = daemon.file("plain");
    file.write_all(contents).unwrap();
    let call = Call::Import(Import {
        passphrase: None,
        grants: false,
    });
    match client.call_with_fd(call, Some(file.as_fd())) {
        Ok(Reply::Imported(imported)) => Ok(imported),
        Ok(other) => panic!("unexpected reply: {other:?}"),
        Err(ClientError::Server(body)) => Err(body),
        Err(other) => panic!("transport failed: {other}"),
    }
}

fn an_item(label: &str, secret: Vec<u8>) -> BackupItem {
    BackupItem {
        id: Id::random(),
        label: label.into(),
        attrs: attrs(&[("label", label)]),
        secret: Secret::new(secret),
        content_type: "text/plain".into(),
        created: 1_700_000_000,
        modified: 1_700_000_500,
        owner: None,
        creator: None,
        written: None,
    }
}

fn contents_of(default: Id, items: Vec<BackupItem>) -> Backup {
    Backup {
        format: BACKUP_FORMAT,
        created: 1_800_000_000,
        collections: vec![BackupCollection {
            id: default,
            label: "Whatever it was called over there".into(),
            aliases: Vec::new(),
            protection: Protection::Login,
            metadata: MetadataMode::Private,
            created: 1,
            modified: 2,
            items,
        }],
        policy: None,
        grants: Vec::new(),
    }
}

#[test]
fn contents_in_the_clear_are_taken_whole_or_not_at_all() {
    let (daemon, mut client, default) = Daemon::initialised("plain", "pw");
    // What the store shows to the connection that typed the password.
    let listed = |client: &mut Client| -> (Option<String>, Vec<ItemRef>) {
        let Reply::Collections(collections) = client.call(Call::ListCollections).unwrap() else {
            panic!("no collections");
        };
        let Reply::Items(items) = client
            .call(Call::ListItems(ListItems {
                collection: CollectionRef::Id(default),
            }))
            .unwrap()
        else {
            panic!("no items");
        };
        (collections[0].label.clone(), items)
    };
    let (label_before, _) = listed(&mut client);

    // The largest secret the store takes arrives in one piece, and so do
    // the times the items had where they came from.
    let most = (0..MAX_SECRET)
        .map(|i| (i % 251) as u8)
        .collect::<Vec<u8>>();
    let backup = contents_of(
        default,
        vec![
            an_item("small", b"s".to_vec()),
            an_item("most", most.clone()),
        ],
    );
    let ids: Vec<Id> = backup.collections[0]
        .items
        .iter()
        .map(|item| item.id)
        .collect();
    let done = import_plain(&mut client, &daemon, &frame::encode(&backup).unwrap()).unwrap();
    assert_eq!(
        (
            done.collections_added,
            done.collections_kept,
            done.items_added,
            done.grants_added
        ),
        (0, 1, 2, 0)
    );
    let Reply::Secret(reply) = client.call(Call::GetSecret(ById { id: ids[1] })).unwrap() else {
        panic!("no secret");
    };
    assert!(reply.secret.expose() == most, "the large secret changed");
    let (label, items) = listed(&mut client);
    assert_eq!(label, label_before, "the store's own label stays");
    let small = items.iter().find(|item| item.id == ids[0]).unwrap();
    let about = small.meta.as_ref().unwrap();
    assert_eq!(
        (about.created, about.modified),
        (1_700_000_000, 1_700_000_500)
    );
    // What came in this way belongs to nobody.
    let Reply::Grants(grants) = client.call(Call::ListGrants).unwrap() else {
        panic!("no grants");
    };
    assert!(grants.is_empty(), "{grants:?}");
    assert_eq!(audited(&mut client, "Import").len(), 1);
    assert!(check(&mut client).ok);

    // One item too many for the store, and nothing of the file goes in.
    for (misfit, why) in [
        (
            an_item("big", vec![0; MAX_SECRET + 1]),
            "the secret is too large",
        ),
        (
            an_item(&"l".repeat(MAX_LABEL + 1), Vec::new()),
            "the label is too long",
        ),
    ] {
        let backup = contents_of(default, vec![an_item("fine", b"f".to_vec()), misfit]);
        let contents = frame::encode(&backup).unwrap();
        if contents.len() > MAX_SECRET + 4096 {
            // Larger than one request, and still read: it comes as a file.
            assert!(contents.len() > MAX_FRAME);
        }
        let refused = import_plain(&mut client, &daemon, &contents).unwrap_err();
        assert_eq!(refused.code, ErrorCode::Invalid);
        assert!(refused.msg.ends_with(why), "{}", refused.msg);
    }
    assert_eq!(listed(&mut client).1.len(), 2);

    // An encrypted backup is not mistaken for contents in the clear, and
    // neither is anything else.
    let sealed = daemon.file("sealed");
    export(&mut client, &sealed, Some("a passphrase")).unwrap();
    let refused = import_plain(&mut client, &daemon, &everything(&sealed)).unwrap_err();
    assert_eq!(
        (refused.code, refused.msg.as_str()),
        (
            ErrorCode::Invalid,
            "the file is an encrypted backup, and no passphrase was given"
        )
    );
    let refused =
        import_plain(&mut client, &daemon, b"{\"format\": \"vaultd-export\"}").unwrap_err();
    assert_eq!(
        (refused.code, refused.msg.as_str()),
        (ErrorCode::Invalid, "the file is not a vaultd backup")
    );

    // The same rules as for a backup: the password, typed a moment ago.
    let mut stranger = daemon.connect();
    let refused = import_plain(
        &mut stranger,
        &daemon,
        &frame::encode(&contents_of(default, Vec::new())).unwrap(),
    )
    .unwrap_err();
    assert_eq!(refused.code, ErrorCode::NeedsConsent);
}

#[test]
fn the_check_finds_what_was_damaged() {
    let (daemon, mut client) = a_store("check");
    let found = check(&mut client);
    assert!(found.ok, "{:?}", found.problems);
    assert_eq!(found.format, 3);
    assert_eq!((found.collections, found.items, found.grants), (2, 7, 7));
    assert!(found.audit_records >= 10);
    // Looking leaves no trace: the same again.
    assert_eq!(check(&mut client), found);

    let Reply::Items(items) = client
        .call(Call::ListItems(ListItems {
            collection: CollectionRef::Alias("default".into()),
        }))
        .unwrap()
    else {
        panic!("no items");
    };
    let labelled = |label: &str| {
        let found = items
            .iter()
            .find(|item| item.meta.as_ref().is_some_and(|about| about.label == label));
        found.expect("an item with that label").id
    };
    // The one without attributes, and the one with two.
    let [first, second] = [labelled(""), labelled("Mail")];
    let db = daemon.database();
    let damage = |sql: &str, id: Option<Id>| {
        let changed = match id {
            Some(id) => db.execute(sql, [id.as_bytes().to_vec()]).unwrap(),
            None => db.execute(sql, []).unwrap(),
        };
        assert!(changed > 0, "{sql} changed nothing");
    };
    let problems = |client: &mut Client| {
        let found = check(client);
        assert_eq!(found.ok, found.problems.is_empty());
        found.problems
    };
    let expect = |client: &mut Client, count: usize, text: &str| {
        let found = problems(client);
        assert!(
            found.iter().any(|problem| problem.contains(text)),
            "nothing about {text:?} in {found:?}"
        );
        assert_eq!(found.len(), count, "{found:?}");
    };

    // A secret that was written over.
    damage(
        "UPDATE items SET secret_ct = zeroblob(length(secret_ct)) WHERE id = ?1",
        Some(first),
    );
    expect(
        &mut client,
        1,
        &format!("item {first}: its secret cannot be decrypted"),
    );

    // An item the search no longer finds.
    damage("DELETE FROM attr_tags WHERE item_id = ?1", Some(second));
    expect(&mut client, 2, &format!("item {second}: the search index"));

    // A name that points nowhere it should.
    damage("DELETE FROM aliases WHERE name = 'work'", None);
    expect(&mut client, 3, "the alias table");

    // A permission nobody gave.
    damage(
        "INSERT INTO grants (id, version, ct) VALUES (randomblob(16), 0, randomblob(80))",
        None,
    );
    expect(&mut client, 4, "1 persistent grants cannot be decrypted");

    // A record that was taken out of the log.
    damage("DELETE FROM audit WHERE seq = 3", None);
    expect(
        &mut client,
        5,
        "the audit log fails verification from record 4 onwards",
    );

    // An item removed behind the core's back leaves its permission behind.
    db.pragma_update(None, "foreign_keys", "ON").unwrap();
    damage("DELETE FROM items WHERE id = ?1", Some(second));
    let found = problems(&mut client);
    assert!(
        found
            .iter()
            .any(|problem| problem.contains("its item or collection no longer exists")),
        "{found:?}"
    );
    assert!(
        !found
            .iter()
            .any(|problem| problem.contains("the search index")),
        "{found:?}"
    );
    assert_eq!(found.len(), 5, "{found:?}");
}

#[test]
fn review_unlock_io_error_should_leave_store_locked() {
    let (d, mut a, _) = Daemon::initialised("reviewunlock", "pw");
    a.call(Call::Lock).unwrap();
    let db = d.database();
    db.execute_batch("CREATE TRIGGER offline BEFORE INSERT ON aliases BEGIN SELECT RAISE(ABORT,'write failure'); END;").unwrap();
    let failed = a.call(Call::Unlock(Unlock {
        credential: Credential::Password(Secret::from("pw")),
    }));
    assert!(failed.is_err());
    let Reply::Status(s) = a.call(Call::Status).unwrap() else {
        panic!()
    };
    assert_eq!(s.state, StoreState::Locked);
}

#[test]
fn review_after_restore_without_permissions_new_approval_works() {
    let (d, mut a, _) = Daemon::initialised("reviewsource", "pw");
    for i in 0..5 {
        add(
            &mut a,
            "default",
            &format!("item{i}"),
            Attrs::new(),
            b"sample",
        );
    }
    let id = add(&mut a, "default", "last", Attrs::new(), b"sample");
    let file = d.file("copy");
    export(&mut a, &file, Some("demo")).unwrap();
    let (_target, mut b, _) = Daemon::initialised("reviewdest", "pw");
    import(&mut b, &file, "demo", false).unwrap();
    let reply = b
        .call(Call::AddGrant(AddGrant {
            exe: "/usr/bin/sleep".into(),
            object: ObjectMatch::Item(id),
            ops: Ops::READ,
        }))
        .unwrap();
    let Reply::Grant(g) = reply else { panic!() };
    let Reply::Item(item) = b.call(Call::GetItem(ById { id })).unwrap() else {
        panic!()
    };
    let written = item.meta.unwrap().written.unwrap();
    assert_ne!(g.subject, written.by);
    assert!(
        g.seq > written.at,
        "new grant {} is not newer than restored item watermark {}",
        g.seq,
        written.at
    );
}

#[test]
fn review_failed_export_should_not_say_ok() {
    let (d, mut a, _) = Daemon::initialised("reviewexport", "pw");
    let _ = d.file("readonly");
    let file = File::open(d.dir.join("readonly")).unwrap();
    assert!(export(&mut a, &file, Some("demo")).is_err());
    let events = audited(&mut a, "Export");
    assert_eq!(
        events
            .iter()
            .map(|r| r.outcome.as_str())
            .collect::<Vec<_>>(),
        ["started", "failed"]
    );
}

#[test]
fn safe_storage_binding_survives_an_encrypted_backup_and_reopen() {
    let (source, mut a, _) = Daemon::initialised("app-source", "pw");
    let marks = attrs(&[
        ("xdg:schema", "chrome_libsecret_os_crypt_password_v1"),
        ("application", "chromium"),
    ]);
    let id = add(&mut a, "default", "Safe Storage", marks.clone(), b"sample");
    let file = source.file("copy");
    export(&mut a, &file, Some("demo")).unwrap();
    let (target, mut b, _) = Daemon::initialised("app-dest", "other");
    import(&mut b, &file, "demo", true).unwrap();
    let mut app = target.connect();
    for locked in [false, true, false] {
        let Reply::Items(found) = app
            .call(Call::Search(Search {
                attrs: marks.clone(),
                collection: None,
            }))
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, id);
        assert_eq!(
            found[0].access,
            if locked {
                Access::Locked
            } else {
                Access::Granted
            }
        );
        if locked {
            b.call(Call::Unlock(Unlock {
                credential: Credential::Password(Secret::from("other")),
            }))
            .unwrap();
        } else {
            let Reply::Secret(s) = app.call(Call::GetSecret(ById { id })).unwrap() else {
                panic!()
            };
            assert_eq!(s.secret.expose(), b"sample");
            b.call(Call::Lock).unwrap();
        }
    }
}

#[test]
fn assigning_an_imported_key_preserves_unknown_provenance_and_refuses_duplicates() {
    let (daemon, mut admin, default) = Daemon::initialised("unassigned", "pw");
    let marks = attrs(&[
        ("xdg:schema", "chrome_libsecret_os_crypt_password_v2"),
        ("application", "chromium"),
    ]);
    let mut keys = vec![
        an_item("one", b"old".to_vec()),
        an_item("two", b"other".to_vec()),
    ];
    for key in &mut keys {
        key.attrs = marks.clone();
    }
    let (one, two) = (keys[0].id, keys[1].id);
    let mut previous = contents_of(default, keys);
    previous.format = 1;
    let backup = frame::encode(&previous).unwrap();
    import_plain(&mut admin, &daemon, &backup).unwrap();
    let mut app = daemon.connect();
    let search = || {
        Call::Search(Search {
            attrs: marks.clone(),
            collection: None,
        })
    };
    assert!(matches!(app.call(search()),Ok(Reply::Items(v)) if v.is_empty()));
    let bind = |id| {
        Call::AddGrant(AddGrant {
            exe: std::env::current_exe()
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            object: ObjectMatch::Item(id),
            ops: Ops::READ,
        })
    };
    let Reply::Grant(grant) = admin.call(bind(one)).unwrap() else {
        panic!()
    };
    assert!(
        matches!(admin.call(bind(two)),Err(ClientError::Server(e)) if e.code==ErrorCode::Exists)
    );
    let Reply::Items(items) = app.call(search()).unwrap() else {
        panic!()
    };
    assert_eq!(items.len(), 1);
    let meta = items[0].meta.as_ref().unwrap();
    assert_eq!(meta.owner.as_ref(), Some(&grant.subject));
    assert!(meta.creator.is_none() && meta.written.is_none());
    let Reply::Secret(old) = app.call(Call::GetSecret(ById { id: one })).unwrap() else {
        panic!()
    };
    assert_eq!(old.secret.expose(), b"old");
    admin
        .call(Call::RevokeGrant(ById { id: grant.id }))
        .unwrap();
    assert!(
        matches!(app.call(Call::GetSecret(ById{id:one})),Err(ClientError::Server(e)) if e.code==ErrorCode::NeedsConsent)
    );
}
