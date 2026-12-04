//! Stores written by every format there has been, kept as files, and the
//! test that this version still opens each of them.
//!
//! `fixtures/format-N` holds a small store as the code that introduced
//! format N wrote it. A fixture is written once, by the ignored test below,
//! and never again: it stands for the stores people have. When the format
//! number goes up, the other test fails until the new format has a fixture
//! of its own, and from then on it proves that the old ones are still
//! brought up to date with everything in them.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use vaultd::consent::Settings;
use vaultd::core::{Config, Core};
use vaultd::crypto::KdfParams;
use vaultd::db::{Db, FORMAT_VERSION};
use vaultd::server;
use vaultd_proto::*;

const PASSWORD: &str = "fixture password";
const FILES: [&str; 2] = ["store.db", "service.key"];

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

struct Daemon {
    dir: PathBuf,
    socket: PathBuf,
}

impl Daemon {
    /// Serves the store in `dir/data`, which may exist already.
    fn start(name: &str, prepare: impl FnOnce(&Path)) -> Daemon {
        let dir = std::env::temp_dir().join(format!("vaultd-formats-{name}-{}", Id::random()));
        let data = dir.join("data");
        std::fs::create_dir_all(&data).unwrap();
        prepare(&data);
        let socket = dir.join("s");
        let core = Core::open(
            &data,
            Config {
                kdf: Some(KdfParams::TESTING),
                journal: false,
                relayers: vec![std::env::current_exe().unwrap()],
                audit_keep: None,
                consent: Settings::default(),
            },
        )
        .unwrap();
        let listener = UnixListener::bind(&socket).unwrap();
        std::thread::spawn(move || server::serve(listener, Arc::new(core)));
        Daemon { dir, socket }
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

/// What every fixture holds: collection, label, attributes, secret.
fn contents() -> Vec<(&'static str, &'static str, Attrs, Vec<u8>)> {
    let attrs = |pairs: &[(&str, &str)]| -> Attrs {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect::<BTreeMap<_, _>>()
    };
    vec![
        (
            "default",
            "Mail",
            attrs(&[("service", "mail"), ("user", "ada")]),
            b"hunter2".to_vec(),
        ),
        (
            "default",
            "A key that is not text",
            attrs(&[("kind", "key")]),
            (0..=255).collect(),
        ),
        (
            "default",
            "Large",
            attrs(&[("kind", "large")]),
            (0..20_000u32).map(|i| (i % 251) as u8).collect(),
        ),
        ("default", "", attrs(&[("kind", "empty")]), Vec::new()),
        (
            "work",
            "Tøken ☂",
            attrs(&[("app", "ci"), ("ключ", "значение")]),
            "tøken".as_bytes().to_vec(),
        ),
    ]
}

fn policy() -> Policy {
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

#[test]
#[ignore = "writes the fixture of the current format, once, when a format is new"]
fn write_the_fixture_of_this_format() {
    let fixture = fixtures().join(format!("format-{FORMAT_VERSION}"));
    assert!(
        !fixture.exists(),
        "{} exists; a fixture that was committed is never written again",
        fixture.display()
    );

    let daemon = Daemon::start("write", |_| {});
    let mut client = daemon.connect();
    let Reply::Init(init) = client
        .call(Call::Init(Init {
            password: Secret::from(PASSWORD),
        }))
        .unwrap()
    else {
        panic!("no store");
    };
    client
        .call(Call::CreateCollection(CreateCollection {
            label: "Wörk".into(),
            metadata: MetadataMode::Open,
            alias: Some("work".into()),
        }))
        .unwrap();
    for (collection, label, attrs, secret) in contents() {
        client
            .call(Call::CreateItem(CreateItem {
                collection: CollectionRef::Alias(collection.into()),
                label: label.into(),
                attrs,
                secret: Secret::new(secret),
                content_type: "application/octet-stream".into(),
                replace: false,
            }))
            .unwrap();
    }
    client
        .call(Call::SetPolicy(SetPolicy { policy: policy() }))
        .unwrap();
    client.call(Call::Lock).unwrap();

    // Everything into the one file, then the files as they are.
    let data = daemon.dir.join("data");
    let db = rusqlite::Connection::open(data.join("store.db")).unwrap();
    db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    std::fs::create_dir_all(&fixture).unwrap();
    for file in FILES {
        std::fs::copy(data.join(file), fixture.join(file)).unwrap();
    }
    std::fs::write(
        fixture.join("recovery-code"),
        format!("{}\n", init.recovery_code),
    )
    .unwrap();
}

/// Starts a core on a copy of a fixture.
fn opened(format: u8) -> Daemon {
    let fixture = fixtures().join(format!("format-{format}"));
    Daemon::start(&format!("open-{format}"), |data| {
        for file in FILES {
            let copy = data.join(file);
            std::fs::copy(fixture.join(file), &copy).unwrap();
            std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    })
}

#[test]
fn every_format_ever_written_still_opens_with_everything_in_it() {
    let mut formats: Vec<u8> = std::fs::read_dir(fixtures())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        // Other tests keep their fixtures next to these.
        .filter_map(|name| Some(name.strip_prefix("format-")?.parse().unwrap()))
        .collect();
    formats.sort_unstable();
    assert_eq!(
        formats,
        (1..=FORMAT_VERSION).collect::<Vec<u8>>(),
        "there is one fixture for each format; a new format gets one from \
         `cargo test -p vaultd --test formats -- --ignored`"
    );

    for format in formats {
        let daemon = opened(format);
        let mut client = daemon.connect();
        let Reply::Status(status) = client.call(Call::Status).unwrap() else {
            panic!("no status");
        };
        assert_eq!(status.state, StoreState::Locked, "format {format}");
        assert_eq!((status.collections, status.items), (2, 5));
        // What was there before is kept next to what it became.
        let aside = Db::aside(&daemon.dir.join("data/store.db"), format);
        assert_eq!(aside.exists(), format < FORMAT_VERSION, "format {format}");

        client
            .call(Call::Unlock(Unlock {
                credential: Credential::Password(Secret::from(PASSWORD)),
            }))
            .unwrap();
        let Reply::Check(found) = client.call(Call::Check).unwrap() else {
            panic!("no check");
        };
        assert!(found.ok, "format {format}: {:?}", found.problems);
        assert_eq!(found.format, u32::from(FORMAT_VERSION));
        assert_eq!((found.collections, found.items, found.grants), (2, 5, 5));
        assert!(found.audit_records > 5);

        let Reply::Collections(collections) = client.call(Call::ListCollections).unwrap() else {
            panic!("no collections");
        };
        let work = collections
            .iter()
            .find(|collection| collection.aliases == ["work"])
            .expect("the collection with the alias");
        assert_eq!(work.label.as_deref(), Some("Wörk"));
        assert_eq!(work.metadata, MetadataMode::Open);
        assert_eq!(work.items, 1);

        for (collection, label, attrs, secret) in contents() {
            let Reply::Items(found) = client
                .call(Call::Search(Search {
                    attrs: attrs.clone(),
                    collection: Some(CollectionRef::Alias(collection.into())),
                }))
                .unwrap()
            else {
                panic!("no search");
            };
            let [item] = &found[..] else {
                panic!("format {format}: {label:?} was found {} times", found.len());
            };
            let about = item.meta.as_ref().expect("readable with the password");
            assert_eq!((about.label.as_str(), &about.attrs), (label, &attrs));
            assert!(about.created > 0 && about.modified >= about.created);
            let Reply::Secret(reply) = client.call(Call::GetSecret(ById { id: item.id })).unwrap()
            else {
                panic!("no secret");
            };
            assert!(
                reply.secret.expose() == secret,
                "format {format}: the secret of {label:?} changed"
            );
            assert_eq!(reply.content_type, "application/octet-stream");
        }

        let Reply::Policy(kept) = client.call(Call::GetPolicy).unwrap() else {
            panic!("no policy");
        };
        assert_eq!(format!("{kept:?}"), format!("{:?}", policy()));
        let Reply::Grants(grants) = client.call(Call::ListGrants).unwrap() else {
            panic!("no grants");
        };
        assert!(grants.iter().all(|grant| {
            grant.origin == Origin::Creator
                && grant.lifetime == Lifetime::Persistent
                && matches!(grant.subject, SubjectMatch::Digest { .. })
        }));

        // The recovery code that was printed back then still works.
        let other = opened(format);
        let code =
            std::fs::read_to_string(fixtures().join(format!("format-{format}/recovery-code")))
                .unwrap();
        other
            .connect()
            .call(Call::Unlock(Unlock {
                credential: Credential::Recovery(Secret::from(code.trim())),
            }))
            .unwrap();
    }
}
