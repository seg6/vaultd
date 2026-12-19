//! Security keys, with a key in software standing in for a real one.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use vaultd::consent::Settings;
use vaultd::core::{Config, Core};
use vaultd::crypto::KdfParams;
use vaultd::server;
use vaultd::token::Tokens;
use vaultd::token::soft::SoftKey;
use vaultd_proto::token::TokenError;
use vaultd_proto::*;

const SOON: Option<Duration> = Some(Duration::from_secs(10));

struct Daemon {
    dir: PathBuf,
    socket: PathBuf,
    key: Arc<SoftKey>,
}

impl Daemon {
    /// A store with password "pw", the connection that created it, and
    /// its recovery code.
    fn start(name: &str) -> (Daemon, Client, String) {
        let dir = std::env::temp_dir().join(format!("vaultd-keys-{name}-{}", Id::random()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("s");
        let key = Arc::new(SoftKey::new());
        let core = Core::open(
            &dir.join("data"),
            Config {
                kdf: Some(KdfParams::TESTING),
                journal: None,
                relayers: vec![std::env::current_exe().unwrap()],
                audit_keep: None,
                consent: Settings {
                    tokens: Tokens::Custom(key.clone()),
                    cooldown: Duration::ZERO,
                    ..Settings::default()
                },
            },
        )
        .unwrap();
        let listener = server::listen(&socket).unwrap();
        thread::spawn(move || server::serve(listener, Arc::new(core)));
        let daemon = Daemon { dir, socket, key };
        let mut admin = daemon.connect();
        let Reply::Init(init) = admin
            .call(Call::Init(Init {
                password: Secret::from("pw"),
            }))
            .unwrap()
        else {
            panic!("not an init reply");
        };
        (daemon, admin, init.recovery_code)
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

fn add(client: &mut Client, label: &str) -> Result<KeyInfo, ClientError> {
    match client.call(Call::KeyAdd(KeyAdd {
        label: label.into(),
        pin: None,
    }))? {
        Reply::Key(key) => Ok(key),
        other => panic!("unexpected reply: {other:?}"),
    }
}

fn status(client: &mut Client) -> StatusReply {
    match client.call(Call::Status).unwrap() {
        Reply::Status(status) => status,
        other => panic!("unexpected reply: {other:?}"),
    }
}

fn error(result: Result<Reply, ClientError>) -> ErrorBody {
    match result {
        Err(ClientError::Server(body)) => body,
        other => panic!("expected a protocol error, got {other:?}"),
    }
}

fn unlock_key(pin: Option<&str>) -> Call {
    Call::Unlock(Unlock {
        credential: Credential::Key(KeyPin {
            pin: pin.map(Secret::from),
        }),
    })
}

fn touch() -> Call {
    Call::AuthenticateKey(AuthenticateKey::default())
}

/// Stores an item nobody holds a grant for, the test binary included.
fn orphan(admin: &mut Client) -> Id {
    let Reply::Item(item) = admin
        .call(Call::CreateItem(CreateItem {
            collection: CollectionRef::Alias("default".into()),
            label: "x".into(),
            attrs: BTreeMap::from([("name".to_owned(), "x".to_owned())]),
            secret: Secret::from("s3cret"),
            content_type: "text/plain".into(),
            replace: false,
        }))
        .unwrap()
    else {
        panic!("not an item");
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

#[test]
fn a_key_that_was_added_unlocks_the_store() {
    let (daemon, mut admin, _) = Daemon::start("unlock");
    let key = add(&mut admin, "desk").unwrap();
    assert_eq!(key.label, "desk");
    assert_eq!(key.product, "Soft Key");
    assert_eq!(status(&mut admin).keys, 1);
    // Two touches: one makes the credential, one proves it.
    assert_eq!(daemon.key.requests(), 2);

    admin.call(Call::Lock).unwrap();
    let mut client = daemon.connect();
    assert_eq!(status(&mut client).keys, 1);
    client.call(unlock_key(None)).unwrap();
    assert_eq!(status(&mut client).state, StoreState::Unlocked);
    // In password mode a key is worth at least the password.
    assert!(status(&mut client).authenticated);

    let Reply::Keys(keys) = client.call(Call::KeyList).unwrap() else {
        panic!("not keys");
    };
    assert_eq!(keys.keys, [key]);
    assert!(!keys.touch);
}

#[test]
fn adding_a_key_takes_a_fresh_password() {
    let (daemon, _admin, _) = Daemon::start("fresh");
    let mut client = daemon.connect();
    let body = error(client.call(Call::KeyAdd(KeyAdd {
        label: String::new(),
        pin: None,
    })));
    assert_eq!(body.code, ErrorCode::NeedsConsent);
    assert_eq!(daemon.key.requests(), 0);
    client
        .call(Call::Authenticate(Authenticate {
            password: Secret::from("pw"),
        }))
        .unwrap();
    // No label: the key's own name.
    assert_eq!(add(&mut client, "").unwrap().label, "Soft Key");
}

#[test]
fn a_key_that_wants_its_pin_says_so() {
    let (daemon, mut admin, _) = Daemon::start("pin");
    daemon.key.set_pin("1234");
    let body = match add(&mut admin, "k") {
        Err(ClientError::Server(body)) => body,
        other => panic!("expected an error, got {other:?}"),
    };
    assert_eq!(body.token, Some(TokenError::PinRequired));
    let Reply::Key(_) = admin
        .call(Call::KeyAdd(KeyAdd {
            label: "k".into(),
            pin: Some(Secret::from("1234")),
        }))
        .unwrap()
    else {
        panic!("not a key");
    };

    admin.call(Call::Lock).unwrap();
    assert_eq!(
        error(admin.call(unlock_key(None))).token,
        Some(TokenError::PinRequired)
    );
    assert_eq!(
        error(admin.call(unlock_key(Some("0000")))).token,
        Some(TokenError::PinWrong { retries: 7 })
    );
    admin.call(unlock_key(Some("1234"))).unwrap();
    assert_eq!(status(&mut admin).state, StoreState::Unlocked);
}

#[test]
fn a_key_that_was_never_added_opens_nothing() {
    let (daemon, mut admin, _) = Daemon::start("stranger");
    assert_eq!(error(admin.call(touch())).code, ErrorCode::Invalid);
    admin.call(Call::Lock).unwrap();
    assert_eq!(error(admin.call(unlock_key(None))).code, ErrorCode::Invalid);
    assert_eq!(daemon.key.requests(), 0);
}

#[test]
fn with_touch_consent_the_password_only_unlocks() {
    let (daemon, mut admin, recovery) = Daemon::start("touch");
    // Not without a key to touch.
    assert_eq!(
        error(admin.call(Call::SetKeyConsent(SetKeyConsent { touch: true }))).code,
        ErrorCode::Invalid
    );
    add(&mut admin, "desk").unwrap();
    admin
        .call(Call::SetKeyConsent(SetKeyConsent { touch: true }))
        .unwrap();
    assert!(status(&mut admin).touch);
    // The password that was presented no longer counts.
    assert!(!status(&mut admin).authenticated);

    let mut client = daemon.connect();
    let body = error(client.call(Call::Authenticate(Authenticate {
        password: Secret::from("pw"),
    })));
    assert_eq!(body.code, ErrorCode::NeedsConsent);
    assert_eq!(body.level, Some(Level::Touch));
    let body = error(client.call(Call::SetPassword(SetPassword {
        password: Secret::from("new"),
    })));
    assert_eq!(body.level, Some(Level::Touch));
    // Nor can the password turn the key off again.
    assert_eq!(
        error(client.call(Call::SetKeyConsent(SetKeyConsent { touch: false }))).level,
        Some(Level::Touch)
    );

    let Reply::Key(key) = client.call(touch()).unwrap() else {
        panic!("not a key");
    };
    assert_eq!(key.label, "desk");
    assert!(key.last_used.is_some());
    assert!(status(&mut client).authenticated);
    client
        .call(Call::SetPassword(SetPassword {
            password: Secret::from("new"),
        }))
        .unwrap();

    // After a lock the password opens the store and gives nothing else.
    client.call(Call::Lock).unwrap();
    let mut other = daemon.connect();
    other
        .call(Call::Unlock(Unlock {
            credential: Credential::Password(Secret::from("new")),
        }))
        .unwrap();
    assert_eq!(status(&mut other).state, StoreState::Unlocked);
    assert!(!status(&mut other).authenticated);

    // The recovery code stands in for a lost key.
    let mut rescuer = daemon.connect();
    rescuer
        .call(Call::Authenticate(Authenticate {
            password: Secret::from("new"),
        }))
        .unwrap_err();
    rescuer.call(Call::Lock).unwrap();
    rescuer
        .call(Call::Unlock(Unlock {
            credential: Credential::Recovery(Secret::from(recovery.as_str())),
        }))
        .unwrap();
    assert!(status(&mut rescuer).authenticated);
    rescuer.call(Call::KeyRemove(ById { id: key.id })).unwrap();
    // With the last key gone, consent is the password's again.
    let status = status(&mut rescuer);
    assert_eq!((status.keys, status.touch), (0, false));
}

#[test]
fn a_signature_that_does_not_hold_up_counts_for_nothing() {
    let (daemon, mut admin, _) = Daemon::start("forged");
    add(&mut admin, "desk").unwrap();
    let mut client = daemon.connect();
    client.call(touch()).unwrap();

    // A key whose counter went back may be a copy.
    daemon.key.rewind();
    let body = error(client.call(touch()));
    assert_eq!(body.code, ErrorCode::Denied);
    assert!(body.msg.contains("counter"), "{}", body.msg);

    // Present but not verified.
    let mut fresh = daemon.connect();
    daemon.key.lie_about_flags(0x01);
    let body = error(fresh.call(touch()));
    assert!(body.msg.contains("not verified"), "{}", body.msg);
    assert!(!status(&mut fresh).authenticated);
}

#[test]
fn a_key_nobody_touches_gives_up() {
    let (daemon, mut admin, _) = Daemon::start("untouched");
    add(&mut admin, "desk").unwrap();
    daemon.key.ignore(true);
    assert_eq!(error(admin.call(touch())).token, Some(TokenError::NoTouch));
    daemon.key.ignore(false);
    daemon.key.unplug(true);
    assert_eq!(error(admin.call(touch())).token, Some(TokenError::NoKey));
}

#[test]
fn with_touch_consent_a_request_is_answered_with_a_key() {
    let (daemon, mut admin, _) = Daemon::start("consent");
    let item = orphan(&mut admin);
    add(&mut admin, "desk").unwrap();
    admin
        .call(Call::SetKeyConsent(SetKeyConsent { touch: true }))
        .unwrap();
    let mut client = daemon.connect();
    let Reply::Consent(ticket) = client
        .call(Call::StartConsent(StartConsent {
            what: ConsentWhat::Access(RequestAccess {
                items: vec![item],
                ops: Ops::READ,
                lifetime: Lifetime::Persistent,
            }),
            display: BTreeMap::new(),
        }))
        .unwrap()
    else {
        panic!("not a ticket");
    };
    let answer = |password: Option<&str>, key: bool| {
        Call::AnswerConsent(AnswerConsent {
            id: ticket.id,
            password: password.map(Secret::from),
            key: key.then(KeyPin::default),
            lifetime: Some(Lifetime::Session),
        })
    };
    // The password is not an answer here.
    assert_eq!(
        error(admin.call(answer(Some("pw"), false))).level,
        Some(Level::Touch)
    );
    let Reply::Consent(done) = admin.call(answer(None, true)).unwrap() else {
        panic!("not a ticket");
    };
    assert_eq!(done.state, ConsentState::Granted);
    assert_eq!(done.lifetime, Some(Lifetime::Session));
    let ended = client.wait_consent(&ticket.id, SOON).unwrap().unwrap();
    assert_eq!(ended.state, ConsentState::Granted);
    let Reply::Secret(secret) = client.call(Call::GetSecret(ById { id: item })).unwrap() else {
        panic!("not a secret");
    };
    assert_eq!(secret.secret.expose(), b"s3cret");

    // Listing grants takes a touch too.
    admin.call(touch()).unwrap();
    let Reply::Grants(grants) = admin.call(Call::ListGrants).unwrap() else {
        panic!("not grants");
    };
    assert!(grants.iter().any(|grant| grant.level == Some(Level::Touch)));
}

#[test]
fn a_rule_can_ask_for_a_key_in_a_store_that_takes_the_password() {
    let (daemon, mut admin, _) = Daemon::start("rule");
    let item = orphan(&mut admin);
    add(&mut admin, "desk").unwrap();
    let Reply::Policy(mut policy) = admin.call(Call::GetPolicy).unwrap() else {
        panic!("not a policy");
    };
    let rule = Rule {
        subject: SubjectRule::default(),
        object: ObjectRule::default(),
        op: None,
        channel: None,
        action: Action::Ask,
        level: Some(Level::Touch),
        max_lifetime: None,
        notify: false,
    };
    policy.rules.insert(0, rule);
    admin.call(Call::SetPolicy(SetPolicy { policy })).unwrap();

    let Reply::Keys(keys) = admin.call(Call::KeyList).unwrap() else {
        panic!()
    };
    assert_eq!(
        error(admin.call(Call::KeyRemove(ById {
            id: keys.keys[0].id
        })))
        .code,
        ErrorCode::Invalid
    );
    let mut requester = daemon.connect();
    let Reply::Consent(ticket) = requester
        .call(Call::StartConsent(StartConsent {
            what: ConsentWhat::Access(RequestAccess {
                items: vec![item],
                ops: Ops::READ,
                lifetime: Lifetime::Once,
            }),
            display: BTreeMap::new(),
        }))
        .unwrap()
    else {
        panic!()
    };
    let Reply::Consents(pending) = admin.call(Call::ListConsents).unwrap() else {
        panic!()
    };
    assert_eq!(pending[0].required, Some(Level::Touch));
    let answer = |password, key| {
        Call::AnswerConsent(AnswerConsent {
            id: ticket.id,
            password,
            key,
            lifetime: None,
        })
    };
    assert_eq!(
        error(admin.call(answer(Some(Secret::from("pw")), None))).level,
        Some(Level::Touch)
    );
    requester
        .call(Call::CancelConsent(ById { id: ticket.id }))
        .unwrap();

    // The password on the connection no longer reads the item; a touch does.
    let mut client = daemon.connect();
    client
        .call(Call::Authenticate(Authenticate {
            password: Secret::from("pw"),
        }))
        .unwrap();
    let body = error(client.call(Call::GetSecret(ById { id: item })));
    assert_eq!(body.level, Some(Level::Touch));
    client.call(touch()).unwrap();
    client.call(Call::GetSecret(ById { id: item })).unwrap();
}
