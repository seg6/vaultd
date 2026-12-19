//! Write synthetic examples for all targets with `cargo run --bin seeds`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use vaultd_proto::*;

fn calls() -> Vec<Call> {
    let id = Id([7; 16]);
    let attrs = BTreeMap::from([("service".to_owned(), "example.org".to_owned())]);
    let password = || Secret::from("pw");
    let target = ItemRevision { id, revision: 1 };
    let item = CreateItem {
        collection: CollectionRef::Alias("default".into()),
        label: "Mail".into(),
        attrs: attrs.clone(),
        secret: Secret::from("hunter2"),
        content_type: "text/plain".into(),
        replace: true,
    };
    let update = UpdateItem {
        id,
        label: Some("Mail".into()),
        attrs: Some(attrs.clone()),
        secret: Some(Secret::from("hunter3")),
        content_type: None,
    };
    vec![
        Call::Status,
        Call::Whoami,
        Call::Init(Init {
            password: password(),
        }),
        Call::Unlock(Unlock {
            credential: Credential::Password(password()),
        }),
        Call::Lock,
        Call::Authenticate(Authenticate {
            password: password(),
        }),
        Call::ListCollections,
        Call::CreateCollection(CreateCollection {
            label: "Work".into(),
            metadata: MetadataMode::Private,
            alias: Some("work".into()),
        }),
        Call::DeleteCollection(ById { id }),
        Call::SetAlias(SetAlias {
            name: "work".into(),
            collection: Some(id),
        }),
        Call::Search(Search {
            attrs: attrs.clone(),
            collection: Some(CollectionRef::Alias("default".into())),
        }),
        Call::ListItems(ListItems {
            collection: CollectionRef::Alias("default".into()),
        }),
        Call::GetItem(ById { id }),
        Call::Inventory(InventoryQuery::default()),
        Call::WalletEntries(Search {
            attrs,
            collection: None,
        }),
        Call::ReplaceRegistry(CreateItem {
            attrs: Attrs::from([
                ("service".into(), "docker".into()),
                ("server".into(), "example.org".into()),
                ("username".into(), "user".into()),
            ]),
            ..item.clone()
        }),
        Call::CreatePersonal(CreateItem {
            attrs: Attrs::from([("vaultd:kind".into(), "token".into())]),
            replace: false,
            ..item.clone()
        }),
        Call::EditPersonal(EditPersonal {
            target,
            detail: Some("example.org".into()),
            label: "Token".into(),
            value: Some(password()),
            keep: vec![id],
        }),
        Call::RevealPersonal(target),
        Call::Lookup(LookupCall::Listen {
            exe: "/usr/bin/gh".into(),
        }),
        Call::Lookup(LookupCall::Status),
        Call::Lookup(LookupCall::Connect {
            observation: id,
            target,
            read: None,
        }),
        Call::Lookup(LookupCall::Grant {
            connection: id,
            target,
            read: Lifetime::Session,
        }),
        Call::Lookup(LookupCall::Disconnect {
            connection: id,
            revoke: None,
        }),
        Call::Lookup(LookupCall::Stop),
        Call::DeletePersonal(target),
        Call::CreateItem(item),
        Call::UpdateIfCurrent {
            update: update.clone(),
            revision: target.revision,
        },
        Call::DeleteIfCurrent(target),
        Call::UpdateItem(update),
        Call::DeleteItem(ById { id }),
        Call::RequestAccess(RequestAccess {
            items: vec![id],
            ops: Ops::READ,
            lifetime: Lifetime::Session,
        }),
        Call::GetSecret(ById { id }),
        Call::ListGrants,
        Call::RevokeGrant(ById { id }),
        Call::GetPolicy,
        Call::SetPolicy(SetPolicy {
            policy: Policy {
                rules: vec![Rule {
                    subject: SubjectRule::default(),
                    object: ObjectRule {
                        collection: Some(vec!["work".into()]),
                    },
                    op: None,
                    channel: None,
                    action: Action::Ask,
                    level: None,
                    max_lifetime: None,
                    notify: true,
                }],
            },
        }),
        Call::AuditTail(AuditTail { count: 10 }),
        Call::AuditVerify,
        Call::Subscribe,
        Call::StartConsent(StartConsent {
            what: ConsentWhat::Access(RequestAccess {
                items: vec![id],
                ops: Ops::READ,
                lifetime: Lifetime::Persistent,
            }),
            display: BTreeMap::new(),
        }),
        Call::StartConsent(StartConsent {
            what: ConsentWhat::Unlock,
            display: BTreeMap::new(),
        }),
        Call::GetConsent(ById { id }),
        Call::CancelConsent(ById { id }),
        Call::ListConsents,
        Call::Check,
        Call::Export(Export { passphrase: None }),
        Call::SshGenerate(SshGenerate {
            label: "laptop".into(),
        }),
        Call::SshList,
    ]
}

fn put_string(out: &mut Vec<u8>, string: &[u8]) {
    out.extend_from_slice(&(string.len() as u32).to_be_bytes());
    out.extend_from_slice(string);
}

/// The messages the agent socket serves, as OpenSSH writes them. The key
/// is the one RFC 8032 gives as its first example.
fn agent_messages() -> Vec<(&'static str, Vec<u8>)> {
    let seed = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];
    let public = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];
    let mut blob = Vec::new();
    put_string(&mut blob, b"ssh-ed25519");
    put_string(&mut blob, &public);

    let mut add = vec![17];
    put_string(&mut add, b"ssh-ed25519");
    put_string(&mut add, &public);
    put_string(&mut add, &[seed, public].concat());
    put_string(&mut add, b"laptop");

    let mut login = Vec::new();
    put_string(&mut login, &[9; 32]);
    login.push(50);
    put_string(&mut login, b"git");
    put_string(&mut login, b"ssh-connection");
    put_string(&mut login, b"publickey");
    let mut signed = b"SSHSIG".to_vec();
    put_string(&mut signed, b"git");
    put_string(&mut signed, b"");
    put_string(&mut signed, b"sha512");
    put_string(&mut signed, &[1; 64]);
    let sign = |data: &[u8]| {
        let mut out = vec![13];
        put_string(&mut out, &blob);
        put_string(&mut out, data);
        out.extend_from_slice(&0u32.to_be_bytes());
        out
    };
    vec![
        ("identities", vec![11]),
        ("add", add),
        ("login", sign(&login)),
        ("signature", sign(&signed)),
    ]
}

fn write(target: &str, name: &str, bytes: &[u8]) {
    let dir = Path::new("corpus").join(target);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(name), bytes).unwrap();
}

fn main() {
    let mut session = Vec::new();
    let mut frames = Vec::new();
    let mut counts = BTreeMap::new();
    for (n, call) in calls().into_iter().enumerate() {
        let method = call.name();
        let count = counts.entry(method).or_insert(0);
        *count += 1;
        let name = if *count == 1 {
            method.to_owned()
        } else {
            format!("{method}-{count}")
        };
        let payload = frame::encode(&Request {
            id: n as u64 + 2,
            call,
        })
        .unwrap();
        write("wire", &name, &payload);
        // The socket uses four length bytes. The server harness uses two.
        let len = u16::try_from(payload.len()).unwrap();
        frames.extend_from_slice(&u32::from(len).to_le_bytes());
        frames.extend_from_slice(&payload);
        let mut one = len.to_le_bytes().to_vec();
        one.extend_from_slice(&payload);
        write("server", &name, &one);
        session.extend_from_slice(&one);
    }
    write("server", "all", &session);
    assert!(frames.len() <= 64 * 1024);
    write("frames", "all", &frames);
    write("roundtrip", "edit", &[&[7; 25][..], b"Example"].concat());

    for (name, message) in agent_messages() {
        write("agent", name, &message);
    }
    write("pam", "change", b"first\0second\0timeout=5");
    let path = vault_session::paths::item(&Id([1; 16]), &Id([2; 16]));
    write("bus", "item", path.as_bytes());
    write(
        "exchange",
        "public",
        vault_session::dh::Keypair::generate().public(),
    );
    let backup = Backup {
        format: BACKUP_FORMAT,
        created: 1,
        collections: vec![],
        policy: None,
        grants: vec![],
    };
    let contents = frame::encode(&backup).unwrap();
    write("wire", "backup", &contents);
    let file = vaultd::backup::seal(
        b"passphrase",
        vaultd::crypto::KdfParams::TESTING,
        backup.created,
        &contents,
    )
    .unwrap();
    write("backup", "empty", &file);
}
