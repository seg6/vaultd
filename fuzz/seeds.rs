//! Writes a starting corpus for the `wire` and `server` targets: one of
//! each kind of request, encoded the way a client encodes it. Run from
//! this directory: `cargo run --bin seeds`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use vaultd_proto::*;

fn calls() -> Vec<Call> {
    let id = Id([7; 16]);
    let attrs = BTreeMap::from([("service".to_owned(), "example.org".to_owned())]);
    let password = || Secret::from("pw");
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
        Call::CreateItem(CreateItem {
            collection: CollectionRef::Alias("default".into()),
            label: "Mail".into(),
            attrs: attrs.clone(),
            secret: Secret::from("hunter2"),
            content_type: "text/plain".into(),
            replace: true,
        }),
        Call::UpdateItem(UpdateItem {
            id,
            label: Some("Mail".into()),
            attrs: Some(attrs),
            secret: Some(Secret::from("hunter3")),
            content_type: None,
        }),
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
    ]
}

fn main() {
    let wire = Path::new("corpus/wire");
    let server = Path::new("corpus/server");
    fs::create_dir_all(wire).unwrap();
    fs::create_dir_all(server).unwrap();
    let mut session = Vec::new();
    for (n, call) in calls().into_iter().enumerate() {
        let name = call.name();
        let payload = frame::encode(&Request {
            id: n as u64 + 2,
            call,
        })
        .unwrap();
        fs::write(wire.join(name), &payload[..]).unwrap();
        // For the server target a payload goes behind its length.
        let mut one = (payload.len() as u16).to_le_bytes().to_vec();
        one.extend_from_slice(&payload);
        fs::write(server.join(name), &one).unwrap();
        session.extend_from_slice(&one);
    }
    fs::write(server.join("all"), &session).unwrap();
}
