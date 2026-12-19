use std::collections::BTreeMap;

use vaultd_proto::frame::{decode, encode};
use vaultd_proto::*;

fn round_trip_request(call: Call) -> Request {
    let bytes = encode(&Request { id: 42, call }).unwrap();
    decode(&bytes).unwrap()
}

#[test]
fn request_has_the_documented_shape() {
    let bytes = encode(&Request {
        id: 1,
        call: Call::GetSecret(ById { id: Id([7; 16]) }),
    })
    .unwrap();
    let value: ciborium::Value = decode(&bytes).unwrap();
    let map = value.as_map().unwrap();
    let keys: Vec<&str> = map.iter().map(|(k, _)| k.as_text().unwrap()).collect();
    assert_eq!(keys, ["id", "method", "params"]);
    assert_eq!(map[1].1.as_text(), Some("GetSecret"));
}

#[test]
fn calls_without_parameters_round_trip() {
    for call in [
        Call::Status,
        Call::Lock,
        Call::ListGrants,
        Call::AuditVerify,
    ] {
        let name = call.name();
        assert_eq!(round_trip_request(call).call.name(), name);
    }
}

#[test]
fn secrets_travel_as_byte_strings() {
    let mut attrs = BTreeMap::new();
    attrs.insert("service".to_owned(), "example".to_owned());
    let secret = vec![0u8, 159, 146, 150, 255];

    let back = round_trip_request(Call::CreateItem(CreateItem {
        collection: CollectionRef::Alias("default".into()),
        label: "Example".into(),
        attrs: attrs.clone(),
        secret: Secret::new(secret.clone()),
        content_type: "application/octet-stream".into(),
        replace: true,
    }));

    assert_eq!(back.id, 42);
    match back.call {
        Call::CreateItem(item) => {
            assert_eq!(item.secret.expose(), secret);
            assert_eq!(item.attrs, attrs);
            assert!(item.replace);
        }
        other => panic!("wrong call: {other:?}"),
    }
}

#[test]
fn responses_round_trip() {
    let ok = encode(&Response {
        id: 3,
        outcome: Outcome::Ok(Reply::Secret(SecretReply {
            secret: Secret::from("s3cret"),
            content_type: "text/plain".into(),
        })),
    })
    .unwrap();
    match decode::<Response>(&ok).unwrap().outcome {
        Outcome::Ok(Reply::Secret(reply)) => assert_eq!(reply.secret.expose(), b"s3cret"),
        other => panic!("wrong outcome: {other:?}"),
    }

    let done = encode(&Response {
        id: 4,
        outcome: Outcome::Ok(Reply::Done),
    })
    .unwrap();
    assert!(matches!(
        decode::<Response>(&done).unwrap().outcome,
        Outcome::Ok(Reply::Done)
    ));

    let err = encode(&Response {
        id: 5,
        outcome: Outcome::Err(ErrorBody {
            code: ErrorCode::NeedsConsent,
            msg: "password required".into(),
            level: Some(Level::Password),
            item: None,
            token: None,
        }),
    })
    .unwrap();
    match decode::<Response>(&err).unwrap().outcome {
        Outcome::Err(body) => {
            assert_eq!(body.code, ErrorCode::NeedsConsent);
            assert_eq!(body.level, Some(Level::Password));
        }
        other => panic!("wrong outcome: {other:?}"),
    }
}

#[test]
fn grants_and_audit_records_round_trip() {
    let grant = GrantInfo {
        id: Id::random(),
        subject: SubjectMatch::Package {
            name: "chromium".into(),
            exe: "/usr/lib/chromium/chromium".into(),
        },
        object: ObjectMatch::Item(Id::random()),
        ops: Ops::ALL,
        level: Some(Level::Password),
        lifetime: Lifetime::Persistent,
        origin: Origin::Creator,
        created: 1,
        last_used: 2,
        uses: 3,
        seq: 4,
    };
    let back: GrantInfo = decode(&encode(&grant).unwrap()).unwrap();
    assert_eq!(back.subject, grant.subject);
    assert_eq!(back.object, grant.object);

    let instance = SubjectMatch::Instance(u64::MAX);
    let back: SubjectMatch = decode(&encode(&instance).unwrap()).unwrap();
    assert_eq!(back, instance);

    let record = AuditRecord {
        portal: None,
        event: "GetSecret".into(),
        outcome: "released".into(),
        subject: None,
        channel: Some(Channel::Direct),
        items: vec![Id::random()],
        collection: None,
        op: Some(Op::Read),
        level: None,
        grant: Some(grant.id),
        detail: None,
        notify: true,
    };
    let back: AuditRecord = decode(&encode(&record).unwrap()).unwrap();
    assert_eq!(back, record);
}

#[test]
fn lifetimes_order_from_shortest_to_longest() {
    assert!(Lifetime::Once < Lifetime::Process);
    assert!(Lifetime::Process < Lifetime::Session);
    assert!(Lifetime::Session < Lifetime::Persistent);
    assert_eq!(
        Lifetime::Persistent.min(Lifetime::Process),
        Lifetime::Process
    );
}

#[test]
fn a_plain_request_reads_as_an_envelope_without_an_app() {
    let bytes = encode(&Request {
        id: 3,
        call: Call::GetSecret(ById { id: Id([7; 16]) }),
    })
    .unwrap();
    let envelope: Envelope = decode(&bytes).unwrap();
    assert_eq!(envelope.id, 3);
    assert_eq!(envelope.portal_app, None);
    assert_eq!(envelope.call.name(), "GetSecret");
}

#[test]
fn a_portal_request_carries_the_app_id() {
    let bytes = encode(&Envelope {
        portal_owner: false,
        id: 4,
        portal_app: Some("org.example.App".into()),
        call: Call::Search(Search {
            attrs: BTreeMap::new(),
            collection: None,
        }),
    })
    .unwrap();
    let envelope: Envelope = decode(&bytes).unwrap();
    assert_eq!(envelope.portal_app.as_deref(), Some("org.example.App"));
    assert_eq!(envelope.call.name(), "Search");
    // A core that knows only `Request` still reads it.
    let request: Request = decode(&bytes).unwrap();
    assert_eq!(request.call.name(), "Search");
}

#[test]
fn a_lock_says_why() {
    let back = round_trip_request(Call::LockWith(LockWith {
        reason: LockReason::SystemSleep,
    }));
    match back.call {
        Call::LockWith(lock) => assert_eq!(lock.reason, LockReason::SystemSleep),
        other => panic!("wrong call: {other:?}"),
    }
    assert_eq!(LockReason::SystemSleep.tag(), "system sleep");
}
