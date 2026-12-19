//! Generate typed messages and check the values recovered from our own encoding.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaultd_proto::{
    Call, EditPersonal, Id, ItemRevision, Outcome, Reply, Request, Response, Secret, SecretReply,
    frame,
};

fuzz_target!(|data: &[u8]| {
    let Some((header, bytes)) = data.split_first_chunk::<25>() else {
        return;
    };
    let id = Id::from_slice(&header[..16]).unwrap();
    let revision = u64::from_le_bytes(header[16..24].try_into().unwrap());
    let flags = header[24];
    let label = String::from_utf8_lossy(&bytes[..bytes.len().min(128)]).into_owned();
    let target = ItemRevision { id, revision };
    let detail = (flags & 1 != 0).then(|| "example.org".to_owned());
    let value = (flags & 2 != 0).then(|| Secret::from(bytes.to_vec()));
    let keep = if flags & 4 == 0 { vec![] } else { vec![id] };
    let request = Request {
        id: 1,
        call: Call::EditPersonal(EditPersonal {
            target,
            detail: detail.clone(),
            label: label.clone(),
            value: value.clone(),
            keep: keep.clone(),
        }),
    };
    let encoded = frame::encode_large(&request).unwrap();
    let decoded: Request = frame::decode(&encoded).unwrap();
    assert_eq!(decoded.id, request.id);
    let Call::EditPersonal(edit) = decoded.call else {
        panic!("edit changed method");
    };
    assert_eq!(edit.target, target);
    assert_eq!(edit.detail, detail);
    assert_eq!(edit.label, label);
    assert_eq!(edit.value, value);
    assert_eq!(edit.keep, keep);

    let response = Response {
        id: 2,
        outcome: Outcome::Ok(Reply::Secret(SecretReply {
            secret: Secret::from(bytes.to_vec()),
            content_type: "application/octet-stream".into(),
        })),
    };
    let encoded = frame::encode_large(&response).unwrap();
    let decoded: Response = frame::decode(&encoded).unwrap();
    assert_eq!(decoded.id, response.id);
    let Outcome::Ok(Reply::Secret(reply)) = decoded.outcome else {
        panic!("secret changed reply type");
    };
    assert_eq!(reply.content_type, "application/octet-stream");
    assert!(reply.secret.expose() == bytes);
});
