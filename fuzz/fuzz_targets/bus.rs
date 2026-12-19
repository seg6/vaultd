//! What a program on the message bus hands the Secret Service front end
//! and the front end takes apart itself: object paths, and a secret
//! encrypted for a session. The key exchange is the `exchange` target.

#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use vault_session::dh::{Key, Keypair};
use vault_session::paths;
use vault_session::sessions::Session;

/// One agreed key for every run: making one is slow, and it is not what
/// is being tried here.
fn session() -> &'static Session {
    static SESSION: OnceLock<Session> = OnceLock::new();
    SESSION.get_or_init(|| {
        let ours = Keypair::generate();
        let theirs = Keypair::generate();
        let public = theirs.public().to_vec();
        let key: Key = ours.agree(&public).expect("two honest halves");
        Session::encrypted(":1.1", key)
    })
}

fuzz_target!(|data: &[u8]| {
    if let Ok(path) = std::str::from_utf8(data) {
        let _ = paths::parse(path);
    }
    let split = data.len().min(16);
    let (parameters, value) = data.split_at(split);
    let _ = session().open(parameters, value.to_vec());
    let _ = session().open(data, Vec::new());
});
