//! The other side's half of a key exchange, which is the first thing a
//! program on the message bus sends the front end. A target of its own
//! because every run is two modular exponentiations, and a fuzzer that
//! had anything quicker to do would never come here.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_session::dh::Keypair;

fuzz_target!(|data: &[u8]| {
    if let Some(key) = Keypair::generate().agree(data) {
        // Whatever was agreed on has to work as a key.
        let (iv, sealed) = key.seal(b"secret");
        let opened = key.open(&iv, &sealed);
        assert_eq!(opened.as_deref().map(Vec::as_slice), Some(&b"secret"[..]));
    }
});
