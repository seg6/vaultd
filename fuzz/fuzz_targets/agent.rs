//! A message on the agent socket that is anything at all: what any
//! program of the user's can write there. Reading one has to end in a
//! request or in nothing, and what a signature is said to be for is read
//! from bytes the program chose.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaultd::agent::{self, Request};

fuzz_target!(|data: &[u8]| {
    if let Ok(Some(Request::Sign { data, .. })) = agent::parse(data) {
        let _ = vaultd::ssh::key_use(data);
    }
    let _ = vaultd::ssh::key_use(data);
});
