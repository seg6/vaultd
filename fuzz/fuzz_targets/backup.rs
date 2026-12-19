//! A backup file that is anything at all, opened with a passphrase. The
//! file says how much work deriving its key takes, so a file that asks
//! for more than the core is willing to do has to be refused before the
//! work starts.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaultd_proto::{Backup, frame};

fuzz_target!(|data: &[u8]| {
    if let Ok(contents) = vaultd::backup::open(b"passphrase", data) {
        let _ = frame::decode::<Backup>(&contents);
    }
});
