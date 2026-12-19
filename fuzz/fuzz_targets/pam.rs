//! What reaches the PAM module from outside: the arguments on its line
//! in the PAM configuration and the passwords PAM hands it.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    pam_vaultd::fuzzing::input(data);
});
