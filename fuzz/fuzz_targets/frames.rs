//! Arbitrary bytes on a socket, read as frames the way the core reads
//! them, until they run out or one is refused.

#![no_main]

use std::io::Write;
use std::net::Shutdown;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;

use libfuzzer_sys::fuzz_target;
use vaultd_proto::{Request, frame};

fuzz_target!(|data: &[u8]| {
    // More than a socket holds would block the one thread there is.
    if data.len() > 64 * 1024 {
        return;
    }
    let (mut ours, theirs) = UnixStream::pair().unwrap();
    frame::tell_senders(theirs.as_fd()).unwrap();
    ours.write_all(data).unwrap();
    ours.shutdown(Shutdown::Write).unwrap();
    while let Ok(Some(message)) = frame::recv(theirs.as_fd()) {
        let _ = frame::decode::<Request>(&message.payload);
    }
});
