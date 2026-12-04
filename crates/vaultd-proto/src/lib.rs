//! Wire types, framing and a blocking client for the vaultd core protocol.
//!
//! A frame is a 4-byte little-endian length followed by one CBOR map. A frame
//! may carry at most one file descriptor, attached to its first byte.

mod backup;
pub mod client;
pub mod frame;
mod id;
pub mod prompt;
mod secret;
mod wire;

pub use backup::*;
pub use client::{Client, ClientError};
pub use id::{Id, hex};
pub use secret::Secret;
pub use wire::*;

/// Version of the protocol spoken by this crate.
pub const PROTOCOL_VERSION: u32 = 1;

/// Largest frame either side will send or accept.
pub const MAX_FRAME: usize = 1 << 20;

/// Socket the core listens on when it runs as the calling user.
pub fn default_socket_path() -> std::path::PathBuf {
    // SAFETY: getuid cannot fail and has no preconditions.
    let uid = unsafe { libc::getuid() };
    std::path::PathBuf::from(format!("/run/user/{uid}/vaultd/core.sock"))
}

/// Fills `buf` from the kernel's random pool.
pub fn random_bytes(buf: &mut [u8]) {
    let mut filled = 0;
    while filled < buf.len() {
        // SAFETY: the pointer and length describe the unfilled tail of `buf`.
        let n =
            unsafe { libc::getrandom(buf[filled..].as_mut_ptr().cast(), buf.len() - filled, 0) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            // Without randomness nothing this crate does is safe to continue.
            panic!("getrandom failed: {err}");
        }
        filled += n as usize;
    }
}
