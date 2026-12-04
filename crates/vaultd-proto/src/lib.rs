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
/// The largest answer the core sends and a client takes. A request is one
/// frame of at most [`MAX_FRAME`]; an answer can be a list of everything
/// in the store, and how long that is depends on what programs have put
/// there.
pub const MAX_REPLY: usize = 64 << 20;

/// Largest secret the store keeps: what still fits a frame on its way out.
pub const MAX_SECRET: usize = MAX_FRAME - 4096;
/// Collections one store holds. Each has a key of its own that the core
/// keeps in memory set aside for keys while the store is open.
pub const MAX_COLLECTIONS: usize = 1024;
pub const MAX_LABEL: usize = 1024;
pub const MAX_CONTENT_TYPE: usize = 255;
pub const MAX_ATTRS: usize = 64;
pub const MAX_ATTR_NAME: usize = 1024;
pub const MAX_ATTR_VALUE: usize = 4096;

/// Why the store would not take an item, if it would not. The limits are
/// the same whichever way an item arrives, so a program that reads items
/// from somewhere else can tell beforehand which of them will not fit.
pub fn item_misfit(
    label: &str,
    attrs: &Attrs,
    content_type: &str,
    secret_len: usize,
) -> Option<&'static str> {
    if label.len() > MAX_LABEL {
        Some("the label is too long")
    } else if content_type.len() > MAX_CONTENT_TYPE {
        Some("the content type is too long")
    } else if attrs.len() > MAX_ATTRS {
        Some("it has too many attributes")
    } else if attrs
        .iter()
        .any(|(name, value)| name.len() > MAX_ATTR_NAME || value.len() > MAX_ATTR_VALUE)
    {
        Some("an attribute is too long")
    } else if secret_len > MAX_SECRET {
        Some("the secret is too large")
    } else {
        None
    }
}

/// Socket the core listens on when it runs as the calling user.
pub fn user_socket_path() -> std::path::PathBuf {
    // SAFETY: getuid cannot fail and has no preconditions.
    let uid = unsafe { libc::getuid() };
    std::path::PathBuf::from(format!("/run/user/{uid}/vaultd/core.sock"))
}

/// Socket of the core that keeps the store of user `uid` while running as
/// a user of its own (system mode). The directory is root's, so what
/// listens there was put there by root.
pub fn system_socket_path(uid: u32) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("/run/vaultd/{uid}.sock"))
}

/// Where the calling user's core is: the system's socket for them if
/// there is one, and the one in their own runtime directory otherwise.
///
/// In that order, and by looking only at the first: once root has turned
/// system mode on for a user, nothing that user runs can answer in the
/// core's place by listening where a client would look.
pub fn default_socket_path() -> std::path::PathBuf {
    use std::os::unix::fs::FileTypeExt;
    // SAFETY: getuid cannot fail and has no preconditions.
    let system = system_socket_path(unsafe { libc::getuid() });
    match std::fs::symlink_metadata(&system) {
        Ok(meta) if meta.file_type().is_socket() => system,
        _ => user_socket_path(),
    }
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
