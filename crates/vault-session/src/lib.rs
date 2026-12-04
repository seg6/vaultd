//! The Secret Service front end of vaultd.
//!
//! Programs that keep passwords in the desktop keyring speak the
//! `org.freedesktop.secrets` D-Bus interface. This crate answers it for
//! vaultd. Here are the parts that stand on their own: the encryption a
//! client can ask for on its session, and the object paths.

pub mod dh;
pub mod paths;
pub mod sessions;
