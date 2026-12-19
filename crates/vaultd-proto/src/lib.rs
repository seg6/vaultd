//! Wire types, framing and a blocking client for the vaultd core protocol.
//!
//! A frame is a 4-byte little-endian length followed by one CBOR map. A frame
//! may carry at most one file descriptor, attached to its first byte.

pub mod application;
mod backup;
pub mod client;
pub mod frame;
mod id;
pub mod polkit;
pub mod prompt;
mod secret;
pub mod shown;
pub mod token;
mod wire;

pub use backup::*;
pub use client::{Client, ClientError};
pub use id::{Id, hex};
pub use secret::Secret;
pub use wire::*;

/// Shared by the core, keyring import and inspection. Labels and the
/// application attribute alone never identify a Safe Storage item.
pub const BROWSER_KEY_SCHEMAS: &[&str] = &[
    "chrome_libsecret_os_crypt_password_v2",
    "chrome_libsecret_os_crypt_password_v1",
];

/// QtKeychain also reads older entries without an explicit schema.
pub fn is_wallet_entry(attrs: &Attrs) -> bool {
    attrs.contains_key("server")
        && attrs.contains_key("user")
        && attrs
            .get("xdg:schema")
            .is_none_or(|schema| schema == "org.qt.keychain")
}

/// These exact folder/key pairs are reserved, independently of any label or schema.
/// Ownership always comes from the authenticated caller.
pub const WALLET_KEYS: &[(&str, &str)] = &[
    ("Chromium Keys", "Chromium Safe Storage"),
    ("Chrome Keys", "Chrome Safe Storage"),
    ("Brave Keys", "Brave Safe Storage"),
];

pub fn is_browser_key(attrs: &Attrs) -> bool {
    WALLET_KEYS.iter().any(|&(folder, key)| {
        attrs.get("server").is_some_and(|s| s == folder)
            && attrs.get("user").is_some_and(|s| s == key)
    }) || attrs
        .get("xdg:schema")
        .is_some_and(|s| BROWSER_KEY_SCHEMAS.contains(&s.as_str()))
}

pub const PORTAL_KEY_SCHEMA: &str = "org.freedesktop.portal.Secret";

pub fn is_private_key(attrs: &Attrs) -> bool {
    is_browser_key(attrs)
        || attrs
            .get("xdg:schema")
            .is_some_and(|s| s == PORTAL_KEY_SCHEMA)
}

/// Version of the protocol spoken by this crate.
pub const PROTOCOL_VERSION: u32 = 8;

/// Largest frame either side will send or accept.
pub const MAX_FRAME: usize = 1 << 20;
/// Maximum complete backup file, including its envelope.
pub const MAX_BACKUP_BYTES: usize = 256 << 20;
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
        Some("the item has too many attributes")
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

/// Where the system keeps the store of user `uid`. Only root makes a
/// directory there, and it does when it turns system mode on for a user.
pub fn system_store_path(uid: u32) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("/var/lib/vaultd/{uid}"))
}

/// Whether the system keeps the store of user `uid`: there is a place for
/// it, or a socket to reach it by. Either is root's to make.
pub fn kept_by_system(uid: u32) -> bool {
    use std::os::unix::fs::FileTypeExt;
    let is = |path: std::path::PathBuf, what: fn(&std::fs::FileType) -> bool| {
        std::fs::symlink_metadata(path).is_ok_and(|meta| what(&meta.file_type()))
    };
    is(system_store_path(uid), std::fs::FileType::is_dir)
        || is(system_socket_path(uid), std::fs::FileType::is_socket)
}

/// Where the calling user's core is: the system's socket for them if the
/// system keeps their store, and the one in their own runtime directory
/// otherwise.
///
/// In that order, and by looking only at the first: once root has turned
/// system mode on for a user, nothing that user runs can answer in the
/// core's place by listening where a client would look. That holds while
/// the system's core is stopped as well, which is why the store's place
/// counts and not the socket alone.
pub fn default_socket_path() -> std::path::PathBuf {
    // SAFETY: getuid cannot fail and has no preconditions.
    let uid = unsafe { libc::getuid() };
    if kept_by_system(uid) {
        system_socket_path(uid)
    } else {
        user_socket_path()
    }
}

/// Name of the socket on which a core serves SSH keys as an agent, where
/// it has a directory to itself.
pub const AGENT_SOCKET_NAME: &str = "ssh-agent.sock";

/// Where the core that listens on `core` serves SSH keys as an agent:
/// `ssh-agent.sock` beside `core.sock`, and for a socket of another name,
/// which shares its directory with others, that name with
/// `.ssh-agent.sock` in place of `.sock`.
pub fn agent_socket_beside(core: &std::path::Path) -> std::path::PathBuf {
    let name = core
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    if name == "core.sock" {
        return core.with_file_name(AGENT_SOCKET_NAME);
    }
    let stem = name.strip_suffix(".sock").unwrap_or(&name);
    core.with_file_name(format!("{stem}.{AGENT_SOCKET_NAME}"))
}

/// Name of the socket on which a core in system mode answers root.
pub const ADMIN_SOCKET_NAME: &str = "admin.sock";

/// Where the core that listens on `core` answers root: `admin.sock`
/// beside `core.sock`, and otherwise the socket's name with
/// `.admin.sock` in place of `.sock`.
pub fn admin_socket_beside(core: &std::path::Path) -> std::path::PathBuf {
    let name = core
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    if name == "core.sock" {
        return core.with_file_name(ADMIN_SOCKET_NAME);
    }
    let stem = name.strip_suffix(".sock").unwrap_or(&name);
    core.with_file_name(format!("{stem}.{ADMIN_SOCKET_NAME}"))
}

/// The agent socket of the core that [`default_socket_path`] names: what
/// `SSH_AUTH_SOCK` is set to.
pub fn default_agent_socket_path() -> std::path::PathBuf {
    agent_socket_beside(&default_socket_path())
}

/// Fills `buf` from the kernel's random pool.
#[allow(
    clippy::panic,
    reason = "never return partially initialized random material"
)]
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
        if n == 0 {
            panic!("getrandom returned no bytes");
        }
        filled += n as usize;
    }
}

/// What a system call failed with, without the error number:
/// `no such file`, not `No such file or directory (os error 2)`.
pub fn os_error(err: &std::io::Error) -> String {
    use std::io::ErrorKind;
    match err.kind() {
        ErrorKind::NotFound => return "no such file".to_owned(),
        ErrorKind::PermissionDenied => return "permission denied".to_owned(),
        _ => {}
    }
    let text = err.to_string();
    let text = match text.rfind(" (os error ") {
        Some(at) if text.ends_with(')') => &text[..at],
        _ => &text,
    };
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_lowercase().chain(chars).collect(),
        None => String::new(),
    }
}
