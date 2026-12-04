//! Errors as clients of the Secret Service see them.

use vaultd_proto::ErrorCode;

use crate::link::LinkError;

/// What a client is told when the core cannot be reached.
const UNAVAILABLE: &str = "vaultd is not running. Run `vaultctl doctor` for details.";

/// What a client is told when it needs the user's leave to read an item.
pub const NOT_ALLOWED_TO_READ: &str =
    "this program needs your approval to read this item. Call Unlock to ask for it.";

/// What a client is told when the user did not agree to a change.
pub const NOT_ALLOWED_TO_CHANGE: &str = "the change to this item was not allowed";

#[derive(Debug)]
pub enum Fault {
    /// The store is locked.
    IsLocked,
    /// The store is open, and the caller needs the user's leave for the
    /// object. Clients know only the name of `IsLocked` for this, and
    /// answer it with `Unlock`, which asks.
    NotAllowed(&'static str),
    NoSession,
    NoSuchObject,
    UnknownMethod,
    UnknownInterface,
    UnknownProperty,
    ReadOnly,
    InvalidArgs(String),
    NotSupported(String),
    AccessDenied(String),
    LimitsExceeded(String),
    Failed(String),
    /// The core cannot be reached, and why when it is more than that
    /// nothing is listening.
    Unavailable(Option<String>),
}

impl Fault {
    /// The D-Bus error name.
    pub fn name(&self) -> &'static str {
        match self {
            Fault::IsLocked | Fault::NotAllowed(_) => "org.freedesktop.Secret.Error.IsLocked",
            Fault::NoSession => "org.freedesktop.Secret.Error.NoSession",
            Fault::NoSuchObject => "org.freedesktop.Secret.Error.NoSuchObject",
            Fault::UnknownMethod => "org.freedesktop.DBus.Error.UnknownMethod",
            Fault::UnknownInterface => "org.freedesktop.DBus.Error.UnknownInterface",
            Fault::UnknownProperty => "org.freedesktop.DBus.Error.UnknownProperty",
            Fault::ReadOnly => "org.freedesktop.DBus.Error.PropertyReadOnly",
            Fault::InvalidArgs(_) => "org.freedesktop.DBus.Error.InvalidArgs",
            Fault::NotSupported(_) => "org.freedesktop.DBus.Error.NotSupported",
            Fault::AccessDenied(_) => "org.freedesktop.DBus.Error.AccessDenied",
            Fault::LimitsExceeded(_) => "org.freedesktop.DBus.Error.LimitsExceeded",
            Fault::Failed(_) | Fault::Unavailable(_) => "org.freedesktop.DBus.Error.Failed",
        }
    }

    pub fn message(&self) -> String {
        match self {
            Fault::IsLocked => "the store is locked and must be unlocked first".into(),
            Fault::NotAllowed(msg) => (*msg).into(),
            Fault::NoSession => "the session does not exist".into(),
            Fault::NoSuchObject => "no such object".into(),
            Fault::UnknownMethod => "no such method".into(),
            Fault::UnknownInterface => "no such interface on this object".into(),
            Fault::UnknownProperty => "no such property".into(),
            Fault::ReadOnly => "the property is read-only".into(),
            Fault::InvalidArgs(msg)
            | Fault::NotSupported(msg)
            | Fault::AccessDenied(msg)
            | Fault::LimitsExceeded(msg)
            | Fault::Failed(msg) => msg.clone(),
            Fault::Unavailable(None) => UNAVAILABLE.into(),
            Fault::Unavailable(Some(why)) => format!("{UNAVAILABLE} ({why})"),
        }
    }
}

impl From<LinkError> for Fault {
    fn from(err: LinkError) -> Fault {
        let body = match err {
            LinkError::Down(why) => return Fault::Unavailable(why),
            LinkError::Refused(body) => body,
        };
        match body.code {
            // To a client both mean the same: unlock, then try again. The
            // message says which it is.
            ErrorCode::Locked => Fault::IsLocked,
            ErrorCode::NeedsConsent => Fault::NotAllowed(NOT_ALLOWED_TO_READ),
            ErrorCode::Denied => Fault::AccessDenied(body.msg),
            ErrorCode::NotFound => Fault::NoSuchObject,
            ErrorCode::Invalid => Fault::InvalidArgs(body.msg),
            ErrorCode::RateLimited => Fault::LimitsExceeded(body.msg),
            ErrorCode::Unsupported => Fault::NotSupported(body.msg),
            ErrorCode::Exists | ErrorCode::Internal => Fault::Failed(body.msg),
        }
    }
}
