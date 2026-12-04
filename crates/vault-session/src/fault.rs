//! Errors as clients of the Secret Service see them.

use vaultd_proto::ErrorCode;

use crate::link::LinkError;

#[derive(Debug)]
pub enum Fault {
    /// The object cannot be used until it is unlocked.
    IsLocked,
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
    /// The core cannot be reached.
    Unavailable(String),
}

impl Fault {
    /// The D-Bus error name.
    pub fn name(&self) -> &'static str {
        match self {
            Fault::IsLocked => "org.freedesktop.Secret.Error.IsLocked",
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
            Fault::IsLocked => "the object is locked and has to be unlocked first".into(),
            Fault::NoSession => "the session does not exist".into(),
            Fault::NoSuchObject => "no such object".into(),
            Fault::UnknownMethod => "no such method".into(),
            Fault::UnknownInterface => "no such interface on this object".into(),
            Fault::UnknownProperty => "no such property".into(),
            Fault::ReadOnly => "the property cannot be set".into(),
            Fault::InvalidArgs(msg)
            | Fault::NotSupported(msg)
            | Fault::AccessDenied(msg)
            | Fault::LimitsExceeded(msg)
            | Fault::Failed(msg) => msg.clone(),
            Fault::Unavailable(msg) => format!("the vault cannot be reached: {msg}"),
        }
    }
}

impl From<LinkError> for Fault {
    fn from(err: LinkError) -> Fault {
        let body = match err {
            LinkError::Down(msg) => return Fault::Unavailable(msg),
            LinkError::Refused(body) => body,
        };
        match body.code {
            // To a client both mean the same: unlock, then try again.
            ErrorCode::Locked | ErrorCode::NeedsConsent => Fault::IsLocked,
            ErrorCode::Denied => Fault::AccessDenied(body.msg),
            ErrorCode::NotFound => Fault::NoSuchObject,
            ErrorCode::Invalid => Fault::InvalidArgs(body.msg),
            ErrorCode::RateLimited => Fault::LimitsExceeded(body.msg),
            ErrorCode::Unsupported => Fault::NotSupported(body.msg),
            ErrorCode::Exists | ErrorCode::Internal => Fault::Failed(body.msg),
        }
    }
}
