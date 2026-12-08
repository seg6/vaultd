//! The core's error type and its mapping onto protocol errors.

use vaultd_proto::token::TokenError;
use vaultd_proto::{ErrorBody, ErrorCode, Id, Level};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the store is not initialised. Run `vaultctl init` to create it.")]
    Uninitialised,
    #[error("the store is locked")]
    Locked,
    #[error("consent required. Answer the prompt, or run `vaultctl consent`.")]
    NeedsConsent(Level),
    /// Like [`Error::NeedsConsent`], naming the one item it is about.
    #[error("consent required. Answer the prompt, or run `vaultctl consent`.")]
    NeedsConsentFor(Level, Id),
    #[error("{0}")]
    Denied(String),
    #[error("{0} not found")]
    NotFound(&'static str),
    #[error("{0} already exists")]
    Exists(&'static str),
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    RateLimited(String),
    #[error("{0}")]
    Unsupported(String),
    #[error("stored {0} failed authentication")]
    Corrupt(&'static str),
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Internal(String),
    /// A security key gave nothing.
    #[error("{0}")]
    Token(TokenError),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn invalid(msg: impl Into<String>) -> Self {
        Error::Invalid(msg.into())
    }

    /// What the client is told. Storage and i/o details stay in the core's
    /// own log.
    pub fn body(&self) -> ErrorBody {
        let item = match self {
            Error::NeedsConsentFor(_, item) => Some(*item),
            _ => None,
        };
        let (code, level) = match self {
            Error::Uninitialised | Error::Invalid(_) => (ErrorCode::Invalid, None),
            Error::Locked => (ErrorCode::Locked, None),
            Error::NeedsConsent(level) | Error::NeedsConsentFor(level, _) => {
                (ErrorCode::NeedsConsent, Some(*level))
            }
            Error::Denied(_) | Error::Token(_) => (ErrorCode::Denied, None),
            Error::NotFound(_) => (ErrorCode::NotFound, None),
            Error::Exists(_) => (ErrorCode::Exists, None),
            Error::RateLimited(_) => (ErrorCode::RateLimited, None),
            Error::Unsupported(_) => (ErrorCode::Unsupported, None),
            Error::Corrupt(_) | Error::Db(_) | Error::Io(_) | Error::Internal(_) => {
                (ErrorCode::Internal, None)
            }
        };
        let msg = match self {
            Error::Db(_) | Error::Io(_) | Error::Internal(_) => {
                "internal error. See the vaultd log for details.".to_owned()
            }
            other => other.to_string(),
        };
        ErrorBody {
            code,
            msg,
            level,
            item,
            token: match self {
                Error::Token(why) => Some(why.clone()),
                _ => None,
            },
        }
    }

    pub fn is_internal(&self) -> bool {
        matches!(
            self,
            Error::Corrupt(_) | Error::Db(_) | Error::Io(_) | Error::Internal(_)
        )
    }
}
