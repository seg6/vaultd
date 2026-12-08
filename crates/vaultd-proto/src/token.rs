//! Messages between the core and `vault-token`, the helper that talks to
//! hardware keys.
//!
//! The core starts the helper with one end of a socket pair and the same
//! framing as on the main socket. It sends one [`TokenRequest`]; the helper
//! answers with any number of [`TokenEvent::Touch`] and then one final
//! event, and exits. The core ends a request it no longer wants by killing
//! the helper.
//!
//! The helper is believed about nothing that matters. The core checks every
//! signature against the public key it saved when the key was added, and a
//! wrong hmac-secret output fails to unwrap anything.

use serde::{Deserialize, Serialize};

use crate::Secret;

/// What the core asks of a key.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TokenRequest {
    /// Make a credential: ES256, not discoverable, usable only with user
    /// verification (credProtect 3), with the hmac-secret extension.
    Enroll {
        rp: String,
        user: Vec<u8>,
        /// The client data hash: 32 bytes.
        challenge: Vec<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pin: Option<Secret>,
    },
    /// Get an assertion from whichever key holds one of `credentials`,
    /// always with user presence and user verification.
    Assert {
        rp: String,
        credentials: Vec<Vec<u8>>,
        /// The client data hash: 32 bytes.
        challenge: Vec<u8>,
        /// An hmac-secret salt of 32 bytes, when the output is wanted.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        salt: Option<Vec<u8>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pin: Option<Secret>,
    },
}

/// What the helper says back.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TokenEvent {
    /// No key is plugged in yet; the helper waits a while for one.
    Insert,
    /// A key is waiting for a touch, or a fingerprint. Several plugged in:
    /// the first touch picks one, and the chosen one asks again.
    Touch,
    Enrolled(Enrolled),
    Asserted(Asserted),
    Failed(TokenError),
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Enrolled {
    pub credential: Vec<u8>,
    /// The P-256 public key, as 64 bytes: x then y.
    pub public_key: Vec<u8>,
    /// The model, by the identifier its maker gave it.
    pub aaguid: Vec<u8>,
    /// What the key calls itself on USB.
    pub product: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Asserted {
    /// The credential that answered.
    pub credential: Vec<u8>,
    /// The authenticator data, as signed.
    pub auth_data: Vec<u8>,
    /// ECDSA over the authenticator data and the challenge, DER.
    pub signature: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hmac: Option<Secret>,
    pub product: String,
}

/// Why a key gave nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TokenError {
    /// No FIDO2 key is plugged in.
    NoKey,
    /// The key verifies its user by PIN, and none was given.
    PinRequired,
    /// The PIN was wrong; this many tries are left before it blocks.
    PinWrong {
        retries: u32,
    },
    /// The PIN is blocked; it takes resetting the key.
    PinBlocked,
    /// The key has no PIN and no fingerprint, so it cannot verify anyone.
    NoVerification,
    /// The fingerprint did not match.
    NoMatch,
    /// The fingerprint did not match too often; the PIN is needed.
    UvBlocked,
    /// None of the credentials is on the key that was touched.
    NotEnrolled,
    /// The key lacks hmac-secret or credProtect.
    Unsupported,
    /// Nobody touched the key in time, or the request was refused on it.
    NoTouch,
    Other(String),
}

impl std::fmt::Display for TokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TokenError::NoKey => write!(f, "no security key is plugged in"),
            TokenError::PinRequired => write!(f, "the security key wants its PIN"),
            TokenError::PinWrong { retries } => {
                write!(f, "wrong PIN for the security key, {retries} tries left")
            }
            TokenError::PinBlocked => write!(
                f,
                "the security key's PIN is blocked; it has to be reset to be used again"
            ),
            TokenError::NoVerification => write!(
                f,
                "the security key has no PIN and no fingerprint. Set a PIN on it first \
                 (ykman fido access change-pin)."
            ),
            TokenError::NoMatch => write!(f, "the fingerprint did not match"),
            TokenError::UvBlocked => write!(
                f,
                "the fingerprint did not match too many times; the key wants its PIN"
            ),
            TokenError::NotEnrolled => write!(f, "this security key is not one of the store's"),
            TokenError::Unsupported => write!(
                f,
                "this security key lacks the FIDO2 features vaultd needs (hmac-secret, credProtect)"
            ),
            TokenError::NoTouch => write!(f, "the security key was not touched in time"),
            TokenError::Other(why) => write!(f, "security key: {why}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame;

    #[test]
    fn requests_and_events_survive_the_wire() {
        let request = TokenRequest::Assert {
            rp: "vaultd:00".into(),
            credentials: vec![vec![1, 2, 3]],
            challenge: vec![7; 32],
            salt: Some(vec![9; 32]),
            pin: None,
        };
        let back: TokenRequest = frame::decode(&frame::encode(&request).unwrap()).unwrap();
        assert!(
            matches!(back, TokenRequest::Assert { salt: Some(s), pin: None, .. } if s == vec![9; 32])
        );

        let event = TokenEvent::Failed(TokenError::PinWrong { retries: 5 });
        let back: TokenEvent = frame::decode(&frame::encode(&event).unwrap()).unwrap();
        assert!(matches!(
            back,
            TokenEvent::Failed(TokenError::PinWrong { retries: 5 })
        ));
    }
}
