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

/// Presentation hints only. These values never participate in authorization.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyKind {
    #[default]
    Hardware,
    Fingerprint,
    Phone,
    FaceId,
    TouchId,
    Multiple,
}

impl KeyKind {
    pub fn from_product(product: &str) -> Self {
        match product.trim() {
            "nod" => Self::Phone,
            "nod (Face ID)" => Self::FaceId,
            "nod (Touch ID)" => Self::TouchId,
            _ => Self::Hardware,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Phone => "Device approval",
            Self::FaceId => "Face ID",
            Self::TouchId => "Touch ID",
            Self::Fingerprint => "Fingerprint",
            Self::Hardware => "Security key",
            Self::Multiple => "Choose a security key",
        }
    }

    pub fn is_nod(self) -> bool {
        matches!(self, Self::Phone | Self::FaceId | Self::TouchId)
    }

    pub fn name(self, product: &str) -> &str {
        if self.is_nod() {
            "nod"
        } else if product.starts_with("YubiKey ") && self == Self::Fingerprint {
            "YubiKey Bio"
        } else if product.is_empty() {
            "Security key"
        } else {
            product
        }
    }
}

/// A live FIDO2 endpoint. Paths are valid only while the device is attached.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub path: String,
    pub product: String,
    pub kind: KeyKind,
}

impl DeviceInfo {
    pub fn matches(&self, selector: &str) -> bool {
        if selector.starts_with('/') {
            return self.path == selector;
        }
        let product = self.product.trim();
        if selector.eq_ignore_ascii_case("nod") {
            return KeyKind::from_product(product).is_nod();
        }
        if selector.eq_ignore_ascii_case("yubikey") {
            return product
                .split_whitespace()
                .next()
                .is_some_and(|s| s.eq_ignore_ascii_case("yubikey"));
        }
        !selector.is_empty() && product.eq_ignore_ascii_case(selector)
    }
}

mod choices;
pub use choices::{KeyChoices, KeyHint};

/// What the core asks of a key.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TokenRequest {
    /// Check whether a FIDO2 security key is plugged in right now.
    Probe,
    /// Names and paths from udev only. Never opens an authenticator.
    Candidates,
    /// Full inspection, including verification capabilities.
    Devices,
    /// Make a credential: ES256, not discoverable, usable only with user
    /// verification (credProtect 3), with the hmac-secret extension.
    Register {
        device: Option<String>,
        proof: Vec<u8>,
        salt: Vec<u8>,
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
        hints: Vec<KeyHint>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device: Option<String>,
        rp: String,
        credentials: Vec<Vec<u8>>,
        /// The client data hash: 32 bytes.
        challenge: Vec<u8>,
        /// An hmac-secret salt of 32 bytes, when the output is wanted.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        salt: Option<Vec<u8>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pin: Option<Secret>,
        /// Fail immediately with [`TokenError::NoKey`] when no key is plugged in.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        no_wait: bool,
    },
}

/// What the helper says back.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TokenEvent {
    /// A FIDO2 key is plugged in right now (in answer to [`TokenRequest::Probe`]).
    Ready,
    /// No key is plugged in yet; the helper waits a while for one.
    Insert,
    /// The selected key is waiting for verification.
    Touch,
    Registered {
        enrolled: Enrolled,
        proof: Asserted,
    },
    Devices(Vec<DeviceInfo>),
    Choices(KeyChoices),
    Using(KeyKind),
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
    #[serde(default)]
    pub kind: KeyKind,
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

/// Maximum number of failed key verifications before a password prompt.
pub const KEY_ATTEMPTS: u8 = 3;

/// Per-prompt key failures. A PIN request is still part of the current
/// attempt. A device that cannot be used needs no further attempts.
#[derive(Clone, Copy, Default)]
pub struct KeyAttempts(u8);

impl KeyAttempts {
    /// Whether a password should be offered, where policy permits one.
    pub fn fallback(&mut self, error: &TokenError) -> bool {
        match error {
            TokenError::PinRequired | TokenError::UvBlocked => false,
            TokenError::NoMatch | TokenError::NoTouch | TokenError::PinWrong { .. } => {
                self.0 = self.0.saturating_add(1);
                self.0 >= KEY_ATTEMPTS
            }
            _ => true,
        }
    }
}

/// Why a key gave nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TokenError {
    /// No FIDO2 key is plugged in.
    NoKey,
    Choose,
    Cancelled,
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
    /// The authenticator rejected user verification.
    NoMatch,
    /// Built-in verification is blocked. A PIN is required.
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
            TokenError::Choose => write!(f, "choose a security key"),
            TokenError::Cancelled => write!(f, "verification cancelled"),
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
                "the security key has no PIN or built-in verification configured. Set a PIN on it first \
                 (ykman fido access change-pin)."
            ),
            TokenError::NoMatch => write!(f, "security key verification failed"),
            TokenError::UvBlocked => {
                write!(f, "verification is blocked. Enter the security key PIN")
            }
            TokenError::NotEnrolled => write!(f, "this security key is not one of the store's"),
            TokenError::Unsupported => write!(
                f,
                "this security key lacks the FIDO2 features vaultd needs (hmac-secret, credProtect)"
            ),
            TokenError::NoTouch => write!(f, "security key verification timed out"),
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
            hints: vec![],
            device: None,
            rp: "vaultd:00".into(),
            credentials: vec![vec![1, 2, 3]],
            challenge: vec![7; 32],
            salt: Some(vec![9; 32]),
            pin: None,
            no_wait: false,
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
