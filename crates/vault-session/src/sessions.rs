//! Sessions: how a client and the service agree to carry secrets.

use vaultd_proto::Secret;
use zbus::zvariant::OwnedObjectPath;
use zeroize::Zeroize;

use crate::dh;

pub const PLAIN: &str = "plain";
pub const DH_AES: &str = "dh-ietf1024-sha256-aes128-cbc-pkcs7";

/// A secret as the Secret Service passes it: the session it was encoded
/// for, the cipher's parameters, the value and its content type.
pub type Wire = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

pub struct Session {
    /// Unique bus name of the client that opened it. Nobody else may use it.
    pub owner: String,
    /// `None` for a plain session.
    key: Option<dh::Key>,
}

impl Session {
    pub fn plain(owner: &str) -> Session {
        Session {
            owner: owner.to_owned(),
            key: None,
        }
    }

    pub fn encrypted(owner: &str, key: dh::Key) -> Session {
        Session {
            owner: owner.to_owned(),
            key: Some(key),
        }
    }

    /// Encodes a secret for the client.
    pub fn seal(&self, path: OwnedObjectPath, secret: &Secret, content_type: &str) -> Wire {
        let (parameters, value) = match &self.key {
            None => (Vec::new(), secret.expose().to_vec()),
            Some(key) => key.seal(secret.expose()),
        };
        (path, parameters, value, content_type.to_owned())
    }

    /// Decodes a secret the client sent. `None` when it does not decrypt.
    pub fn open(&self, parameters: &[u8], mut value: Vec<u8>) -> Option<Secret> {
        match &self.key {
            None => Some(Secret::new(value)),
            Some(key) => {
                let plain = key.open(parameters, &value).map(|plain| plain.to_vec());
                value.zeroize();
                plain.map(Secret::new)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path() -> OwnedObjectPath {
        OwnedObjectPath::try_from("/org/freedesktop/secrets/session/s1").unwrap()
    }

    #[test]
    fn a_plain_session_carries_the_bytes_as_they_are() {
        let session = Session::plain(":1.5");
        let secret = Secret::from("hunter2");
        let (_, parameters, value, content_type) = session.seal(path(), &secret, "text/plain");
        assert!(parameters.is_empty());
        assert_eq!(value, b"hunter2");
        assert_eq!(content_type, "text/plain");
        assert_eq!(session.open(&[], value), Some(secret));
    }

    #[test]
    fn an_encrypted_session_hides_the_secret_and_gives_it_back() {
        let ours = dh::Keypair::generate();
        let theirs = dh::Keypair::generate();
        let their_public = theirs.public().to_vec();
        let client = Session::encrypted(":1.5", theirs.agree(ours.public()).unwrap());
        let service = Session::encrypted(":1.5", ours.agree(&their_public).unwrap());

        let secret = Secret::from("hunter2");
        let (_, parameters, value, _) = service.seal(path(), &secret, "text/plain");
        assert_eq!(parameters.len(), dh::IV_BYTES);
        assert_ne!(value, b"hunter2");
        assert_eq!(client.open(&parameters, value.clone()), Some(secret));
        assert_eq!(client.open(&parameters[..4], value.clone()), None);
        assert_eq!(client.open(&parameters, value[..7].to_vec()), None);
    }
}
