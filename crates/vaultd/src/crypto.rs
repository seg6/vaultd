//! The primitives everything else is built from: an AEAD, a key derivation
//! function, a MAC and the password KDF.

use std::time::Instant;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::secmem::{KEY_LEN, Key};

pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

/// Authentication failed: wrong key, wrong associated data or altered bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("authentication failed")]
pub struct OpenError;

/// Encrypts with XChaCha20-Poly1305 under a fresh random nonce.
///
/// Returns `nonce ‖ ciphertext ‖ tag`.
pub fn seal(key: &Key, aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; NONCE_LEN];
    vaultd_proto::random_bytes(&mut nonce);

    let cipher = XChaCha20Poly1305::new_from_slice(key.expose()).expect("key length");
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("encryption cannot fail for in-memory buffers");

    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    out
}

/// Reverses [`seal`]. The plaintext is wiped when dropped.
pub fn open(key: &Key, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, OpenError> {
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return Err(OpenError);
    }
    let (nonce, ciphertext) = sealed.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().expect("split length");

    let cipher = XChaCha20Poly1305::new_from_slice(key.expose()).expect("key length");
    cipher
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| OpenError)
}

/// Derives a subkey with HKDF-SHA256. `label` separates uses of one parent
/// key; `context` separates instances of one use.
pub fn derive(parent: &Key, label: &str, context: &[u8]) -> Key {
    let hkdf = Hkdf::<Sha256>::new(None, parent.expose());
    Key::fill_with(|out| hkdf.expand_multi_info(&[label.as_bytes(), &[0], context], out))
        .expect("32 bytes is a valid HKDF output length")
}

/// Derives a key from high-entropy input that is not itself a key, such as
/// a recovery code.
pub fn derive_from_bytes(input: &[u8], label: &str, context: &[u8]) -> Key {
    let hkdf = Hkdf::<Sha256>::new(None, input);
    Key::fill_with(|out| hkdf.expand_multi_info(&[label.as_bytes(), &[0], context], out))
        .expect("32 bytes is a valid HKDF output length")
}

/// HMAC-SHA256 over the concatenation of `parts`.
pub fn mac(key: &Key, parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key.expose()).expect("any key length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// Compares two MACs without leaking where they differ.
pub fn mac_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Argon2id cost parameters, stored with each password keyslot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_kib: u32,
    /// Passes over the memory.
    pub t: u32,
    /// Lanes.
    pub p: u32,
}

impl KdfParams {
    /// Lowest cost a store will be created with.
    pub const FLOOR: KdfParams = KdfParams {
        m_kib: 64 * 1024,
        t: 3,
        p: 1,
    };

    /// Cheap parameters for tests. Never used for a real store.
    pub const TESTING: KdfParams = KdfParams {
        m_kib: 1024,
        t: 1,
        p: 1,
    };

    /// Refuses parameters that would take absurd memory or no work at all,
    /// so a doctored keyslot cannot exhaust the machine.
    pub fn is_sane(&self) -> bool {
        (8..=4 * 1024 * 1024).contains(&self.m_kib)
            && (1..=64).contains(&self.t)
            && (1..=16).contains(&self.p)
    }
}

/// Stretches a password into a key-encryption key.
pub fn stretch(password: &[u8], salt: &[u8], params: KdfParams) -> Result<Key, argon2::Error> {
    let argon = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(params.m_kib, params.t, params.p, Some(KEY_LEN))?,
    );
    Key::fill_with(|out| argon.hash_password_into(password, salt, out))
}

/// Picks parameters that take roughly `target_ms` on this machine by
/// growing memory from the floor, up to 1 GiB.
pub fn calibrate(target_ms: u64) -> KdfParams {
    let mut params = KdfParams::FLOOR;
    let started = Instant::now();
    if stretch(b"calibration", b"calibration-salt", params).is_err() {
        return params;
    }
    let elapsed = started.elapsed().as_millis().max(1) as u64;

    if elapsed < target_ms {
        let scaled = (params.m_kib as u64 * target_ms / elapsed).min(1024 * 1024);
        params.m_kib = scaled as u32;
    }
    params
}

/// Associated data that pins a ciphertext to one row of one table of one
/// store, at one version.
pub fn row_aad(store_id: &[u8; 16], table: &str, row: &[u8], version: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(16 + table.len() + row.len() + 24);
    aad.extend_from_slice(b"vaultd/1\0");
    aad.extend_from_slice(store_id);
    aad.extend_from_slice(table.as_bytes());
    aad.push(0);
    aad.extend_from_slice(&(row.len() as u32).to_le_bytes());
    aad.extend_from_slice(row);
    aad.extend_from_slice(&version.to_le_bytes());
    aad
}

/// RFC 4648 base32 without padding, for recovery codes.
pub mod base32 {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    pub fn encode(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
        let (mut acc, mut bits) = (0u32, 0u32);
        for &b in bytes {
            acc = (acc << 8) | b as u32;
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
            }
        }
        if bits > 0 {
            out.push(ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
        }
        out
    }

    /// Decodes, ignoring case, dashes and whitespace.
    pub fn decode(text: &str) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(text.len() * 5 / 8);
        let (mut acc, mut bits) = (0u32, 0u32);
        for c in text.bytes() {
            let value = match c.to_ascii_uppercase() {
                c @ b'A'..=b'Z' => c - b'A',
                c @ b'2'..=b'7' => c - b'2' + 26,
                b'-' | b' ' | b'\t' | b'\n' | b'\r' => continue,
                _ => return None,
            };
            acc = (acc << 5) | value as u32;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
            }
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_open_round_trip() {
        let key = Key::random();
        let sealed = seal(&key, b"aad", b"plaintext");
        assert_eq!(&open(&key, b"aad", &sealed).unwrap()[..], b"plaintext");
        assert_ne!(seal(&key, b"aad", b"plaintext"), sealed, "nonces differ");
    }

    #[test]
    fn open_rejects_anything_altered() {
        let key = Key::random();
        let sealed = seal(&key, b"aad", b"plaintext");

        assert!(open(&Key::random(), b"aad", &sealed).is_err());
        assert!(open(&key, b"other", &sealed).is_err());
        assert!(open(&key, b"aad", &sealed[..sealed.len() - 1]).is_err());
        assert!(open(&key, b"aad", &[]).is_err());

        let mut flipped = sealed.clone();
        flipped[NONCE_LEN] ^= 1;
        assert!(open(&key, b"aad", &flipped).is_err());
    }

    #[test]
    fn derivation_separates_labels_and_contexts() {
        let parent = Key::from_bytes(&[1; KEY_LEN]);
        let a = derive(&parent, "meta", b"");
        assert_eq!(a.expose(), derive(&parent, "meta", b"").expose());
        assert_ne!(a.expose(), derive(&parent, "sealed", b"").expose());
        assert_ne!(a.expose(), derive(&parent, "meta", b"x").expose());
        // The separator keeps ("ab", "c") and ("a", "bc") apart.
        assert_ne!(
            derive(&parent, "ab", b"c").expose(),
            derive(&parent, "a", b"bc").expose()
        );
    }

    #[test]
    fn hkdf_matches_rfc_5869_case_3() {
        // Test case 3: no salt, no info. derive() always adds a label, so
        // exercise the primitive directly.
        let ikm = [0x0b; 22];
        let mut okm = [0u8; 42];
        Hkdf::<Sha256>::new(None, &ikm)
            .expand(&[], &mut okm)
            .unwrap();
        assert_eq!(
            vaultd_proto::hex::encode(&okm),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d\
             9d201395faa4b61a96c8"
        );
    }

    #[test]
    fn mac_matches_rfc_4231_case_2() {
        let key = Key::fill_with(|k| {
            k.fill(0);
            k[..4].copy_from_slice(b"Jefe");
            Ok::<(), ()>(())
        })
        .unwrap();
        // HMAC pads short keys with zeros, so a zero-padded 32-byte key gives
        // the same result as the 4-byte key of the test vector.
        assert_eq!(
            vaultd_proto::hex::encode(&mac(&key, &[b"what do ya want ", b"for nothing?"])),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert!(mac_eq(&[1, 2], &[1, 2]));
        assert!(!mac_eq(&[1, 2], &[1, 3]));
        assert!(!mac_eq(&[1, 2], &[1]));
    }

    #[test]
    fn stretch_is_deterministic_and_salted() {
        let a = stretch(b"password", b"salt-one-16bytes", KdfParams::TESTING).unwrap();
        let b = stretch(b"password", b"salt-one-16bytes", KdfParams::TESTING).unwrap();
        let c = stretch(b"password", b"salt-two-16bytes", KdfParams::TESTING).unwrap();
        assert_eq!(a.expose(), b.expose());
        assert_ne!(a.expose(), c.expose());
        assert!(KdfParams::FLOOR.is_sane());
        assert!(
            !KdfParams {
                m_kib: u32::MAX,
                t: 1,
                p: 1
            }
            .is_sane()
        );
    }

    #[test]
    fn argon2id_matches_the_reference_vector() {
        // From the Argon2 reference implementation's test suite:
        // argon2id, v=19, t=2, m=2^16 KiB, p=1, "password" / "somesalt".
        let key = stretch(
            b"password",
            b"somesalt",
            KdfParams {
                m_kib: 65536,
                t: 2,
                p: 1,
            },
        )
        .unwrap();
        assert_eq!(
            vaultd_proto::hex::encode(key.expose()),
            "09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7"
        );
    }

    #[test]
    fn base32_round_trips() {
        assert_eq!(base32::encode(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32::decode("mzxw-6ytb oi").unwrap(), b"foobar");
        assert!(base32::decode("0").is_none());
        let bytes: Vec<u8> = (0..20).collect();
        assert_eq!(base32::decode(&base32::encode(&bytes)).unwrap(), bytes);
    }
}
