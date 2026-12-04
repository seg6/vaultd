//! The key agreement and cipher of `dh-ietf1024-sha256-aes128-cbc-pkcs7`.
//!
//! Both sides exchange Diffie-Hellman public keys in the second Oakley group
//! (RFC 2409, 1024 bits, generator 2), run the shared value through
//! HKDF-SHA-256 with no salt and no info, and use the first 16 bytes as an
//! AES-128 key. Each secret then travels as AES-CBC with PKCS#7 padding under
//! a fresh 16-byte IV.
//!
//! This keeps secrets out of the sight of a process that only watches the
//! bus. It does nothing against one that can talk on it: the exchange is not
//! authenticated.

use aes::Aes128;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use hkdf::Hkdf;
use num_bigint::BigUint;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

/// Bytes in the prime, a public key and the padded shared value.
pub const GROUP_BYTES: usize = 128;
pub const KEY_BYTES: usize = 16;
pub const IV_BYTES: usize = 16;

const PRIME: [u8; GROUP_BYTES] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc9, 0x0f, 0xda, 0xa2, 0x21, 0x68, 0xc2, 0x34,
    0xc4, 0xc6, 0x62, 0x8b, 0x80, 0xdc, 0x1c, 0xd1, 0x29, 0x02, 0x4e, 0x08, 0x8a, 0x67, 0xcc, 0x74,
    0x02, 0x0b, 0xbe, 0xa6, 0x3b, 0x13, 0x9b, 0x22, 0x51, 0x4a, 0x08, 0x79, 0x8e, 0x34, 0x04, 0xdd,
    0xef, 0x95, 0x19, 0xb3, 0xcd, 0x3a, 0x43, 0x1b, 0x30, 0x2b, 0x0a, 0x6d, 0xf2, 0x5f, 0x14, 0x37,
    0x4f, 0xe1, 0x35, 0x6d, 0x6d, 0x51, 0xc2, 0x45, 0xe4, 0x85, 0xb5, 0x76, 0x62, 0x5e, 0x7e, 0xc6,
    0xf4, 0x4c, 0x42, 0xe9, 0xa6, 0x37, 0xed, 0x6b, 0x0b, 0xff, 0x5c, 0xb6, 0xf4, 0x06, 0xb7, 0xed,
    0xee, 0x38, 0x6b, 0xfb, 0x5a, 0x89, 0x9f, 0xa5, 0xae, 0x9f, 0x24, 0x11, 0x7c, 0x4b, 0x1f, 0xe6,
    0x49, 0x28, 0x66, 0x51, 0xec, 0xe6, 0x53, 0x81, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

/// One side's half of an exchange. Used once.
pub struct Keypair {
    private: BigUint,
    public: Vec<u8>,
}

impl Keypair {
    pub fn generate() -> Keypair {
        let prime = BigUint::from_bytes_be(&PRIME);
        let two = BigUint::from(2u8);
        let top = &prime - &two;
        let private = loop {
            let mut bytes = Zeroizing::new([0u8; GROUP_BYTES]);
            vaultd_proto::random_bytes(&mut *bytes);
            let candidate = BigUint::from_bytes_be(&*bytes);
            // Nearly every draw is in range: the prime starts with 64 one
            // bits.
            if candidate >= two && candidate <= top {
                break candidate;
            }
        };
        let public = two.modpow(&private, &prime).to_bytes_be();
        Keypair { private, public }
    }

    /// The public key, big-endian without leading zeros, as other
    /// implementations send it.
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// Finishes the exchange with the other side's public key. `None` for a
    /// key outside the group, which would make the shared value guessable.
    pub fn agree(self, peer: &[u8]) -> Option<Key> {
        // Some clients write the number as a signed one, with a zero byte
        // in front whenever its top bit is set: libsecret does when it is
        // built with GnuTLS, as Fedora builds it.
        let peer = &peer[peer.iter().take_while(|&&byte| byte == 0).count()..];
        if peer.is_empty() || peer.len() > GROUP_BYTES {
            return None;
        }
        let prime = BigUint::from_bytes_be(&PRIME);
        let peer = BigUint::from_bytes_be(peer);
        let two = BigUint::from(2u8);
        if peer < two || peer > &prime - &two {
            return None;
        }
        let mut shared = peer.modpow(&self.private, &prime).to_bytes_be();
        // Every implementation pads the shared value to the size of the
        // prime before deriving the key.
        let mut padded = Zeroizing::new([0u8; GROUP_BYTES]);
        padded[GROUP_BYTES - shared.len()..].copy_from_slice(&shared);
        shared.zeroize();

        let mut key = Zeroizing::new([0u8; KEY_BYTES]);
        Hkdf::<Sha256>::new(None, &*padded)
            .expand(&[], &mut *key)
            .expect("16 bytes is a valid HKDF-SHA-256 output length");
        Some(Key(key))
    }
}

/// The AES key both sides arrived at.
pub struct Key(Zeroizing<[u8; KEY_BYTES]>);

impl Key {
    /// Encrypts one secret. Returns the IV and the ciphertext.
    pub fn seal(&self, plain: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut iv = [0u8; IV_BYTES];
        vaultd_proto::random_bytes(&mut iv);
        let sealed = cbc::Encryptor::<Aes128>::new((&*self.0).into(), (&iv).into())
            .encrypt_padded_vec::<Pkcs7>(plain);
        (iv.to_vec(), sealed)
    }

    /// Decrypts one secret. `None` when the IV has the wrong size or the
    /// padding does not check out.
    pub fn open(&self, iv: &[u8], sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let iv: &[u8; IV_BYTES] = iv.try_into().ok()?;
        cbc::Decryptor::<Aes128>::new((&*self.0).into(), iv.into())
            .decrypt_padded_vec::<Pkcs7>(sealed)
            .ok()
            .map(Zeroizing::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        vaultd_proto::hex::decode(s).unwrap()
    }

    #[test]
    fn two_sides_arrive_at_the_same_key() {
        let a = Keypair::generate();
        let b = Keypair::generate();
        let (a_pub, b_pub) = (a.public().to_vec(), b.public().to_vec());
        let a_key = a.agree(&b_pub).unwrap();
        let b_key = b.agree(&a_pub).unwrap();
        assert_eq!(*a_key.0, *b_key.0);

        let (iv, sealed) = a_key.seal(b"correct horse");
        assert_eq!(sealed.len(), 16);
        assert_eq!(&**b_key.open(&iv, &sealed).unwrap(), b"correct horse");
        // A whole block of padding follows a secret that fills its last one.
        assert_eq!(a_key.seal(&[7u8; 16]).1.len(), 32);
        assert_eq!(a_key.seal(b"").1.len(), 16);
    }

    #[test]
    fn keys_outside_the_group_are_refused() {
        let mut prime_minus_one = PRIME;
        prime_minus_one[GROUP_BYTES - 1] -= 1;
        for bad in [
            &[][..],
            &[0],
            &[1],
            &PRIME,
            &prime_minus_one,
            &[1u8; GROUP_BYTES + 1],
        ] {
            assert!(Keypair::generate().agree(bad).is_none());
        }
        assert!(Keypair::generate().agree(&[2]).is_some());
    }

    #[test]
    fn a_key_with_a_zero_byte_in_front_is_the_same_key() {
        let ours = Keypair::generate();
        let again = Keypair {
            private: ours.private.clone(),
            public: ours.public.clone(),
        };
        // A full-length key with its top bit set, which is when the byte
        // gets put in front.
        let theirs = loop {
            let pair = Keypair::generate();
            if pair.public().len() == GROUP_BYTES && pair.public()[0] >= 0x80 {
                break pair.public().to_vec();
            }
        };
        let mut signed = vec![0u8];
        signed.extend_from_slice(&theirs);
        assert_eq!(signed.len(), GROUP_BYTES + 1);
        assert_eq!(
            *ours.agree(&theirs).unwrap().0,
            *again.agree(&signed).unwrap().0
        );
        // Zeros in front do not get a key from outside the group in.
        assert!(Keypair::generate().agree(&[0, 0, 1]).is_none());
        let mut prime = vec![0u8];
        prime.extend_from_slice(&PRIME);
        assert!(Keypair::generate().agree(&prime).is_none());
    }

    #[test]
    fn a_damaged_secret_does_not_open() {
        let key = Key(Zeroizing::new([3u8; KEY_BYTES]));
        let (iv, mut sealed) = key.seal(b"a secret that spans blocks....");
        assert!(key.open(&iv[..8], &sealed).is_none());
        assert!(key.open(&iv, &sealed[..15]).is_none());
        let last = sealed.len() - 1;
        sealed[last] ^= 0x55;
        // Flipping the last byte breaks the padding in all but a few cases;
        // whatever comes out is not the secret.
        if let Some(plain) = key.open(&iv, &sealed) {
            assert_ne!(&**plain, b"a secret that spans blocks....");
        }
    }

    /// The derivation, checked against values worked out with Python's
    /// `hmac` the way the `secretstorage` package does it.
    #[test]
    fn the_key_is_hkdf_of_the_padded_shared_value() {
        // A shared value of 1 pads to 127 zero bytes and a one.
        let mut padded = [0u8; GROUP_BYTES];
        padded[GROUP_BYTES - 1] = 1;
        let mut key = [0u8; KEY_BYTES];
        Hkdf::<Sha256>::new(None, &padded)
            .expand(&[], &mut key)
            .unwrap();
        assert_eq!(key.to_vec(), unhex(EXPECTED_KEY_FOR_ONE));
    }

    const EXPECTED_KEY_FOR_ONE: &str = "e9dd7e345fdb5e13c15dc2f3d9b6294f";
}
