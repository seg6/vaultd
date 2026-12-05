//! SSH keys the core signs with.
//!
//! A key is an item of a content type of its own. Its secret is the key
//! pair as SSH writes one on the wire, which nobody is given: a program
//! that may read the item gets signatures made with it, and that is all
//! reading such an item is. The public half and the fingerprint are
//! attributes, so listing keys opens no secret.

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use vaultd_proto::{
    Access, Attrs, Event, Id, ItemEvent, KeyUse, MetadataMode, Op, SSH_COLLECTION, SSH_KEY_ATTR,
    SSH_KEY_TYPE, SSH_PUBLIC_ATTR, Secret, SshKeyInfo, StoreState,
};
use zeroize::Zeroizing;

use crate::core::{Cx, State, note};
use crate::error::{Error, Result};

/// The one kind of key there is so far.
pub const ED25519: &str = "ssh-ed25519";
/// Keys one store holds. An agent that offers a server more keys than it
/// lets a client try is of no use to anyone.
pub const MAX_KEYS: usize = 64;
/// How much of a user name or a namespace from a request is shown.
const MAX_SHOWN: usize = 64;
const FINGERPRINT_ATTR: &str = "fingerprint";
const ALGORITHM_ATTR: &str = "algorithm";

// --- SSH's way of writing things -------------------------------------------

/// Reads the numbers and strings of an SSH message. Nothing is taken on
/// the word of a length: a string that claims more than is there is an
/// error.
pub struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Reader(bytes)
    }

    pub(crate) fn byte(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }

    pub(crate) fn u32(&mut self) -> Option<u32> {
        let (number, rest) = self.0.split_first_chunk::<4>()?;
        self.0 = rest;
        Some(u32::from_be_bytes(*number))
    }

    pub(crate) fn string(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        let (string, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(string)
    }

    pub(crate) fn text(&mut self) -> Option<&'a str> {
        std::str::from_utf8(self.string()?).ok()
    }

    pub(crate) fn done(&self) -> bool {
        self.0.is_empty()
    }
}

pub(crate) fn put_u32(out: &mut Vec<u8>, number: u32) {
    out.extend_from_slice(&number.to_be_bytes());
}

pub(crate) fn put_string(out: &mut Vec<u8>, string: &[u8]) {
    put_u32(out, string.len() as u32);
    out.extend_from_slice(string);
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(bytes: &[u8], padded: bool) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let mut word = [0u8; 3];
        word[..chunk.len()].copy_from_slice(chunk);
        let n = u32::from(word[0]) << 16 | u32::from(word[1]) << 8 | u32::from(word[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(BASE64[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else if padded {
                out.push('=');
            }
        }
    }
    out
}

fn unbase64(text: &str) -> Option<Vec<u8>> {
    let text = text.trim_end_matches('=');
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut bits, mut have) = (0u32, 0);
    for c in text.bytes() {
        let value = BASE64.iter().position(|known| *known == c)? as u32;
        bits = bits << 6 | value;
        have += 6;
        if have >= 8 {
            have -= 8;
            out.push((bits >> have) as u8);
        }
    }
    Some(out)
}

/// `SHA256:` and the digest of a public key, as OpenSSH shows one.
pub fn fingerprint(public: &[u8]) -> String {
    format!("SHA256:{}", base64(&Sha256::digest(public), false))
}

// --- a key ------------------------------------------------------------------

/// A key pair, held for as long as it takes to store it or to sign with it.
pub struct Key {
    signing: SigningKey,
}

impl Key {
    pub(crate) fn generate() -> Key {
        let mut seed = Zeroizing::new([0u8; 32]);
        vaultd_proto::random_bytes(&mut seed[..]);
        Key {
            signing: SigningKey::from_bytes(&seed),
        }
    }

    /// A key as SSH writes a private one: the kind, the public half, and
    /// the private half with the public one after it. This is what
    /// `ssh-add` sends and what the store keeps. The two halves have to
    /// belong together.
    pub(crate) fn read(reader: &mut Reader<'_>) -> Result<Key> {
        let short = || Error::invalid("not an SSH key");
        let kind = reader.string().ok_or_else(short)?;
        if kind != ED25519.as_bytes() {
            return Err(Error::Unsupported(format!(
                "only {ED25519} keys are supported, and this key is {}",
                String::from_utf8_lossy(&kind[..kind.len().min(MAX_SHOWN)])
            )));
        }
        let public = reader.string().ok_or_else(short)?;
        let private = reader.string().ok_or_else(short)?;
        let (seed, repeated) = private.split_first_chunk::<32>().ok_or_else(short)?;
        let key = Key {
            signing: SigningKey::from_bytes(seed),
        };
        if public != key.signing.verifying_key().as_bytes() || repeated != public {
            return Err(Error::invalid(
                "the private and public parts of the key do not match",
            ));
        }
        Ok(key)
    }

    /// What [`Key::read`] reads.
    fn written(&self) -> Secret {
        let public = self.signing.verifying_key();
        let mut private = Zeroizing::new(Vec::with_capacity(64));
        private.extend_from_slice(self.signing.as_bytes());
        private.extend_from_slice(public.as_bytes());
        let mut out = Zeroizing::new(Vec::with_capacity(128));
        put_string(&mut out, ED25519.as_bytes());
        put_string(&mut out, public.as_bytes());
        put_string(&mut out, &private);
        Secret::from(out.to_vec())
    }

    /// The public key as it is named in every SSH message.
    pub(crate) fn public(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(51);
        put_string(&mut out, ED25519.as_bytes());
        put_string(&mut out, self.signing.verifying_key().as_bytes());
        out
    }

    /// A signature over `data`, as an agent answers with one.
    fn sign(&self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(83);
        put_string(&mut out, ED25519.as_bytes());
        put_string(&mut out, &self.signing.sign(data).to_bytes());
        out
    }
}

/// What a program wants a signature for, read from what it wants signed.
/// It wrote that itself, so this is what it says and no more.
pub fn key_use(data: &[u8]) -> KeyUse {
    let shown = |text: &str| -> Option<String> {
        let clean = text
            .chars()
            .all(|c| !c.is_control() && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'));
        (clean && !text.is_empty() && text.chars().count() <= MAX_SHOWN).then(|| text.to_owned())
    };
    // What `ssh-keygen -Y sign` signs: a fixed word, then what the
    // signature is for.
    if let Some(rest) = data.strip_prefix(b"SSHSIG") {
        let namespace = Reader::new(rest).text().and_then(shown);
        return namespace.map_or(KeyUse::Other, |namespace| KeyUse::Signature { namespace });
    }
    // What a login signs: the session, then the request to authenticate
    // (message 50) as a user, for a service, by public key.
    let mut reader = Reader::new(data);
    let login = (|| {
        reader.string()?;
        (reader.byte()? == 50).then_some(())?;
        let user = reader.text()?;
        reader.string()?;
        let method = reader.text()?;
        method.starts_with("publickey").then_some(())?;
        shown(user)
    })();
    login.map_or(KeyUse::Other, |user| KeyUse::Login { user })
}

fn describe(key_use: &KeyUse) -> String {
    match key_use {
        KeyUse::Login { user } => format!("to log in as {user}"),
        KeyUse::Signature { namespace } => format!("a signature for {namespace}"),
        KeyUse::Other => "over data that vaultd does not recognise".to_owned(),
    }
}

// --- keys in the store ------------------------------------------------------

fn kind_attr() -> Attrs {
    let (name, value) = SSH_KEY_ATTR;
    Attrs::from([(name.to_owned(), value.to_owned())])
}

fn found_by(public: &[u8]) -> Attrs {
    let mut attrs = kind_attr();
    attrs.insert(SSH_PUBLIC_ATTR.to_owned(), base64(public, true));
    attrs
}

/// A key as the store lists one, without opening its secret.
pub(crate) struct StoredKey {
    pub(crate) item: Id,
    pub(crate) collection: Id,
    /// The public half, as SSH messages name the key.
    pub(crate) public: Vec<u8>,
    pub(crate) label: String,
    created: i64,
}

impl State {
    /// Whether an item is a key. Only the content type says so: a program
    /// can put any attribute on an item of its own, and cannot make an
    /// item of this type.
    pub(crate) fn is_ssh_key(&self, item: &Id) -> Result<bool> {
        Ok(self.vault.item_meta(item)?.content_type == SSH_KEY_TYPE)
    }

    /// The item that holds the key with this public half, and its
    /// collection. Answers while the store is locked as well, and then
    /// only by the attribute.
    pub(crate) fn ssh_find(&self, public: &[u8]) -> Result<(Id, Id)> {
        let found = self.vault.find(&found_by(public), None)?;
        for (item, collection) in found {
            if self.vault.state() != StoreState::Unlocked || self.is_ssh_key(&item)? {
                return Ok((item, collection));
            }
        }
        Err(Error::NotFound("key"))
    }

    /// Every key, oldest first, which is the order an agent offers them
    /// in.
    pub(crate) fn ssh_keys(&self) -> Result<Vec<StoredKey>> {
        self.require_unlocked()?;
        let mut keys = Vec::new();
        for (item, collection) in self.vault.find(&kind_attr(), None)? {
            let meta = self.vault.item_meta(&item)?;
            let public = meta
                .attrs
                .get(SSH_PUBLIC_ATTR)
                .and_then(|text| unbase64(text));
            if let (SSH_KEY_TYPE, Some(public)) = (meta.content_type.as_str(), public) {
                keys.push(StoredKey {
                    item,
                    collection,
                    public,
                    label: meta.label,
                    created: meta.created,
                });
            }
        }
        keys.sort_by_key(|key| key.created);
        Ok(keys)
    }

    pub(crate) fn ssh_list(&self, cx: &Cx<'_>) -> Result<Vec<SshKeyInfo>> {
        let mut list = Vec::new();
        for key in self.ssh_keys()? {
            let access = self.item_ref(cx, key.item, key.collection)?.access;
            list.push(info(key.item, key.label, &key.public, access));
        }
        Ok(list)
    }

    /// Puts a key into the store. Whoever brings one gets nothing for
    /// it: the first use by any program is asked about, the bringer's
    /// included.
    pub(crate) fn ssh_store(
        &mut self,
        cx: &Cx<'_>,
        event: &str,
        label: &str,
        key: &Key,
    ) -> Result<SshKeyInfo> {
        self.require_unlocked()?;
        let public = key.public();
        if self.ssh_find(&public).is_ok() {
            return Err(Error::Exists("key"));
        }
        if self.ssh_keys()?.len() >= MAX_KEYS {
            return Err(Error::invalid(format!(
                "the store already holds the maximum of {MAX_KEYS} SSH keys"
            )));
        }
        let print = fingerprint(&public);
        let label = match label.trim() {
            "" => format!("SSH key {print}"),
            given => given.to_owned(),
        };
        let mut attrs = found_by(&public);
        attrs.insert(ALGORITHM_ATTR.to_owned(), ED25519.to_owned());
        attrs.insert(FINGERPRINT_ATTR.to_owned(), print);

        let mut record = cx.record(event, "ok");
        record.op = Some(Op::Write);
        let made = self.atomically(|state| {
            let collection = match state.vault.alias(SSH_COLLECTION)? {
                Some(collection) => collection,
                None => {
                    state
                        .vault
                        .create_collection(
                            SSH_COLLECTION,
                            MetadataMode::Private,
                            Some(SSH_COLLECTION),
                        )?
                        .id
                }
            };
            let item = state.vault.create_item(
                &collection,
                &label,
                &attrs,
                &key.written(),
                SSH_KEY_TYPE,
            )?;
            record.items.push(item);
            record.collection = Some(collection);
            state.record(record)?;
            Ok((item, collection))
        });
        let (item, collection) = made?;
        self.emit(Event::ItemCreated(ItemEvent {
            id: item,
            collection,
        }));
        let access = self.item_ref(cx, item, collection)?.access;
        Ok(info(item, label, &public, access))
    }

    pub(crate) fn ssh_generate(&mut self, cx: &Cx<'_>, label: &str) -> Result<SshKeyInfo> {
        self.ssh_store(cx, "SshGenerate", label, &Key::generate())
    }

    /// Signs `data` for the caller with the key in `item`, if the caller
    /// may read that item, and writes down that it did and what for.
    pub(crate) fn ssh_sign(
        &mut self,
        cx: &Cx<'_>,
        item: &Id,
        collection: &Id,
        public: &[u8],
        data: &[u8],
    ) -> Result<Vec<u8>> {
        self.require_unlocked()?;
        if !self.is_ssh_key(item)? {
            return Err(Error::NotFound("key"));
        }
        let verdict = self.authorize(cx, "SshSign", item, collection, Op::Read)?;
        let (secret, _) = self.vault.read_secret(item)?;
        let key = Key::read(&mut Reader::new(secret.expose()))?;
        if key.public() != public {
            return Err(Error::Corrupt("key"));
        }
        let mut record = self.allowed(
            cx,
            "SshSign",
            "signed",
            item,
            collection,
            Op::Read,
            &verdict,
        );
        note(&mut record, describe(&key_use(data)));
        // No record, no signature.
        self.audit.append(&self.vault, &record)?;
        if let Some(grant) = &verdict.grant {
            self.grants.used(&self.vault, grant, Op::Read);
        }
        Ok(key.sign(data))
    }
}

fn info(id: Id, label: String, public: &[u8], access: Access) -> SshKeyInfo {
    SshKeyInfo {
        id,
        label,
        algorithm: ED25519.to_owned(),
        public: format!("{ED25519} {}", base64(public, true)),
        fingerprint: fingerprint(public),
        access,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8032, test 1: a private key, its public key, and the
    /// signature over nothing.
    const SEED: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];
    const PUBLIC: [u8; 32] = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];
    const SIGNATURE_START: [u8; 4] = [0xe5, 0x56, 0x43, 0x00];

    fn wire(public: &[u8], private: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        put_string(&mut out, ED25519.as_bytes());
        put_string(&mut out, public);
        put_string(&mut out, private);
        out
    }

    fn known() -> Vec<u8> {
        wire(&PUBLIC, &[SEED, PUBLIC].concat())
    }

    #[test]
    fn a_key_signs_as_the_standard_says() {
        let key = Key::read(&mut Reader::new(&known())).unwrap();
        let signature = key.sign(b"");
        let mut reader = Reader::new(&signature);
        assert_eq!(reader.string(), Some(ED25519.as_bytes()));
        let raw = reader.string().unwrap();
        assert_eq!(raw.len(), 64);
        assert_eq!(raw[..4], SIGNATURE_START);
        assert!(reader.done());

        let mut public = key.public();
        assert_eq!(public.split_off(public.len() - 32), PUBLIC);
    }

    #[test]
    fn a_key_is_written_as_it_is_read() {
        let key = Key::read(&mut Reader::new(&known())).unwrap();
        assert_eq!(key.written().expose(), known());
    }

    #[test]
    fn halves_that_do_not_belong_together_are_no_key() {
        let mut other = PUBLIC;
        other[0] ^= 1;
        for bad in [
            wire(&other, &[SEED, PUBLIC].concat()),
            wire(&PUBLIC, &[SEED, other].concat()),
            wire(&PUBLIC, &SEED),
            wire(&PUBLIC[..31], &[SEED, PUBLIC].concat()),
            known()[..known().len() - 1].to_vec(),
            Vec::new(),
        ] {
            assert!(matches!(
                Key::read(&mut Reader::new(&bad)),
                Err(Error::Invalid(_))
            ));
        }
        let mut rsa = Vec::new();
        put_string(&mut rsa, b"ssh-rsa");
        assert!(matches!(
            Key::read(&mut Reader::new(&rsa)),
            Err(Error::Unsupported(_))
        ));
    }

    #[test]
    fn a_string_that_claims_more_than_is_there_is_not_read() {
        let mut reader = Reader::new(&[0, 0, 0, 5, b'a', b'b']);
        assert_eq!(reader.string(), None);
        let mut reader = Reader::new(&[0xff, 0xff, 0xff, 0xff]);
        assert_eq!(reader.string(), None);
        let mut reader = Reader::new(&[0, 0]);
        assert_eq!(reader.u32(), None);
    }

    #[test]
    fn base64_goes_there_and_back() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(plain.as_bytes(), true), encoded);
            assert_eq!(unbase64(encoded).unwrap(), plain.as_bytes());
        }
        assert_eq!(base64(b"f", false), "Zg");
        assert_eq!(unbase64("Zm9v!"), None);
    }

    fn login(user: &str, method: &str) -> Vec<u8> {
        let mut data = Vec::new();
        put_string(&mut data, &[7; 32]);
        data.push(50);
        put_string(&mut data, user.as_bytes());
        put_string(&mut data, b"ssh-connection");
        put_string(&mut data, method.as_bytes());
        data.push(1);
        put_string(&mut data, ED25519.as_bytes());
        data
    }

    #[test]
    fn what_a_signature_is_for_is_read_from_what_is_signed() {
        assert_eq!(
            key_use(&login("git", "publickey")),
            KeyUse::Login { user: "git".into() }
        );
        assert_eq!(
            key_use(&login("root", "publickey-hostbound-v00@openssh.com")),
            KeyUse::Login {
                user: "root".into()
            }
        );
        let mut signed = b"SSHSIG".to_vec();
        put_string(&mut signed, b"git");
        put_string(&mut signed, b"");
        assert_eq!(
            key_use(&signed),
            KeyUse::Signature {
                namespace: "git".into()
            }
        );
        assert_eq!(key_use(b"anything else"), KeyUse::Other);
        assert_eq!(key_use(&login("git", "password")), KeyUse::Other);
    }

    #[test]
    fn a_name_that_would_write_into_the_prompt_is_not_shown() {
        assert_eq!(key_use(&login("git\nAllow?", "publickey")), KeyUse::Other);
        assert_eq!(key_use(&login("a\u{202e}b", "publickey")), KeyUse::Other);
        assert_eq!(key_use(&login(&"u".repeat(65), "publickey")), KeyUse::Other);
        assert_eq!(key_use(&login("", "publickey")), KeyUse::Other);
    }
}
